"""Métricas de la evaluación: técnicas (P, R y F1 micro, sin subtécnica) e IoC por patrones frente al STIX.

Técnicas, por aviso:
- referencia: las técnicas que cita (tabla, marcas y enlaces; ya traducidas al procesar CISA) que existen en el catálogo
  Enterprise 19.2, llevadas a su técnica padre por `subtechnique-of` (se quitan, p. ej., las de
  Mobile o ICS, que no están en él);
- predicción: las técnicas válidas del LLM, también llevadas a la técnica padre;
- VP = en las dos; FP = solo en la predicción; FN = solo en la referencia.
P, R y F1 **micro**: se suman VP, FP y FN de todos los avisos y se calculan una sola vez.

IoC, por aviso con STIX: referencia = IoC del STIX presentes en el texto limpio de los tipos que
buscan los patrones (IPv4, dominio, URL y hashes). Se compara por valor, sin el tipo: valor
normalizado (refang, NFKC, minúsculas), sin el esquema de las URL y sin la barra final; así una
«URL» del STIX sin esquema (`malo.example`) coincide con el dominio extraído. P y R sobre el total
de los 12 avisos.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from tfg_middleware.catalogo.modelo import Catalogo
from tfg_middleware.catalogo.traduccion import tecnica_padre
from tfg_middleware.texto.refang import normalizar

TIPOS_IOC_PATRONES = frozenset({"ipv4-addr", "domain-name", "url", "file:hashes.MD5", "file:hashes.SHA-1",
                                "file:hashes.SHA-256"})
_ESQUEMA = re.compile(r"^[a-z][a-z0-9+.-]*://")


@dataclass(frozen=True, slots=True)
class Recuento:
    vp: int
    fp: int
    fn: int

    @property
    def precision(self) -> float:
        return self.vp / (self.vp + self.fp) if self.vp + self.fp else 0.0

    @property
    def exhaustividad(self) -> float:
        return self.vp / (self.vp + self.fn) if self.vp + self.fn else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.exhaustividad
        return 2 * p * r / (p + r) if p + r else 0.0

    def __add__(self, otro: Recuento) -> Recuento:
        return Recuento(self.vp + otro.vp, self.fp + otro.fp, self.fn + otro.fn)


def comparar(prediccion: set[str], referencia: set[str]) -> Recuento:
    return Recuento(len(prediccion & referencia), len(prediccion - referencia), len(referencia - prediccion))


def micro(recuentos: Iterable[Recuento]) -> Recuento:
    total = Recuento(0, 0, 0)
    for r in recuentos:
        total = total + r
    return total


def tecnicas_padre(identificadores: Iterable[str], catalogo: Catalogo) -> tuple[set[str], list[str]]:
    """Técnicas padre de los identificadores que están en el catálogo, y los que no están."""
    padres: set[str] = set()
    fuera: list[str] = []
    for identificador in identificadores:
        if catalogo.buscar(identificador) is None:
            fuera.append(identificador)
        else:
            padres.add(tecnica_padre(catalogo, identificador))
    return padres, fuera


def clave_ioc(valor: str) -> str:
    """Valor de un IoC para comparar: normalizado, sin esquema de URL ni barra final."""
    return _ESQUEMA.sub("", normalizar(valor).strip()).rstrip("/")
