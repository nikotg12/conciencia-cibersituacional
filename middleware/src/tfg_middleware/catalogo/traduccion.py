"""Traducción de identificadores de técnica de cualquier versión de ATT&CK a la del catálogo (v19).

Reglas:
- Solo se traduce por `revoked-by`, siguiendo las cadenas (A → B → C) y detectando ciclos.
- Se guarda siempre el identificador de partida (`tecnica_original`).
- Las tácticas salen siempre del catálogo, de la técnica final; nunca de la fuente (Wazuh, ET).
- Un identificador sin traducción (inexistente, obsoleto, revocado sin destino vigente, ciclo,
  mal formado) se quita: `traducir_identificadores` lo devuelve aparte y lo registra.
- La coincidencia «a nivel de técnica padre» usa la relación `subtechnique-of` del catálogo,
  no el prefijo del identificador (`tecnica_padre`).
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from tfg_middleware.catalogo.modelo import Catalogo

registro = logging.getLogger(__name__)

_PATRON_TECNICA = re.compile(r"^T\d{4}(\.\d{3})?$")


class Estado(StrEnum):
    """Estado del identificador de partida en el catálogo."""

    VIGENTE = "vigente"
    REVOCADA = "revocada"
    OBSOLETA = "obsoleta"
    INEXISTENTE = "inexistente"
    MAL_FORMADO = "mal_formado"


@dataclass(frozen=True, slots=True)
class Traduccion:
    """Resultado de traducir un identificador."""

    tecnica_original: str  # tal como llegó, sin espacios
    estado: Estado
    tecnica: str | None  # técnica vigente en el catálogo; None si no hay traducción
    cadena: tuple[str, ...]  # recorrido seguido, desde el original hasta el último visitado
    tacticas: tuple[str, ...]  # tácticas del catálogo de la técnica final (nombres cortos)
    motivo: str | None  # por qué no hay traducción (None si la hay)

    @property
    def traducida(self) -> bool:
        return self.tecnica is not None


def traducir(catalogo: Catalogo, identificador: str) -> Traduccion:
    """Traduce un identificador a la técnica vigente que le corresponde en el catálogo."""
    original = identificador.strip()
    clave = original.upper()
    if not _PATRON_TECNICA.match(clave):
        # Wazuh admite sustituciones de campo en <mitre><id> (regla 99701 de Maltiverse:
        # «$(threat.software.id)», que además es un identificador de software, S####).
        motivo = (
            "sustitución de campo de Wazuh, no es un identificador"
            if original.startswith("$(") and original.endswith(")")
            else "identificador mal formado"
        )
        return _sin_traduccion(original, Estado.MAL_FORMADO, (original,), motivo)

    tecnica = catalogo.buscar(clave)
    if tecnica is None:
        return _sin_traduccion(original, Estado.INEXISTENTE, (clave,), "no existe en el catálogo")
    if tecnica.vigente:
        return Traduccion(original, Estado.VIGENTE, clave, (clave,), tecnica.tacticas, None)
    if not tecnica.revocada:
        # Obsoleta y no revocada: MITRE no indica sustituta.
        return _sin_traduccion(original, Estado.OBSOLETA, (clave,), "obsoleta sin sustituta")

    # Revocada: seguir revoked-by hasta una técnica vigente.
    cadena = [clave]
    actual = tecnica
    while actual.revocada:
        siguiente = actual.revocada_por
        if siguiente is None:
            return _sin_traduccion(original, Estado.REVOCADA, tuple(cadena), "revocada sin revoked-by")
        if siguiente in cadena:
            cadena.append(siguiente)
            return _sin_traduccion(original, Estado.REVOCADA, tuple(cadena), "ciclo de revoked-by")
        cadena.append(siguiente)
        destino = catalogo.buscar(siguiente)
        if destino is None:  # no ocurre si el catálogo se cargó con cargar_catalogo
            return _sin_traduccion(original, Estado.REVOCADA, tuple(cadena), "revoked-by hacia una técnica inexistente")
        actual = destino
    if actual.obsoleta:
        return _sin_traduccion(original, Estado.REVOCADA, tuple(cadena), "revoked-by hacia una técnica obsoleta")
    return Traduccion(original, Estado.REVOCADA, actual.id_externo, tuple(cadena), actual.tacticas, None)


def _sin_traduccion(original: str, estado: Estado, cadena: tuple[str, ...], motivo: str) -> Traduccion:
    return Traduccion(original, estado, None, cadena, (), motivo)


@dataclass(frozen=True, slots=True)
class ResultadoTraduccion:
    """Identificadores de una alerta o de un indicador, separados en traducidos y descartados."""

    traducidas: tuple[Traduccion, ...]  # sin técnicas repetidas, en el orden de llegada
    sin_traduccion: tuple[Traduccion, ...]

    @property
    def tecnicas(self) -> tuple[str, ...]:
        return tuple(t.tecnica for t in self.traducidas if t.tecnica is not None)


def traducir_identificadores(
    catalogo: Catalogo, identificadores: Iterable[str], *, contexto: str = ""
) -> ResultadoTraduccion:
    """Traduce una lista de identificadores; quita y registra los que no tienen traducción.

    Si dos identificadores llevan a la misma técnica (p. ej., T1562 y T1562.001 → T1685), se
    conserva solo la primera traducción. `contexto` (p. ej., «regla 92008») va al registro.
    """
    traducidas: list[Traduccion] = []
    descartadas: list[Traduccion] = []
    vistas: set[str] = set()
    for identificador in identificadores:
        resultado = traducir(catalogo, identificador)
        if resultado.tecnica is None:
            descartadas.append(resultado)
            registro.warning(
                "Técnica sin traducción%s: %s (%s, %s)",
                f" en {contexto}" if contexto else "",
                resultado.tecnica_original,
                resultado.estado,
                resultado.motivo,
            )
        elif resultado.tecnica not in vistas:
            vistas.add(resultado.tecnica)
            traducidas.append(resultado)
    return ResultadoTraduccion(tuple(traducidas), tuple(descartadas))


def tecnica_padre(catalogo: Catalogo, id_tecnica: str) -> str:
    """Técnica padre según `subtechnique-of` (o la propia técnica, si no es subtécnica).

    Sirve para la coincidencia «a nivel de técnica padre» de la correlación por técnica.
    Se espera una técnica ya traducida; si no está en el catálogo, se devuelve tal cual.
    """
    clave = id_tecnica.strip().upper()
    tecnica = catalogo.buscar(clave)
    if tecnica is None or tecnica.padre is None:
        return clave
    return tecnica.padre
