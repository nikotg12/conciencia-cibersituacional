"""Lógica del RAG: fragmentos, índice de técnicas en un fichero y candidatas por coseno.

Cómo funciona, en tres frases:
1. Cada técnica y subtécnica vigente del catálogo 19.2 se representa por su nombre y su descripción
   (sin citas ni enlaces); sus vectores (embeddings) se calculan una vez y se guardan en un JSON.
2. Cada texto se parte en fragmentos de unos 1 500 caracteres, por párrafos.
3. Para cada fragmento se calcula su vector y se ofrecen las 10 técnicas más parecidas por coseno;
   una subtécnica cuenta para su técnica padre, de modo que las 10 candidatas son técnicas distintas.
Sin base de datos vectorial: con ~700 vectores de dimensión 1 024 basta una búsqueda exhaustiva.
"""

from __future__ import annotations

import json
import logging
import math
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tfg_middleware.catalogo.modelo import Catalogo, Tecnica

registro = logging.getLogger(__name__)

TAMANO_FRAGMENTO = 1_500  # caracteres
CANDIDATAS = 10
RUTA_INDICE = Path("/opt/tfg/middleware/datos/rag/tecnicas-attack-19.2.json")

# Instrucción para los fragmentos (consultas). Qwen3-Embedding recomienda una instrucción en la
# consulta y ninguna en los documentos (las técnicas).
INSTRUCCION_CONSULTA = ("Instruct: Given a cyber threat intelligence report excerpt, retrieve the MITRE "
                        "ATT&CK techniques it describes\nQuery: ")

_CITA = re.compile(r"\(Citation:[^)]*\)")
_ENLACE = re.compile(r"\[([^\]]+)\]\([^)]*\)")  # [texto](url) → texto
_ETIQUETA = re.compile(r"</?[a-zA-Z][^>]*>")  # <code>, </code>…
_ESPACIOS = re.compile(r"\s+")
_PARRAFOS = re.compile(r"\n\s*\n")


class ErrorRag(Exception):
    """El índice no existe, no se puede leer o no corresponde al catálogo o al modelo."""


@dataclass(frozen=True, slots=True)
class Candidata:
    """Técnica candidata (sin subtécnica) para un fragmento."""

    tecnica: str  # identificador de la técnica padre, p. ej., T1059
    nombre: str
    similitud: float  # coseno de la mejor entrada (la técnica o una de sus subtécnicas)
    entrada: str  # la entrada que dio esa similitud, p. ej., T1059.001


# --- Textos -----------------------------------------------------------------------------------

def limpiar_descripcion(descripcion: str) -> str:
    """Descripción del STIX sin «(Citation: …)», enlaces Markdown ni etiquetas HTML, en una línea."""
    texto = _CITA.sub("", descripcion)
    texto = _ENLACE.sub(r"\1", texto)
    texto = _ETIQUETA.sub("", texto)
    return _ESPACIOS.sub(" ", texto).strip()


def texto_tecnica(tecnica: Tecnica, catalogo: Catalogo) -> str:
    """Texto que representa una técnica en el índice: «Padre: Nombre. Descripción»."""
    nombre = tecnica.nombre
    if tecnica.padre and (padre := catalogo.buscar(tecnica.padre)) is not None:
        nombre = f"{padre.nombre}: {nombre}"
    return f"{nombre}. {limpiar_descripcion(tecnica.descripcion)}"


def fragmentar(texto: str, tamano: int = TAMANO_FRAGMENTO) -> list[str]:
    """Parte `texto` en fragmentos de hasta `tamano` caracteres, juntando párrafos enteros.

    Un párrafo más largo que `tamano` (tablas, código) se corta por un salto de línea o, si no lo
    hay en la segunda mitad, por un espacio. No se pierde ninguna palabra ni hay solape.
    """
    if tamano < 2:
        raise ValueError("tamano debe ser ≥ 2")
    fragmentos: list[str] = []
    actual = ""
    for pieza in _piezas(texto, tamano):
        if actual and len(actual) + 2 + len(pieza) > tamano:
            fragmentos.append(actual)
            actual = pieza
        else:
            actual = f"{actual}\n\n{pieza}" if actual else pieza
    if actual:
        fragmentos.append(actual)
    return fragmentos


def _piezas(texto: str, tamano: int) -> Iterator[str]:
    """Párrafos no vacíos de `texto`, cortados a `tamano` caracteres como mucho."""
    for parrafo in _PARRAFOS.split(texto):
        resto = parrafo.strip()
        while len(resto) > tamano:
            corte = resto.rfind("\n", 0, tamano + 1)
            if corte < tamano // 2:
                corte = resto.rfind(" ", 0, tamano + 1)
            if corte <= 0:
                corte = tamano
            yield resto[:corte].strip()
            resto = resto[corte:].strip()
        if resto:
            yield resto


# --- Índice -----------------------------------------------------------------------------------

def _normalizar(vector: Sequence[float]) -> list[float]:
    norma = math.sqrt(sum(x * x for x in vector))
    if norma == 0:
        raise ErrorRag("vector nulo")
    return [x / norma for x in vector]


@dataclass
class IndiceRag:
    """Vectores de las técnicas vigentes, normalizados (el coseno es el producto escalar)."""

    version_catalogo: str
    sha256_catalogo: str | None
    modelo: str
    digest: str
    entradas: list[str]  # identificadores (técnicas y subtécnicas), en el orden de `vectores`
    padres: list[str]  # técnica padre de cada entrada (ella misma si no es subtécnica)
    nombres: dict[str, str]  # nombre de cada técnica padre
    vectores: list[list[float]]

    def candidatas(self, vector: Sequence[float], n: int = CANDIDATAS) -> list[Candidata]:
        """Las `n` técnicas (padre) más parecidas a `vector`, de mayor a menor similitud."""
        consulta = _normalizar(vector)
        if len(consulta) != len(self.vectores[0]):
            raise ErrorRag(f"dimensión {len(consulta)} distinta de la del índice ({len(self.vectores[0])})")
        mejores: dict[str, tuple[float, str]] = {}
        for entrada, padre, v in zip(self.entradas, self.padres, self.vectores, strict=True):
            similitud = sum(a * b for a, b in zip(consulta, v, strict=True))
            if padre not in mejores or similitud > mejores[padre][0]:
                mejores[padre] = (similitud, entrada)
        orden = sorted(mejores.items(), key=lambda par: (-par[1][0], par[0]))[:n]
        return [Candidata(tecnica=p, nombre=self.nombres.get(p, p), similitud=s, entrada=e)
                for p, (s, e) in orden]

    # --- Fichero ---------------------------------------------------------------------------------

    def guardar(self, ruta: Path) -> None:
        """Escribe el índice en JSON (vectores con 6 decimales) de forma atómica."""
        datos = {
            "catalogo": {"version": self.version_catalogo, "sha256": self.sha256_catalogo},
            "modelo": self.modelo, "digest": self.digest, "dimension": len(self.vectores[0]),
            "creado": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "nombres": self.nombres,
            "entradas": [{"id": e, "padre": p, "vector": [round(x, 6) for x in v]}
                         for e, p, v in zip(self.entradas, self.padres, self.vectores, strict=True)],
        }
        ruta.parent.mkdir(parents=True, exist_ok=True)
        temporal = ruta.with_suffix(ruta.suffix + ".tmp")
        temporal.write_text(json.dumps(datos, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        temporal.replace(ruta)

    @classmethod
    def cargar(cls, ruta: Path, catalogo: Catalogo, modelo: str) -> IndiceRag:
        """Lee el índice y comprueba que es del mismo catálogo (SHA256) y del mismo modelo."""
        try:
            datos: dict[str, Any] = json.loads(ruta.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise ErrorRag(f"no se puede leer el índice {ruta}: {error}") from None
        cat = datos.get("catalogo", {})
        if cat.get("sha256") != catalogo.sha256 or cat.get("version") != catalogo.version:
            raise ErrorRag(f"el índice {ruta} es de otro catálogo ({cat.get('version')}): reconstruirlo")
        if datos.get("modelo") != modelo:
            raise ErrorRag(f"el índice {ruta} es del modelo {datos.get('modelo')}, no de {modelo}: reconstruirlo")
        entradas = datos.get("entradas", [])
        if not entradas:
            raise ErrorRag(f"el índice {ruta} está vacío")
        return cls(version_catalogo=cat["version"], sha256_catalogo=cat["sha256"], modelo=datos["modelo"],
                   digest=datos.get("digest", ""), entradas=[e["id"] for e in entradas],
                   padres=[e["padre"] for e in entradas], nombres=dict(datos.get("nombres", {})),
                   vectores=[_normalizar(e["vector"]) for e in entradas])


def tecnicas_del_indice(catalogo: Catalogo) -> list[Tecnica]:
    """Técnicas y subtécnicas vigentes, ordenadas por identificador."""
    return sorted(catalogo.vigentes(), key=lambda t: t.id_externo)


def crear_indice(catalogo: Catalogo, vectores: Sequence[Sequence[float]], modelo: str, digest: str) -> IndiceRag:
    """Índice a partir de los vectores de `tecnicas_del_indice(catalogo)`, en el mismo orden."""
    tecnicas = tecnicas_del_indice(catalogo)
    if len(vectores) != len(tecnicas):
        raise ErrorRag(f"{len(vectores)} vectores para {len(tecnicas)} técnicas")
    padres = [t.padre or t.id_externo for t in tecnicas]
    nombres = {t.id_externo: t.nombre for t in tecnicas if not t.es_subtecnica}
    for p in set(padres) - nombres.keys():  # padre no vigente con subtécnicas vigentes (no debería pasar)
        nombres[p] = (catalogo.buscar(p) or tecnicas[padres.index(p)]).nombre
    return IndiceRag(version_catalogo=catalogo.version, sha256_catalogo=catalogo.sha256, modelo=modelo,
                     digest=digest, entradas=[t.id_externo for t in tecnicas], padres=padres,
                     nombres=nombres, vectores=[_normalizar(v) for v in vectores])
