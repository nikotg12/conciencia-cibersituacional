"""Modelo de datos del catálogo ATT&CK: tácticas, técnicas y el catálogo que las agrupa.

Todas las clases son inmutables: el catálogo se carga una vez y se comparte entre módulos
(normalización, extracción con LLM, correlación) sin riesgo de que alguno lo modifique.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Tactica:
    """Táctica de la matriz Enterprise (p. ej., TA0112 «Defense Impairment»)."""

    stix_id: str
    id_externo: str  # TA0112
    nombre_corto: str  # defense-impairment (es el phase_name de kill_chain_phases)
    nombre: str  # Defense Impairment
    orden: int  # posición en la matriz (0 = primera columna)


@dataclass(frozen=True, slots=True)
class Tecnica:
    """Técnica o subtécnica del catálogo, tal como aparece en el STIX.

    `padre` y `revocada_por` guardan relaciones **directas** (`subtechnique-of` y `revoked-by`)
    con identificadores externos. Seguir cadenas de revocación es tarea de la traducción.
    """

    stix_id: str
    id_externo: str  # T1685.005
    nombre: str
    descripcion: str  # texto original, con las marcas «(Citation: …)» del STIX
    es_subtecnica: bool
    tacticas: tuple[str, ...]  # nombres cortos de táctica, en el orden de la matriz
    plataformas: tuple[str, ...]
    revocada: bool
    obsoleta: bool  # x_mitre_deprecated
    version: str | None  # x_mitre_version del objeto
    url: str | None
    padre: str | None = None  # id_externo de la técnica padre (subtechnique-of)
    revocada_por: str | None = None  # id_externo del destino directo de revoked-by

    @property
    def vigente(self) -> bool:
        """Ni revocada ni obsoleta."""
        return not (self.revocada or self.obsoleta)


@dataclass(frozen=True, slots=True)
class Catalogo:
    """Índice de tácticas y técnicas de una versión concreta de ATT&CK Enterprise."""

    version: str  # x_mitre_version de la colección (p. ej., «19.2»)
    version_especificacion: str | None  # x_mitre_attack_spec_version (p. ej., «3.3.0»)
    sha256: str | None  # resumen del fichero del que se cargó (None si se construyó en memoria)
    tacticas: Mapping[str, Tactica]  # por nombre corto, en el orden de la matriz
    tecnicas: Mapping[str, Tecnica]  # por identificador externo

    def buscar(self, id_externo: str) -> Tecnica | None:
        """Devuelve la técnica con ese identificador (admite minúsculas y espacios) o None."""
        return self.tecnicas.get(id_externo.strip().upper())

    def tactica_por_id(self, id_externo: str) -> Tactica | None:
        """Busca una táctica por su identificador TAxxxx."""
        clave = id_externo.strip().upper()
        return next((t for t in self.tacticas.values() if t.id_externo == clave), None)

    def vigentes(self) -> Iterator[Tecnica]:
        """Técnicas y subtécnicas ni revocadas ni obsoletas."""
        return (t for t in self.tecnicas.values() if t.vigente)

    def subtecnicas_de(self, id_padre: str) -> tuple[Tecnica, ...]:
        """Subtécnicas (de cualquier estado) cuya relación subtechnique-of apunta a `id_padre`."""
        clave = id_padre.strip().upper()
        return tuple(t for t in self.tecnicas.values() if t.padre == clave)
