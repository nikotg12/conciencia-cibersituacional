"""Extracción de identificadores de técnica de las reglas de Wazuh y de las firmas de Suricata (ET Open).

- Wazuh: `<rule id="…">` con `<mitre><id>T…</id></mitre>`. Ojo: `<id>` fuera de `<mitre>` es un
  campo de coincidencia de la regla, no una técnica.
- Suricata: firmas activas (líneas no comentadas) con `metadata: … mitre_technique_id T…, …;`.

Ambas funciones devuelven, para cada identificador tal como aparece en la fuente, las reglas que
lo usan. La traducción al catálogo se hace después, en `tabla.py`.
"""

from __future__ import annotations

import logging
import re
import sqlite3
import xml.etree.ElementTree as ET
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

registro = logging.getLogger(__name__)


class ErrorFuente(Exception):
    """Una fuente de reglas no se puede leer o no tiene el formato esperado."""


@dataclass(frozen=True, slots=True)
class IdentificadoresFuente:
    """Identificadores de técnica de una fuente y las reglas que los usan."""

    origen: str  # «wazuh» o «et_open»
    reglas_por_identificador: Mapping[str, tuple[str, ...]]  # identificador → reglas (ordenadas)
    reglas_totales: int  # reglas cargadas (Wazuh) o firmas activas (ET)
    reglas_con_tecnica: int
    ficheros: int


def _orden_numerico(regla: str) -> tuple[int, str]:
    return (int(regla), regla) if regla.isdigit() else (2**63, regla)


def _congelar(por_id: Mapping[str, set[str]]) -> Mapping[str, tuple[str, ...]]:
    return MappingProxyType(
        {i: tuple(sorted(r, key=_orden_numerico)) for i, r in sorted(por_id.items())}
    )


# --- Wazuh --------------------------------------------------------------------------------

# El analizador XML de Wazuh (os_xml) admite «\<» dentro del texto como un «<» escapado; el
# estándar no. Se convierte a «\&lt;» para que el texto resultante sea el mismo («\<»).
# Solo cuenta si el «<» va precedido de un número impar de barras: en «E:\\</field>»
# (0800-sysmon_id_1.xml, línea 842) la barra está escapada y «</field>» es una etiqueta.
_MENOR_ESCAPADO = re.compile(r"(?<!\\)((?:\\\\)*)\\<")


def _analizar_fichero_wazuh(ruta: Path) -> ET.Element:
    try:
        texto = ruta.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ErrorFuente(f"No se puede leer {ruta}: {error}") from error
    # Los ficheros de reglas tienen varios elementos raíz (<group>): se envuelven en uno.
    try:
        return ET.fromstring("<raiz>" + _MENOR_ESCAPADO.sub(r"\1\\&lt;", texto) + "</raiz>")
    except ET.ParseError as error:
        raise ErrorFuente(f"{ruta} no se puede analizar como XML: {error}") from error


def extraer_wazuh(directorios: Iterable[Path], *, excluir: Collection[str] = ()) -> IdentificadoresFuente:
    """Recorre los `*.xml` de los directorios de reglas, salvo los ficheros de `excluir`.

    `excluir` reproduce las `<rule_exclude>` de `ossec.conf` (en el laboratorio,
    `0215-policy_rules.xml`). Falla si un identificador de regla se repite: el laboratorio no
    usa `overwrite`, así que una repetición indicaría un error en las fuentes.
    """
    por_id: dict[str, set[str]] = {}
    origen_regla: dict[str, Path] = {}
    con_tecnica: set[str] = set()
    ficheros = 0
    excluidos_vistos: set[str] = set()

    for directorio in directorios:
        if not directorio.is_dir():
            raise ErrorFuente(f"No existe el directorio de reglas {directorio}")
        for ruta in sorted(directorio.glob("*.xml")):
            if ruta.name in excluir:
                excluidos_vistos.add(ruta.name)
                registro.info("Fichero excluido (rule_exclude): %s", ruta)
                continue
            ficheros += 1
            for regla in _analizar_fichero_wazuh(ruta).iter("rule"):
                id_regla = (regla.get("id") or "").strip()
                if not id_regla:
                    raise ErrorFuente(f"Regla sin identificador en {ruta}")
                if id_regla in origen_regla:
                    raise ErrorFuente(f"Regla {id_regla} repetida en {origen_regla[id_regla]} y {ruta}")
                origen_regla[id_regla] = ruta
                tecnicas = [
                    (elemento.text or "").strip()
                    for mitre in regla.findall("mitre")
                    for elemento in mitre.findall("id")
                ]
                for tecnica in tecnicas:
                    if not tecnica:
                        raise ErrorFuente(f"Regla {id_regla} ({ruta}) con <mitre><id> vacío")
                    por_id.setdefault(tecnica, set()).add(id_regla)
                    con_tecnica.add(id_regla)

    for nombre in sorted(set(excluir) - excluidos_vistos):
        registro.warning("El fichero excluido %s no está en los directorios de reglas", nombre)
    resultado = IdentificadoresFuente(
        origen="wazuh",
        reglas_por_identificador=_congelar(por_id),
        reglas_totales=len(origen_regla),
        reglas_con_tecnica=len(con_tecnica),
        ficheros=ficheros,
    )
    registro.info(
        "Wazuh: %d ficheros, %d reglas, %d con técnica, %d identificadores distintos",
        resultado.ficheros, resultado.reglas_totales, resultado.reglas_con_tecnica,
        len(resultado.reglas_por_identificador),
    )
    return resultado


# --- Suricata (ET Open) -------------------------------------------------------------------

# Acciones de Suricata; una línea que empieza por «#» es una firma desactivada o un comentario.
_FIRMA_ACTIVA = re.compile(r"^(alert|drop|pass|reject|rejectsrc|rejectdst|rejectboth)\s")
_SID = re.compile(r"[(;]\s*sid\s*:\s*(\d+)\s*;")
_METADATA = re.compile(r"[(;]\s*metadata\s*:\s*([^;]*);")
_TECNICA_EN_METADATA = re.compile(r"^\s*mitre_technique_id\s+(\S+)\s*$")


def extraer_et(ruta: Path) -> IdentificadoresFuente:
    """Lee `suricata.rules` y recoge `mitre_technique_id` de las firmas activas, por SID."""
    por_id: dict[str, set[str]] = {}
    sids: set[str] = set()
    con_tecnica: set[str] = set()
    try:
        lineas = ruta.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise ErrorFuente(f"No se puede leer {ruta}: {error}") from error

    for numero, linea in enumerate(lineas, start=1):
        if not _FIRMA_ACTIVA.match(linea):
            continue
        encontrados = _SID.findall(linea)
        if len(encontrados) != 1:
            raise ErrorFuente(f"{ruta}:{numero}: la firma no tiene un único sid ({encontrados})")
        sid = encontrados[0]
        if sid in sids:
            raise ErrorFuente(f"{ruta}:{numero}: sid {sid} repetido entre las firmas activas")
        sids.add(sid)
        for metadata in _METADATA.findall(linea):
            for entrada in metadata.split(","):
                coincidencia = _TECNICA_EN_METADATA.match(entrada)
                if coincidencia:
                    por_id.setdefault(coincidencia.group(1), set()).add(sid)
                    con_tecnica.add(sid)

    resultado = IdentificadoresFuente(
        origen="et_open",
        reglas_por_identificador=_congelar(por_id),
        reglas_totales=len(sids),
        reglas_con_tecnica=len(con_tecnica),
        ficheros=1,
    )
    registro.info(
        "ET Open: %d firmas activas, %d con técnica, %d identificadores distintos",
        resultado.reglas_totales, resultado.reglas_con_tecnica, len(resultado.reglas_por_identificador),
    )
    return resultado


# --- Base de ATT&CK de Wazuh (mitre.db, v13.1) ---------------------------------------------

_ID_TECNICA = re.compile(r"^T\d{4}(\.\d{3})?$")


@dataclass(frozen=True, slots=True)
class BaseSubtecnicas:
    """Subtécnicas de cada técnica en una versión anterior de ATT&CK (la «de antes»)."""

    origen: str  # de dónde sale (p. ej., «mitre.db de Wazuh 4.14.9»)
    subtecnicas: Mapping[str, tuple[str, ...]]  # técnica → subtécnicas (ordenadas)


def leer_base_wazuh(ruta: Path) -> BaseSubtecnicas:
    """Lee de `mitre.db` (SQLite de Wazuh) las subtécnicas vigentes de cada técnica.

    En `mitre.db` las técnicas se identifican por su identificador STIX; el de MITRE (T…) está
    en la tabla `reference` (`source = 'mitre-attack'`, `type = 'technique'`). El padre sale de
    la columna `subtechnique_of` (relación `subtechnique-of`, no el prefijo). Se descartan las
    subtécnicas revocadas u obsoletas en esa base: ya no pertenecían a su técnica entonces.
    Falla si un identificador falta o se repite, si un padre no existe o es una subtécnica, o si
    el padre no coincide con el prefijo del identificador (no ocurre en la v13.1 de Wazuh).
    """
    if not ruta.is_file():
        raise ErrorFuente(f"No existe la base de ATT&CK {ruta}")
    try:
        # Solo lectura e inmutable: no crea diarios ni bloqueos (el directorio no es escribible).
        conexion = sqlite3.connect(f"{ruta.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
        try:
            tecnicas = conexion.execute(
                "SELECT id, revoked_by, deprecated, subtechnique_of FROM technique"
            ).fetchall()
            referencias = conexion.execute(
                "SELECT id, external_id FROM reference WHERE source = 'mitre-attack' AND type = 'technique'"
            ).fetchall()
        finally:
            conexion.close()
    except sqlite3.Error as error:
        raise ErrorFuente(f"{ruta} no se puede leer como base de ATT&CK de Wazuh: {error}") from error

    externos: dict[str, set[str]] = {}
    for stix_id, externo in referencias:
        externos.setdefault(stix_id, set()).add((externo or "").strip())
    id_de: dict[str, str] = {}
    for stix_id, *_ in tecnicas:
        valores = externos.get(stix_id, set())
        if len(valores) != 1 or not _ID_TECNICA.match(next(iter(valores))):
            raise ErrorFuente(f"{ruta}: la técnica {stix_id} no tiene un único identificador válido ({sorted(valores)})")
        id_de[stix_id] = next(iter(valores))
    if len(set(id_de.values())) != len(id_de):
        raise ErrorFuente(f"{ruta}: identificadores de MITRE repetidos")

    por_padre: dict[str, set[str]] = {}
    descartadas = 0
    for stix_id, revocada_por, obsoleta, padre_stix in tecnicas:
        if padre_stix is None:
            continue
        hija = id_de[stix_id]
        if padre_stix not in id_de:
            raise ErrorFuente(f"{ruta}: {hija} es subtécnica de {padre_stix}, que no existe")
        padre = id_de[padre_stix]
        if "." in padre or hija.split(".")[0] != padre:
            raise ErrorFuente(f"{ruta}: {hija} figura como subtécnica de {padre}")
        if revocada_por is not None or obsoleta:
            descartadas += 1
            continue
        por_padre.setdefault(padre, set()).add(hija)

    resultado = BaseSubtecnicas(
        origen=f"mitre.db de Wazuh ({ruta.name})",
        subtecnicas=MappingProxyType({p: tuple(sorted(h)) for p, h in sorted(por_padre.items())}),
    )
    registro.info(
        "Base de Wazuh: %d técnicas, %d con subtécnicas, %d subtécnicas vigentes (%d revocadas u obsoletas descartadas)",
        len(id_de), len(resultado.subtecnicas), sum(map(len, resultado.subtecnicas.values())), descartadas,
    )
    return resultado
