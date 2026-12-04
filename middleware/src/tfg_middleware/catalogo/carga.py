"""Carga del catálogo ATT&CK Enterprise desde el STIX 2.1 oficial de MITRE.

Qué se toma del STIX:
- `x-mitre-collection`: versión del catálogo (`x_mitre_version`) y de la especificación.
- `x-mitre-matrix`: orden de las tácticas (`tactic_refs`).
- `x-mitre-tactic`: identificador TAxxxx, nombre corto y nombre.
- `attack-pattern`: técnicas y subtécnicas, con sus tácticas (`kill_chain_phases` de
  `mitre-attack`), estado (`revoked`, `x_mitre_deprecated`), nombre y descripción.
- `relationship` entre `attack-pattern` de tipo `revoked-by` y `subtechnique-of`.

El resto de objetos (grupos, software, mitigaciones, analíticas…) se ignora. Cualquier
incoherencia en lo que sí se usa lanza `ErrorCatalogo`: el catálogo es la referencia única
y es preferible detenerse a trabajar con datos dudosos.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import MappingProxyType
from typing import Any

from tfg_middleware.catalogo.errores import ErrorCatalogo
from tfg_middleware.catalogo.modelo import Catalogo, Tactica, Tecnica

registro = logging.getLogger(__name__)

# Versión fijada del catálogo y su resumen.
VERSION_ATTACK = "19.2"
SHA256_ATTACK = "dc1639caa5501d720e280cf1cbd8fbe009884a0c9b3e6e9ed9d0c25166c3d8f4"
RUTA_ATTACK = Path("/opt/tfg/middleware/datos/attack/enterprise-attack-19.2.json")

_FUENTE_MITRE = "mitre-attack"
_PATRON_TECNICA = re.compile(r"^T\d{4}(\.\d{3})?$")
_PATRON_TACTICA = re.compile(r"^TA\d{4}$")

Objeto = Mapping[str, Any]


def cargar_catalogo(
    ruta: Path,
    *,
    sha256_esperado: str | None = None,
    version_esperada: str | None = None,
) -> Catalogo:
    """Lee el fichero STIX, comprueba su SHA256 (si se indica) y construye el catálogo."""
    try:
        contenido = ruta.read_bytes()
    except OSError as error:
        raise ErrorCatalogo(f"No se puede leer el STIX {ruta}: {error}") from error

    sha256 = hashlib.sha256(contenido).hexdigest()
    if sha256_esperado is not None and sha256 != sha256_esperado.lower():
        raise ErrorCatalogo(
            f"SHA256 de {ruta} incorrecto: esperado {sha256_esperado}, calculado {sha256}"
        )
    registro.info("STIX leído: %s (%d bytes, SHA256 %s)", ruta, len(contenido), sha256)

    try:
        paquete = json.loads(contenido)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ErrorCatalogo(f"El STIX {ruta} no es JSON válido: {error}") from error

    return construir_catalogo(paquete, sha256=sha256, version_esperada=version_esperada)


def construir_catalogo(
    paquete: Any,
    *,
    sha256: str | None = None,
    version_esperada: str | None = None,
) -> Catalogo:
    """Construye el catálogo a partir del paquete STIX ya decodificado."""
    objetos = _objetos_del_paquete(paquete)
    por_tipo: dict[str, list[Objeto]] = {}
    for objeto in objetos:
        por_tipo.setdefault(str(objeto.get("type")), []).append(objeto)

    version, version_spec = _version(por_tipo, version_esperada)
    tacticas = _tacticas(por_tipo)
    patrones = por_tipo.get("attack-pattern", [])
    stix_a_externo = _indice_de_identificadores(patrones)
    padres, revocaciones = _relaciones(por_tipo.get("relationship", []), patrones, stix_a_externo)

    tecnicas: dict[str, Tecnica] = {}
    for patron in patrones:
        tecnica = _tecnica(patron, stix_a_externo[patron["id"]], tacticas, padres, revocaciones)
        tecnicas[tecnica.id_externo] = tecnica
    _comprobar_subtecnicas(tecnicas)

    catalogo = Catalogo(
        version=version,
        version_especificacion=version_spec,
        sha256=sha256,
        tacticas=MappingProxyType(tacticas),
        tecnicas=MappingProxyType(dict(sorted(tecnicas.items()))),
    )
    _registrar_resumen(catalogo, por_tipo)
    return catalogo


# --- Partes del paquete -------------------------------------------------------------------


def _objetos_del_paquete(paquete: Any) -> list[Objeto]:
    if not isinstance(paquete, Mapping) or paquete.get("type") != "bundle":
        raise ErrorCatalogo("El STIX no es un paquete («type»: «bundle»)")
    objetos = paquete.get("objects")
    if not isinstance(objetos, list) or not all(isinstance(o, Mapping) for o in objetos):
        raise ErrorCatalogo("El paquete STIX no tiene una lista «objects» de objetos")
    return objetos


def _unico(por_tipo: Mapping[str, Sequence[Objeto]], tipo: str) -> Objeto:
    lista = por_tipo.get(tipo, [])
    if len(lista) != 1:
        raise ErrorCatalogo(f"Se esperaba exactamente un objeto {tipo} y hay {len(lista)}")
    return lista[0]


def _version(
    por_tipo: Mapping[str, Sequence[Objeto]], version_esperada: str | None
) -> tuple[str, str | None]:
    coleccion = _unico(por_tipo, "x-mitre-collection")
    version = coleccion.get("x_mitre_version")
    if not isinstance(version, str) or not version:
        raise ErrorCatalogo("La colección no declara «x_mitre_version»")
    if version_esperada is not None and version != version_esperada:
        raise ErrorCatalogo(f"Versión de ATT&CK {version}; se esperaba {version_esperada}")
    spec = coleccion.get("x_mitre_attack_spec_version")
    return version, spec if isinstance(spec, str) else None


def _id_externo(objeto: Objeto) -> str:
    """Identificador de MITRE (T…, TA…) de un objeto; exactamente uno por objeto."""
    ids = [
        r.get("external_id")
        for r in objeto.get("external_references", [])
        if isinstance(r, Mapping) and r.get("source_name") == _FUENTE_MITRE
    ]
    if len(ids) != 1 or not isinstance(ids[0], str):
        raise ErrorCatalogo(f"{objeto.get('id')} no tiene un único identificador de MITRE: {ids}")
    return ids[0]


def _url(objeto: Objeto) -> str | None:
    for referencia in objeto.get("external_references", []):
        if isinstance(referencia, Mapping) and referencia.get("source_name") == _FUENTE_MITRE:
            url = referencia.get("url")
            return url if isinstance(url, str) else None
    return None


def _tacticas(por_tipo: Mapping[str, Sequence[Objeto]]) -> dict[str, Tactica]:
    """Tácticas indexadas por nombre corto, en el orden de columnas de la matriz."""
    matriz = _unico(por_tipo, "x-mitre-matrix")
    por_stix = {t["id"]: t for t in por_tipo.get("x-mitre-tactic", [])}
    referencias = matriz.get("tactic_refs", [])
    if set(referencias) != set(por_stix) or len(referencias) != len(set(referencias)):
        raise ErrorCatalogo("Las tácticas de la matriz no coinciden con los objetos x-mitre-tactic")

    tacticas: dict[str, Tactica] = {}
    for orden, stix_id in enumerate(referencias):
        objeto = por_stix[stix_id]
        id_externo = _id_externo(objeto)
        nombre_corto = objeto.get("x_mitre_shortname")
        if not _PATRON_TACTICA.match(id_externo) or not isinstance(nombre_corto, str):
            raise ErrorCatalogo(f"Táctica mal formada: {stix_id} ({id_externo}, {nombre_corto})")
        if objeto.get("revoked") or objeto.get("x_mitre_deprecated"):
            # En la 19.2 no hay ninguna; si apareciera, habría que decidir qué hacer con ella.
            raise ErrorCatalogo(f"Táctica revocada u obsoleta en la matriz: {id_externo}")
        if nombre_corto in tacticas:
            raise ErrorCatalogo(f"Nombre corto de táctica repetido: {nombre_corto}")
        tacticas[nombre_corto] = Tactica(
            stix_id=stix_id,
            id_externo=id_externo,
            nombre_corto=nombre_corto,
            nombre=str(objeto.get("name", "")),
            orden=orden,
        )
    return tacticas


def _indice_de_identificadores(patrones: Sequence[Objeto]) -> dict[str, str]:
    """Identificador STIX → identificador externo; falla si un externo se repite."""
    indice = {p["id"]: _id_externo(p) for p in patrones}
    repetidos = [i for i, n in Counter(indice.values()).items() if n > 1]
    if repetidos:
        raise ErrorCatalogo(f"Identificadores de técnica repetidos: {sorted(repetidos)}")
    for id_externo in indice.values():
        if not _PATRON_TECNICA.match(id_externo):
            raise ErrorCatalogo(f"Identificador de técnica mal formado: {id_externo}")
    return indice


def _relaciones(
    relaciones: Sequence[Objeto],
    patrones: Sequence[Objeto],
    stix_a_externo: Mapping[str, str],
) -> tuple[dict[str, str], dict[str, str]]:
    """Relaciones directas entre técnicas: (subtécnica → padre, revocada → destino)."""
    por_stix = {p["id"]: p for p in patrones}
    padres: dict[str, str] = {}
    revocaciones: dict[str, str] = {}
    ignoradas = 0

    for relacion in relaciones:
        tipo = relacion.get("relationship_type")
        if tipo not in ("subtechnique-of", "revoked-by"):
            continue
        origen, destino = relacion.get("source_ref"), relacion.get("target_ref")
        if not (str(origen).startswith("attack-pattern--") and str(destino).startswith("attack-pattern--")):
            continue  # revocaciones de grupos o software: no son del catálogo de técnicas
        if relacion.get("revoked") or relacion.get("x_mitre_deprecated"):
            ignoradas += 1
            registro.warning("Relación %s revocada u obsoleta; se ignora", relacion.get("id"))
            continue
        if origen not in por_stix or destino not in por_stix:
            raise ErrorCatalogo(f"Relación {relacion.get('id')} con un extremo inexistente")
        id_origen, id_destino = stix_a_externo[origen], stix_a_externo[destino]

        if tipo == "subtechnique-of":
            if not por_stix[origen].get("x_mitre_is_subtechnique") or por_stix[destino].get(
                "x_mitre_is_subtechnique"
            ):
                raise ErrorCatalogo(f"subtechnique-of incoherente: {id_origen} → {id_destino}")
            if id_origen in padres:
                raise ErrorCatalogo(f"{id_origen} tiene más de una técnica padre")
            padres[id_origen] = id_destino
        else:
            if not por_stix[origen].get("revoked"):
                raise ErrorCatalogo(f"revoked-by desde una técnica no revocada: {id_origen}")
            if id_origen in revocaciones:
                raise ErrorCatalogo(f"{id_origen} tiene más de un revoked-by")
            revocaciones[id_origen] = id_destino

    sin_destino = [stix_a_externo[p["id"]] for p in patrones if p.get("revoked")]
    sin_destino = [i for i in sin_destino if i not in revocaciones]
    if sin_destino:
        # No es un error de carga: la traducción las marcará como «sin traducción».
        registro.warning("Técnicas revocadas sin revoked-by: %s", ", ".join(sorted(sin_destino)))
    if ignoradas:
        registro.warning("%d relaciones revocadas u obsoletas ignoradas", ignoradas)
    return padres, revocaciones


def _tecnica(
    patron: Objeto,
    id_externo: str,
    tacticas: Mapping[str, Tactica],
    padres: Mapping[str, str],
    revocaciones: Mapping[str, str],
) -> Tecnica:
    revocada = bool(patron.get("revoked", False))
    obsoleta = bool(patron.get("x_mitre_deprecated", False))
    fases = [
        f.get("phase_name")
        for f in patron.get("kill_chain_phases", [])
        if isinstance(f, Mapping) and f.get("kill_chain_name") == _FUENTE_MITRE
    ]
    desconocidas = [f for f in fases if f not in tacticas]
    if desconocidas:
        if revocada or obsoleta:
            # Las tácticas de una técnica no vigente no se usan nunca (se toman de su destino).
            registro.warning("%s (no vigente): tácticas desconocidas %s", id_externo, desconocidas)
        else:
            raise ErrorCatalogo(f"{id_externo}: tácticas desconocidas {desconocidas}")
    conocidas = sorted({f for f in fases if f in tacticas}, key=lambda f: tacticas[f].orden)
    if not conocidas and not (revocada or obsoleta):
        raise ErrorCatalogo(f"{id_externo} está vigente y no tiene ninguna táctica")

    es_subtecnica = bool(patron.get("x_mitre_is_subtechnique", False))
    if es_subtecnica != ("." in id_externo):
        raise ErrorCatalogo(f"{id_externo}: x_mitre_is_subtechnique no encaja con el identificador")
    version = patron.get("x_mitre_version")

    return Tecnica(
        stix_id=patron["id"],
        id_externo=id_externo,
        nombre=str(patron.get("name", "")),
        descripcion=str(patron.get("description", "")),
        es_subtecnica=es_subtecnica,
        tacticas=tuple(conocidas),
        plataformas=tuple(str(p) for p in patron.get("x_mitre_platforms", [])),
        revocada=revocada,
        obsoleta=obsoleta,
        version=version if isinstance(version, str) else None,
        url=_url(patron),
        padre=padres.get(id_externo),
        revocada_por=revocaciones.get(id_externo),
    )


def _comprobar_subtecnicas(tecnicas: Mapping[str, Tecnica]) -> None:
    """Toda subtécnica vigente debe tener una técnica padre."""
    huerfanas = [t.id_externo for t in tecnicas.values() if t.es_subtecnica and t.vigente and not t.padre]
    if huerfanas:
        raise ErrorCatalogo(f"Subtécnicas vigentes sin subtechnique-of: {sorted(huerfanas)}")


def _registrar_resumen(catalogo: Catalogo, por_tipo: Mapping[str, Sequence[Objeto]]) -> None:
    tecnicas = list(catalogo.tecnicas.values())
    vigentes = [t for t in tecnicas if t.vigente]
    registro.info(
        "Catálogo ATT&CK %s: %d tácticas; %d técnicas (%d vigentes: %d técnicas y %d subtécnicas; "
        "%d revocadas; %d obsoletas); %d subtechnique-of y %d revoked-by entre técnicas",
        catalogo.version,
        len(catalogo.tacticas),
        len(tecnicas),
        len(vigentes),
        sum(1 for t in vigentes if not t.es_subtecnica),
        sum(1 for t in vigentes if t.es_subtecnica),
        sum(1 for t in tecnicas if t.revocada),
        sum(1 for t in tecnicas if t.obsoleta),
        sum(1 for t in tecnicas if t.padre),
        sum(1 for t in tecnicas if t.revocada_por),
    )
    registro.debug("Objetos por tipo: %s", {k: len(v) for k, v in sorted(por_tipo.items())})
