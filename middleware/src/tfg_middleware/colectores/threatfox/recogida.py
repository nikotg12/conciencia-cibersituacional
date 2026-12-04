"""Recogida de ThreatFox: una consulta `get_iocs` y sus cuatro ficheros en el almacén.

Una ejecución hace **una sola petición** (`POST /api/v1/`, `{"query": "get_iocs", "days": N}`,
con `Auth-Key`), en línea con los términos de abuse.ch (volumen razonable, sin recogida masiva).
`days` va de 1 a 7 y filtra por `first_seen`; la API no devuelve nada de más de 7 días.

Ficheros, en `<raíz>/threatfox/AAAA/MM/DD/` (fecha UTC de la recogida) y por este orden:
1. `threatfox-get_iocs-<sello>.json`: el cuerpo de la respuesta **tal cual llega** (bruto);
2. `….indicadores.jsonl`: documentos normalizados (modelo común sobre ECS 9.5);
3. `….descartes.jsonl`: lo que no se pudo normalizar, con su motivo;
4. `….meta.json`: petición (sin la clave), respuesta, ficheros con SHA256 y recuentos.

El bruto se guarda antes de interpretarlo: si la respuesta no se entiende, queda para estudiarla.
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from tfg_middleware.colectores.almacen import Almacen, FicheroGuardado
from tfg_middleware.colectores.configuracion import AGENTE_USUARIO
from tfg_middleware.colectores.errores import ErrorFuente
from tfg_middleware.colectores.http import ClienteHttp, RespuestaHttp
from tfg_middleware.colectores.secretos import Secreto
from tfg_middleware.colectores.threatfox.normalizacion import (
    FUENTE,
    GEO_ANFITRION_URL,
    GEO_INDICADOR_IP,
    MOTIVO_DUPLICADO,
    Contexto,
    Descarte,
    normalizar,
)
from tfg_middleware.referencias.dbip import ATRIBUCION_DBIP, FICHERO_DBIP, Geolocalizador
from tfg_middleware.referencias.manifiesto import SHA256_MANIFIESTO
from tfg_middleware.referencias.uso_especial import FICHEROS_IANA, UsoEspecial

registro = logging.getLogger(__name__)

URL_API = "https://threatfox-api.abuse.ch/api/v1/"
DIAS_MINIMO, DIAS_MAXIMO = 1, 7
VERSION_COLECTOR = "0.1.0"


@dataclass(frozen=True, slots=True)
class ResultadoRecogida:
    bruto: FicheroGuardado
    indicadores: FicheroGuardado
    descartes: FicheroGuardado
    meta: FicheroGuardado
    resumen: Mapping[str, Any]


def cuerpo_peticion(dias: int) -> bytes:
    if not isinstance(dias, int) or isinstance(dias, bool) or not DIAS_MINIMO <= dias <= DIAS_MAXIMO:
        raise ValueError(f"days debe ser un entero de {DIAS_MINIMO} a {DIAS_MAXIMO}: {dias!r}")
    return json.dumps({"query": "get_iocs", "days": dias}, separators=(",", ":")).encode("ascii")


def interpretar(cuerpo: bytes) -> tuple[str, list[Mapping[str, Any]]]:
    """Devuelve (`query_status`, elementos de `data`). `no_result` es válido y da lista vacía."""
    try:
        respuesta = json.loads(cuerpo)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ErrorFuente(f"La respuesta de ThreatFox no es JSON: {error}") from None
    if not isinstance(respuesta, dict) or not isinstance(respuesta.get("query_status"), str):
        raise ErrorFuente("La respuesta de ThreatFox no tiene query_status")
    estado = respuesta["query_status"]
    if estado == "no_result":
        return estado, []
    if estado != "ok":
        # p. ej., unknown_auth_key o illegal_days; el texto es de la API, nunca la clave.
        raise ErrorFuente(f"ThreatFox respondió query_status={estado[:80]!r}")
    datos = respuesta.get("data")
    if not isinstance(datos, list) or not all(isinstance(d, dict) for d in datos):
        raise ErrorFuente("La respuesta de ThreatFox no tiene una lista de objetos en data")
    return estado, datos


def recoger(*, cliente: ClienteHttp, clave: Secreto, almacen: Almacen, dias: int,
            geo: Geolocalizador | None, uso_especial: UsoEspecial | None = None, url: str = URL_API,
            ahora: datetime | None = None) -> ResultadoRecogida:
    """Hace la consulta, guarda los cuatro ficheros y devuelve el resultado con el resumen."""
    cuerpo = cuerpo_peticion(dias)
    inicio = ahora or datetime.now(UTC)
    respuesta = cliente.post(url, cuerpo, cabeceras={"Accept": "application/json"},
                             cabeceras_secretas={"Auth-Key": clave})

    carpeta = Almacen.carpeta_del_dia(FUENTE, inicio)
    base = f"{carpeta}/{FUENTE}-get_iocs-{Almacen.sello(inicio)}"
    bruto = almacen.guardar_bytes(f"{base}.json", respuesta.cuerpo)

    meta: dict[str, Any] = _meta_comun(url, dias, inicio, respuesta, bruto)
    try:
        estado, elementos = interpretar(respuesta.cuerpo)
    except ErrorFuente as error:
        meta["error"] = str(error)
        almacen.guardar_json(f"{base}.meta.json", meta)
        raise

    ctx = Contexto(recogida=respuesta.recibida, bruto_fichero=bruto.ruta_relativa,
                   bruto_sha256=bruto.sha256, geo=geo, uso_especial=uso_especial)
    documentos, descartes, resumen = normalizar_todos(elementos, ctx)
    resumen["query_status"] = estado

    fichero_ind = almacen.guardar_jsonl(f"{base}.indicadores.jsonl", documentos)
    fichero_desc = almacen.guardar_jsonl(f"{base}.descartes.jsonl", (d.como_documento(ctx) for d in descartes))
    meta["salida"] = {
        "indicadores": {"fichero": fichero_ind.ruta_relativa, "sha256": fichero_ind.sha256, "documentos": len(documentos)},
        "descartes": {"fichero": fichero_desc.ruta_relativa, "sha256": fichero_desc.sha256, "documentos": len(descartes)},
    }
    meta["resumen"] = resumen
    fichero_meta = almacen.guardar_json(f"{base}.meta.json", meta)
    registro.info("ThreatFox (days=%d): %d elementos → %d indicadores, %d descartes; geolocalización: %s",
                  dias, resumen["elementos"], len(documentos), len(descartes),
                  json.dumps(resumen["geolocalizacion"], ensure_ascii=False, sort_keys=True))
    return ResultadoRecogida(bruto, fichero_ind, fichero_desc, fichero_meta, resumen)


def _meta_comun(url: str, dias: int, inicio: datetime, respuesta: RespuestaHttp,
                bruto: FicheroGuardado) -> dict[str, Any]:
    return {
        "fuente": FUENTE,
        "colector": {"modulo": __name__, "version": VERSION_COLECTOR},
        "inicio": inicio.isoformat().replace("+00:00", "Z"),
        "peticion": {
            "metodo": "POST",
            "url": url,
            "cuerpo": {"query": "get_iocs", "days": dias},
            "user_agent": AGENTE_USUARIO,
            "cabeceras_secretas": ["Auth-Key"],  # solo el nombre; el valor nunca se guarda
        },
        "respuesta": {
            "estado_http": respuesta.estado,
            "cabeceras": dict(respuesta.cabeceras),
            "recibida": respuesta.recibida.isoformat().replace("+00:00", "Z"),
            "intentos": respuesta.intentos,
            "bytes": bruto.bytes,
        },
        "bruto": {"fichero": bruto.ruta_relativa, "sha256": bruto.sha256},
        "referencias": {"dbip": FICHERO_DBIP, "uso_especial": list(FICHEROS_IANA),
                        "manifiesto_sha256": SHA256_MANIFIESTO, "atribucion": ATRIBUCION_DBIP},
        "terminos": "abuse.ch Terms of Use: uso sin ánimo de lucro; indicadores excluidos del LLM",
    }


def normalizar_todos(elementos: list[Mapping[str, Any]], ctx: Contexto,
                     ) -> tuple[list[dict[str, Any]], list[Descarte], dict[str, Any]]:
    """Normaliza una lista de elementos con la forma de `get_iocs` (también la instantánea).

    Un `id` repetido se descarta con `id_duplicado`. Devuelve (documentos, descartes, resumen).
    """
    documentos: list[dict[str, Any]] = []
    descartes: list[Descarte] = []
    vistos: set[str] = set()
    por_tipo_fuente: Counter[str] = Counter()
    por_tipo_ecs: Counter[str] = Counter()
    por_confianza: Counter[str] = Counter()
    por_pais: Counter[str] = Counter()
    # geo_origen → geo_resultado → n (la proporción geolocalizable, desglosada por origen)
    geo: dict[str, Counter[str]] = {GEO_INDICADOR_IP: Counter(), GEO_ANFITRION_URL: Counter()}
    motivos: Counter[str] = Counter()
    confianza_no_valida = 0

    for elemento in elementos:
        por_tipo_fuente[str(elemento.get("ioc_type"))] += 1
        resultado = normalizar(elemento, ctx)
        if isinstance(resultado, Descarte):
            descartes.append(resultado)
            motivos[resultado.motivo] += 1
            continue
        documento, avisos = resultado
        id_fuente = documento["Enriquecimiento"]["id_fuente"]
        if id_fuente in vistos:
            d = Descarte(MOTIVO_DUPLICADO, f"id {id_fuente} repetido en la respuesta", id_fuente,
                         documento["Enriquecimiento"]["threatfox"]["ioc_type"])
            descartes.append(d)
            motivos[d.motivo] += 1
            continue
        vistos.add(id_fuente)
        documentos.append(documento)
        indicador = documento["threat"]["indicator"]
        por_tipo_ecs[indicador["type"]] += 1
        por_confianza[indicador["confidence"]] += 1
        if (pais := indicador.get("geo", {}).get("country_iso_code")) is not None:
            por_pais[pais] += 1
        confianza_no_valida += avisos.confianza_no_valida
        enr = documento["Enriquecimiento"]
        if "geo_origen" in enr:
            geo[enr["geo_origen"]][enr["geo_resultado"]] += 1

    resumen = {
        "elementos": len(elementos),
        "indicadores": len(documentos),
        "descartes": len(descartes),
        "por_tipo_fuente": dict(sorted(por_tipo_fuente.items())),
        "por_tipo_ecs": dict(sorted(por_tipo_ecs.items())),
        "por_confianza": dict(sorted(por_confianza.items())),
        "motivos_descarte": dict(sorted(motivos.items())),
        "confianza_no_valida": confianza_no_valida,
        "geolocalizacion": {origen: {"candidatas": sum(c.values()), **dict(sorted(c.items()))}
                            for origen, c in geo.items()},
        "paises_distintos": len(por_pais),
        "paises_principales": dict(por_pais.most_common(10)),
        "geolocalizacion_activa": ctx.geo is not None,
    }
    return documentos, descartes, resumen
