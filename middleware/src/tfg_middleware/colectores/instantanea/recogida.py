"""Instantánea retrospectiva de ThreatFox y OTX: los últimos N días de una vez.

Sirve para las métricas de caracterización de los feeds, en lugar de esperar 14 días de recogidas.
Reutiliza el cliente HTTP, el almacén y la normalización de ThreatFox y OTX, con el mismo `User-Agent`.
**No escribe en Elasticsearch**: solo ficheros.

Carpeta `<raíz>/instantanea_<AAAAMMDDTHHMMSSZ>/` (hora UTC de inicio), por este orden:

    threatfox/threatfox-full.json.zip            bruto, tal cual llega (ya va comprimido)
    threatfox/indicadores.jsonl, descartes.jsonl
    otx/otx-subscribed.p001.json.gz…             páginas brutas, con gzip
    otx/otx-subscribed.<pulso>.i001.json.gz…     indicadores adicionales (more_indicators)
    otx/indicadores.jsonl, descartes.jsonl, textos.jsonl
    meta.json                                    descarga, ventana, recuentos y SHA256 de cada fichero
    instantanea.sha256                           formato de `sha256sum -c`, desde esta carpeta

Todos los ficheros entran además en el `MANIFIESTO.sha256` común del almacén. Si un feed falla,
el otro sigue; el error queda en `meta.json` y la ejecución termina con error. Los ficheros
escritos no se borran (el almacén no reescribe): una instantánea fallida se repite con otra.

Seguridad: la clave de ThreatFox va en la ruta de la URL de la exportación (`secretos_en_url`,
siempre tachada) y la de OTX en su cabecera; ninguna se guarda.
"""

from __future__ import annotations

import hashlib
import json
import logging
import resource
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from tfg_middleware.catalogo import Catalogo
from tfg_middleware.colectores.almacen import Almacen, FicheroGuardado
from tfg_middleware.colectores.configuracion import AGENTE_USUARIO
from tfg_middleware.colectores.errores import ErrorColector, ErrorFuente
from tfg_middleware.colectores.http import ClienteHttp
from tfg_middleware.colectores.instantanea.ventana import (
    Ventana,
    filtrar_otx,
    filtrar_threatfox,
    resumen_valores,
)
from tfg_middleware.colectores.otx import normalizacion as otx_norm
from tfg_middleware.colectores.otx.recogida import (
    CABECERA_CLAVE,
    URL_BASE,
    Recogida,
    descargar_pulsos,
    modified_since,
    resumir,
)
from tfg_middleware.colectores.otx.recogida import TERMINOS as TERMINOS_OTX
from tfg_middleware.colectores.secretos import Secreto
from tfg_middleware.colectores.threatfox import exportacion
from tfg_middleware.colectores.threatfox import normalizacion as tf_norm
from tfg_middleware.colectores.threatfox.recogida import normalizar_todos
from tfg_middleware.referencias.dbip import ATRIBUCION_DBIP, FICHERO_DBIP, Geolocalizador
from tfg_middleware.referencias.manifiesto import SHA256_MANIFIESTO
from tfg_middleware.referencias.uso_especial import FICHEROS_IANA, UsoEspecial

registro = logging.getLogger(__name__)

VERSION = "0.1.0"
NOMBRE_SUMAS = "instantanea.sha256"
# Si el first_seen más reciente de la exportación es más viejo que esto, se avisa (no es error).
RETRASO_AVISO = timedelta(hours=48)
TERMINOS_THREATFOX = ("abuse.ch Terms of Use (2025-11-04, act. 2026-10-21): uso sin ánimo de lucro, "
                      "exportaciones dentro de límites razonables; sin uso con IA (excluido del LLM)")


@dataclass(frozen=True, slots=True)
class ResultadoInstantanea:
    nombre: str
    meta: FicheroGuardado
    sumas: FicheroGuardado
    resumen: Mapping[str, Any]
    errores: Mapping[str, str]


@dataclass
class _Estado:
    nombre: str
    almacen: Almacen
    ficheros: list[FicheroGuardado] = field(default_factory=list)
    avisos: list[str] = field(default_factory=list)

    def guardar_bytes(self, relativa: str, datos: bytes) -> FicheroGuardado:
        f = self.almacen.guardar_bytes(f"{self.nombre}/{relativa}", datos)
        self.ficheros.append(f)
        return f

    def guardar_jsonl(self, relativa: str, documentos: list[dict[str, Any]]) -> FicheroGuardado:
        f = self.almacen.guardar_jsonl(f"{self.nombre}/{relativa}", documentos)
        self.ficheros.append(f)
        return f

    def relativa(self, fichero: FicheroGuardado) -> str:
        return fichero.ruta_relativa.removeprefix(f"{self.nombre}/")


def _iso(instante: datetime) -> str:
    return instante.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _marcar(documentos: list[dict[str, Any]], nombre: str, via: str) -> list[dict[str, Any]]:
    """Añade `Enriquecimiento.recogida` (de qué instantánea sale cada documento y por qué vía)."""
    for d in documentos:
        d.setdefault("Enriquecimiento", {})["recogida"] = {"modo": "instantanea", "id": nombre, "via": via}
    return documentos


def nombre_instantanea(fin: datetime) -> str:
    return f"instantanea_{fin:%Y%m%dT%H%M%SZ}"


# --- ThreatFox -------------------------------------------------------------------------------

def _threatfox(est: _Estado, *, cliente: ClienteHttp, clave: Secreto, ventana: Ventana,
               geo: Geolocalizador | None, uso_especial: UsoEspecial | None, url: str) -> dict[str, Any]:
    meta: dict[str, Any] = {"via": "exportacion_full_json", "criterio_ventana": "first_seen_utc"}
    comienzo = datetime.now(UTC)
    respuesta = cliente.get(url.format(clave=clave.revelar()), cabeceras={"Accept": "application/zip"},
                            secretos_en_url=[clave])
    meta["descarga"] = {"inicio": _iso(comienzo), "recibida": _iso(respuesta.recibida), "url": respuesta.url,
                        "estado_http": respuesta.estado, "intentos": respuesta.intentos,
                        "cabeceras": dict(respuesta.cabeceras), "bytes": len(respuesta.cuerpo)}
    bruto = est.guardar_bytes("threatfox/threatfox-full.json.zip", respuesta.cuerpo)
    meta["bruto"] = {"fichero": est.relativa(bruto), "sha256": bruto.sha256}
    try:
        datos_json = exportacion.descomprimir(respuesta.cuerpo)
        meta["bruto"]["sha256_full_json"] = hashlib.sha256(datos_json).hexdigest()
        exp = exportacion.interpretar(datos_json)
        del datos_json
        filtro = filtrar_threatfox(exp, ventana)
        meta["exportacion"] = {"ioc_id": len(exp.registros), "registros": exp.total, "bytes_json": exp.bytes_json,
                               "claves_repetidas": exp.claves_repetidas,
                               "valores_no_lista": dict(exp.tipos_raros),
                               "campos_ausentes_respecto_a_get_iocs": list(exportacion.CAMPOS_AUSENTES)}
        meta["filtro"] = filtro.como_dict()
        if filtro.primera_min is None or filtro.primera_min > ventana.inicio:
            # Una exportación que no llega al inicio de la ventana está incompleta (o truncada).
            raise ErrorFuente(f"La exportación no cubre la ventana: first_seen más antiguo "
                              f"{meta['filtro']['first_seen_min']}, inicio {_iso(ventana.inicio)}")
        if filtro.primera_max is not None and ventana.fin - filtro.primera_max > RETRASO_AVISO:
            est.avisos.append(f"threatfox: el first_seen más reciente ({meta['filtro']['first_seen_max']}) "
                              f"tiene más de {RETRASO_AVISO} respecto al fin de la ventana")
        del exp
    except ErrorFuente as error:
        meta["error"] = str(error)
        raise _ErrorFeed(meta) from error

    ctx = tf_norm.Contexto(recogida=respuesta.recibida, bruto_fichero=bruto.ruta_relativa,
                           bruto_sha256=bruto.sha256, geo=geo, uso_especial=uso_especial)
    documentos, descartes, resumen = normalizar_todos(filtro.elementos, ctx)
    via = meta["via"]
    f_ind = est.guardar_jsonl("threatfox/indicadores.jsonl", _marcar(documentos, est.nombre, via))
    f_desc = est.guardar_jsonl("threatfox/descartes.jsonl",
                               _marcar([d.como_documento(ctx) for d in descartes], est.nombre, via))
    meta["resumen"] = resumen
    meta["valores"] = resumen_valores(documentos)
    meta["salida"] = {"indicadores": {"fichero": est.relativa(f_ind), "documentos": len(documentos)},
                      "descartes": {"fichero": est.relativa(f_desc), "documentos": len(descartes)}}
    meta["terminos"] = TERMINOS_THREATFOX
    registro.info("ThreatFox (exportación): %d registros, %d en la ventana → %d indicadores, %d descartes",
                  meta["exportacion"]["registros"], len(filtro.elementos), len(documentos), len(descartes))
    return meta


# --- OTX -------------------------------------------------------------------------------------

def _otx(est: _Estado, *, cliente: ClienteHttp, clave: Secreto, ventana: Ventana, dias: int,
         catalogo: Catalogo, geo: Geolocalizador | None, uso_especial: UsoEspecial | None,
         url_base: str) -> dict[str, Any]:
    desde = modified_since(ventana.fin, dias)
    meta: dict[str, Any] = {"via": "api_subscribed", "modified_since": desde, "autor": otx_norm.AUTOR_ADMITIDO,
                            "criterio_ventana": "created del indicador", "cabeceras_secretas": [CABECERA_CLAVE]}
    estado = Recogida(cliente, clave, est.almacen, f"{est.nombre}/otx/otx-subscribed", comprimir=True)
    comienzo = datetime.now(UTC)
    try:
        descarga = descargar_pulsos(estado, desde=desde, url_base=url_base)
    except ErrorColector as error:
        est.ficheros.extend(estado.brutos)
        meta["peticiones"] = estado.peticiones
        meta["error"] = str(error)
        raise _ErrorFeed(meta) from error
    est.ficheros.extend(estado.brutos)
    meta["descarga"] = {"inicio": _iso(comienzo), "recibida": _iso(descarga.recibida), "paginas": descarga.paginas,
                        "pulsos_completados": descarga.completados}
    meta["peticiones"] = estado.peticiones

    filtro = filtrar_otx(descarga.pulsos, ventana)
    meta["filtro"] = filtro.como_dict()
    ctx = otx_norm.Contexto(recogida=descarga.recibida, catalogo=catalogo, geo=geo, uso_especial=uso_especial)
    documentos, descartes, textos, validos = otx_norm.normalizar_pulsos(filtro.pulsos, ctx)
    via = meta["via"]
    f_ind = est.guardar_jsonl("otx/indicadores.jsonl", _marcar(documentos, est.nombre, via))
    f_desc = est.guardar_jsonl("otx/descartes.jsonl",
                               _marcar([d.como_documento(ctx, b) for d, b in descartes], est.nombre, via))
    f_tex = est.guardar_jsonl("otx/textos.jsonl", _marcar(textos, est.nombre, via))
    meta["resumen"] = resumir(filtro.pulsos, documentos, descartes, textos, validos, ctx)
    meta["valores"] = resumen_valores(documentos)
    meta["salida"] = {"indicadores": {"fichero": est.relativa(f_ind), "documentos": len(documentos)},
                      "descartes": {"fichero": est.relativa(f_desc), "documentos": len(descartes)},
                      "textos": {"fichero": est.relativa(f_tex), "documentos": len(textos)}}
    meta["terminos"] = TERMINOS_OTX
    registro.info("OTX: %d pulsos (%d en la ventana) → %d indicadores, %d descartes, %d textos",
                  filtro.pulsos_recibidos, filtro.pulsos_conservados, len(documentos), len(descartes), len(textos))
    return meta


class _ErrorFeed(Exception):
    """Fallo de un feed, con los metadatos que hubiera hasta ese momento."""

    def __init__(self, meta: dict[str, Any]) -> None:
        super().__init__(meta.get("error", "error"))
        self.meta = meta


# --- Orquestación ----------------------------------------------------------------------------

def tomar(*, cliente: ClienteHttp, clave_threatfox: Secreto, clave_otx: Secreto, almacen: Almacen, dias: int,
          catalogo: Catalogo, geo: Geolocalizador | None, uso_especial: UsoEspecial | None = None,
          url_threatfox: str = exportacion.URL_EXPORTACION, url_base_otx: str = URL_BASE,
          ahora: datetime | None = None) -> ResultadoInstantanea:
    """Toma la instantánea de los dos feeds y escribe `meta.json` e `instantanea.sha256`."""
    fin = (ahora or datetime.now(UTC)).replace(microsecond=0)
    ventana = Ventana.hacia_atras(fin, dias)
    nombre = nombre_instantanea(fin)
    est = _Estado(nombre, almacen)
    registro.info("Instantánea %s: ventana %s – %s", nombre, _iso(ventana.inicio), _iso(ventana.fin))

    feeds: dict[str, dict[str, Any]] = {}
    errores: dict[str, str] = {}
    pasos: tuple[tuple[str, Callable[[], dict[str, Any]]], ...] = (
        ("threatfox", lambda: _threatfox(est, cliente=cliente, clave=clave_threatfox, ventana=ventana, geo=geo,
                                         uso_especial=uso_especial, url=url_threatfox)),
        ("otx", lambda: _otx(est, cliente=cliente, clave=clave_otx, ventana=ventana, dias=dias, catalogo=catalogo,
                             geo=geo, uso_especial=uso_especial, url_base=url_base_otx)),
    )
    for fuente, paso in pasos:
        try:
            feeds[fuente] = paso()
        except _ErrorFeed as error:
            feeds[fuente], errores[fuente] = error.meta, str(error)
            registro.error("%s: %s", fuente, error)
        except ErrorColector as error:  # p. ej., HTTP antes de guardar nada
            feeds[fuente], errores[fuente] = {"error": str(error)}, str(error)
            registro.error("%s: %s", fuente, error)

    terminada = datetime.now(UTC)
    resumen = {f: {"indicadores": m.get("valores", {}).get("documentos"),
                   "valores_distintos": m.get("valores", {}).get("valores_distintos"),
                   "por_tipo": m.get("valores", {}).get("por_tipo"), "error": m.get("error")}
               for f, m in feeds.items()}
    meta = {
        "instantanea": nombre,
        "version": VERSION,
        "decision": "ventana retrospectiva; latencia con las marcas de los feeds; nada en Elasticsearch",
        "inicio": _iso(fin),
        "terminada": _iso(terminada),
        "ventana": ventana.como_dict(),
        "user_agent": AGENTE_USUARIO,
        "catalogo": {"version": catalogo.version, "sha256": catalogo.sha256},
        "referencias": {"dbip": FICHERO_DBIP, "uso_especial": list(FICHEROS_IANA),
                        "manifiesto_sha256": SHA256_MANIFIESTO, "atribucion": ATRIBUCION_DBIP,
                        "geolocalizacion_activa": geo is not None},
        "feeds": feeds,
        "resumen": resumen,
        "avisos": est.avisos,
        "errores": errores,
        "memoria_max_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "ficheros": [{"fichero": est.relativa(f), "sha256": f.sha256, "bytes": f.bytes} for f in est.ficheros],
    }
    f_meta = almacen.guardar_json(f"{nombre}/meta.json", meta)
    est.ficheros.append(f_meta)
    sumas = "".join(f"{f.sha256}  {est.relativa(f)}\n" for f in est.ficheros)
    f_sumas = almacen.guardar_bytes(f"{nombre}/{NOMBRE_SUMAS}", sumas.encode("utf-8"))
    registro.info("Instantánea %s terminada: %s; errores: %s", nombre, json.dumps(resumen, sort_keys=True)[:500],
                  errores or "ninguno")
    return ResultadoInstantanea(nombre, f_meta, f_sumas, resumen, errores)
