"""Recogida de OTX: pulsos de `AlienVault` modificados en los últimos N días.

Ruta: `GET /api/v1/pulses/subscribed?limit=50&modified_since=<ahora − N días>`, con la cabecera
`X-OTX-API-KEY`, siguiendo `next`. Es la única ruta que filtra por fecha
y trae los pulsos completos; `/pulses/user/AlienVault` ignora `modified_since` y no trae los
indicadores. Devuelve los pulsos de los usuarios a los que está suscrita la cuenta, así que la
normalización se queda solo con los de `AlienVault`.

Seguridad y volumen:
- la clave solo viaja a páginas `next` del **mismo esquema, servidor y ruta** que la primera;
- como mucho `PAGINAS_MAXIMO` páginas por recogida (≈ 10 pulsos al día: una página diaria);
- si un pulso trae `more_indicators = true`, se piden sus indicadores a
  `/api/v1/pulses/<id>/indicators` (id validado: 24 hexadecimales), también con tope de páginas.

Ficheros, en `<raíz>/otx/AAAA/MM/DD/` (fecha UTC de la recogida) y por este orden:
1. `otx-subscribed-<sello>.p001.json`, `.p002.json`…: cada página **tal cual llega** (bruto);
   `….<pulso>.i001.json`…: páginas de indicadores adicionales, si las hay;
2. `….indicadores.jsonl`, 3. `….descartes.jsonl`, 4. `….textos.jsonl` (para el LLM, `origen = otx`);
5. `….meta.json`: peticiones (sin la clave), ficheros con SHA256 y recuentos.

Si una página no se entiende o falla una petición cuando ya hay brutos guardados, se escribe el
`.meta.json` con el error y la recogida termina con error.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from tfg_middleware.catalogo import Catalogo, Estado
from tfg_middleware.colectores.almacen import Almacen, FicheroGuardado
from tfg_middleware.colectores.configuracion import AGENTE_USUARIO
from tfg_middleware.colectores.errores import ErrorColector, ErrorFuente
from tfg_middleware.colectores.http import ClienteHttp
from tfg_middleware.colectores.otx.normalizacion import (
    AUTOR_ADMITIDO,
    FUENTE,
    LONGITUD_CORTE,
    Bruto,
    Contexto,
    Pulso,
    normalizar_pulsos,
)
from tfg_middleware.colectores.secretos import Secreto
from tfg_middleware.colectores.threatfox.normalizacion import GEO_ANFITRION_URL, GEO_INDICADOR_IP
from tfg_middleware.referencias.dbip import ATRIBUCION_DBIP, FICHERO_DBIP, Geolocalizador
from tfg_middleware.referencias.manifiesto import SHA256_MANIFIESTO
from tfg_middleware.referencias.uso_especial import FICHEROS_IANA, UsoEspecial

registro = logging.getLogger(__name__)

URL_BASE = "https://otx.alienvault.com"
RUTA_SUSCRITOS = "/api/v1/pulses/subscribed"
RUTA_INDICADORES = "/api/v1/pulses/{id}/indicators"
CABECERA_CLAVE = "X-OTX-API-KEY"
DIAS_MINIMO, DIAS_MAXIMO = 1, 30
LIMITE_PAGINA = 50
LIMITE_INDICADORES = 200
PAGINAS_MAXIMO = 20
VERSION_COLECTOR = "0.1.0"
TERMINOS = ("OTX End-User Agreement (copia archivada, SHA256 69f7d38a…): uso no comercial; no se "
            "republica ni distribuye; copia local que se borra al terminar el TFG; textos solo a "
            "Ollama; en la memoria, solo cifras agregadas")


@dataclass(frozen=True, slots=True)
class ResultadoRecogida:
    brutos: tuple[FicheroGuardado, ...]
    indicadores: FicheroGuardado
    descartes: FicheroGuardado
    textos: FicheroGuardado
    meta: FicheroGuardado
    resumen: Mapping[str, Any]


@dataclass
class _Pagina:
    numero: int
    fichero: FicheroGuardado
    resultados: list[Mapping[str, Any]]
    recibida: datetime


def modified_since(inicio: datetime, dias: int) -> str:
    """Valor de `modified_since`: `inicio − dias`, en UTC y sin zona (como fechas de OTX)."""
    if not isinstance(dias, int) or isinstance(dias, bool) or not DIAS_MINIMO <= dias <= DIAS_MAXIMO:
        raise ValueError(f"dias debe ser un entero de {DIAS_MINIMO} a {DIAS_MAXIMO}: {dias!r}")
    return (inicio.astimezone(UTC) - timedelta(days=dias)).strftime("%Y-%m-%dT%H:%M:%S")


SOLAPE_ULTIMA = timedelta(hours=24)  # modified_since = última recogida correcta − 24 h


def ultima_correcta(raiz: Path) -> datetime | None:
    """`inicio` de la última recogida diaria de OTX que terminó bien (su `.meta.json` sin `error`).

    Solo mira `<raíz>/otx/AAAA/MM/DD/otx-subscribed-*.meta.json` (no las instantáneas). Un
    `.meta.json` ilegible se ignora con un aviso: no puede adelantar la fecha.
    """
    ultima: datetime | None = None
    for ruta in sorted((raiz / FUENTE).glob("[0-9]*/[0-9]*/[0-9]*/otx-subscribed-*.meta.json")):
        try:
            meta = json.loads(ruta.read_text(encoding="utf-8"))
            if "error" in meta or "salida" not in meta:
                continue
            instante = datetime.fromisoformat(meta["inicio"])
        except (OSError, ValueError, KeyError, TypeError) as error:
            registro.warning("No se puede leer %s: %s", ruta, error)
            continue
        if instante.utcoffset() is None:
            continue
        ultima = instante if ultima is None else max(ultima, instante)
    return ultima


def desde_ultima_correcta(raiz: Path, ahora: datetime, dias_por_defecto: int) -> tuple[str, str]:
    """(`modified_since`, origen) para la recogida periódica.

    - Con una recogida correcta anterior: su `inicio` − 24 h (`origen = ultima_correcta`), sin ir
      más atrás de `DIAS_MAXIMO` días (`ultima_correcta_recortada`: el hueco se recupera a mano);
    - sin ninguna: `ahora − dias_por_defecto` (`origen = dias`).
    """
    ultima = ultima_correcta(raiz)
    if ultima is None:
        return modified_since(ahora, dias_por_defecto), "dias"
    desde = ultima.astimezone(UTC) - SOLAPE_ULTIMA
    limite = ahora.astimezone(UTC) - timedelta(days=DIAS_MAXIMO)
    if desde < limite:
        registro.warning("La última recogida correcta de OTX es del %s: se recorta a %d días", ultima, DIAS_MAXIMO)
        return limite.strftime("%Y-%m-%dT%H:%M:%S"), "ultima_correcta_recortada"
    return desde.strftime("%Y-%m-%dT%H:%M:%S"), "ultima_correcta"


def interpretar_pagina(cuerpo: bytes) -> tuple[list[Mapping[str, Any]], str | None]:
    """(elementos de `results`, URL de `next` o None) de una página de la API."""
    try:
        respuesta = json.loads(cuerpo)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ErrorFuente(f"La respuesta de OTX no es JSON: {error}") from None
    if not isinstance(respuesta, dict):
        raise ErrorFuente("La respuesta de OTX no es un objeto")
    resultados = respuesta.get("results")
    if not isinstance(resultados, list) or not all(isinstance(r, dict) for r in resultados):
        raise ErrorFuente("La respuesta de OTX no tiene una lista de objetos en results")
    siguiente = respuesta.get("next")
    if siguiente is not None and not isinstance(siguiente, str):
        raise ErrorFuente("La respuesta de OTX tiene un next que no es texto")
    return resultados, siguiente or None


def mismo_recurso(siguiente: str, inicial: str) -> bool:
    """¿`next` apunta al mismo esquema, servidor y ruta que la primera petición? (solo cambia la consulta)."""
    a, b = urlsplit(siguiente), urlsplit(inicial)
    return (a.scheme, a.netloc, a.path) == (b.scheme, b.netloc, b.path) and not a.fragment


class Recogida:
    """Estado de una recogida: peticiones hechas y brutos guardados (para el `.meta.json`).

    Con `comprimir = True` (instantánea) cada página se guarda como `….json.gz` (gzip sin
    fecha ni nombre dentro, así que los mismos bytes dan el mismo SHA256), y en la petición se
    anota también el SHA256 del cuerpo sin comprimir.
    """

    def __init__(self, cliente: ClienteHttp, clave: Secreto, almacen: Almacen, base: str,
                 comprimir: bool = False) -> None:
        self.cliente, self.clave, self.almacen, self.base = cliente, clave, almacen, base
        self.comprimir = comprimir
        self.peticiones: list[dict[str, Any]] = []
        self.brutos: list[FicheroGuardado] = []

    def _guardar(self, nombre: str, cuerpo: bytes) -> FicheroGuardado:
        if self.comprimir:
            return self.almacen.guardar_bytes(f"{nombre}.gz", gzip.compress(cuerpo, compresslevel=9, mtime=0))
        return self.almacen.guardar_bytes(nombre, cuerpo)

    def paginas(self, url_inicial: str, sufijo: str) -> list[_Pagina]:
        """Pide `url_inicial` y sus `next`; guarda cada página como `<base>.<sufijo>NNN.json[.gz]`."""
        paginas: list[_Pagina] = []
        url: str | None = url_inicial
        while url is not None:
            numero = len(paginas) + 1
            if numero > PAGINAS_MAXIMO:
                raise ErrorFuente(f"OTX: más de {PAGINAS_MAXIMO} páginas desde {url_inicial}; "
                                  "volumen inesperado, se detiene la recogida")
            respuesta = self.cliente.get(url, cabeceras={"Accept": "application/json"},
                                         cabeceras_secretas={CABECERA_CLAVE: self.clave})
            fichero = self._guardar(f"{self.base}.{sufijo}{numero:03d}.json", respuesta.cuerpo)
            self.brutos.append(fichero)
            peticion: dict[str, Any] = {
                "url": url,
                "estado_http": respuesta.estado,
                "intentos": respuesta.intentos,
                "recibida": respuesta.recibida.isoformat().replace("+00:00", "Z"),
                "cabeceras": dict(respuesta.cabeceras),
                "bytes": len(respuesta.cuerpo),
                "bruto": {"fichero": fichero.ruta_relativa, "sha256": fichero.sha256},
            }
            if self.comprimir:
                peticion["bruto"]["sha256_sin_comprimir"] = hashlib.sha256(respuesta.cuerpo).hexdigest()
                peticion["bruto"]["bytes_comprimido"] = fichero.bytes
            self.peticiones.append(peticion)
            resultados, siguiente = interpretar_pagina(respuesta.cuerpo)
            paginas.append(_Pagina(numero, fichero, resultados, respuesta.recibida))
            if siguiente is not None and not mismo_recurso(siguiente, url_inicial):
                # La clave iría en la cabecera a otro sitio: no se sigue.
                raise ErrorFuente(f"OTX: next apunta a otro recurso ({urlsplit(siguiente).netloc}"
                                  f"{urlsplit(siguiente).path}); no se sigue")
            url = siguiente
        return paginas


def url_suscritos(url_base: str, desde: str) -> str:
    """Primera página de `/pulses/subscribed` con `modified_since = desde`."""
    return f"{url_base}{RUTA_SUSCRITOS}?" + urlencode({"limit": LIMITE_PAGINA, "modified_since": desde})


@dataclass(frozen=True, slots=True)
class Descarga:
    """Pulsos descargados (cada uno con su bruto), páginas y pulsos completados con `more_indicators`."""

    pulsos: list[tuple[Mapping[str, Any], Bruto]]
    paginas: int
    completados: int
    recibida: datetime  # la más tardía de las páginas


def descargar_pulsos(estado: Recogida, *, desde: str, url_base: str = URL_BASE) -> Descarga:
    """Pide todas las páginas desde `desde` y completa los pulsos con `more_indicators`.

    Lo usan la recogida periódica y la instantánea. Si falla, lanza `ErrorColector`; lo ya
    guardado queda en `estado.brutos` y `estado.peticiones` para el `.meta.json`.
    """
    paginas = estado.paginas(url_suscritos(url_base, desde), "p")
    pulsos: list[tuple[Mapping[str, Any], Bruto]] = []
    completados = 0
    for pagina in paginas:
        bruto = Bruto(pagina.fichero.ruta_relativa, pagina.fichero.sha256)
        for elemento in pagina.resultados:
            if (elemento.get("more_indicators") is True and elemento.get("author_name") == AUTOR_ADMITIDO
                    and _id_valido(elemento.get("id"))):
                elemento = _completar_indicadores(estado, url_base, elemento)
                completados += 1
            pulsos.append((elemento, bruto))
    return Descarga(pulsos, len(paginas), completados, max(p.recibida for p in paginas))


def recoger(*, cliente: ClienteHttp, clave: Secreto, almacen: Almacen, dias: int, catalogo: Catalogo,
            geo: Geolocalizador | None, uso_especial: UsoEspecial | None = None, url_base: str = URL_BASE,
            ahora: datetime | None = None, desde_ultima: bool = False) -> ResultadoRecogida:
    """Pide los pulsos, guarda los ficheros y devuelve el resultado con el resumen.

    Con `desde_ultima` (temporizador), `modified_since` sale de la última recogida correcta
    del almacén menos 24 h; `dias` solo se usa si no hay ninguna.
    """
    inicio = ahora or datetime.now(UTC)
    if desde_ultima:
        desde, origen = desde_ultima_correcta(almacen.raiz, inicio, dias)
    else:
        desde, origen = modified_since(inicio, dias), "dias"
    carpeta = Almacen.carpeta_del_dia(FUENTE, inicio)
    base = f"{carpeta}/{FUENTE}-subscribed-{Almacen.sello(inicio)}"
    estado = Recogida(cliente, clave, almacen, base)
    meta: dict[str, Any] = _meta_comun(dias, desde, inicio, catalogo)
    meta["parametros"]["origen_modified_since"] = origen

    try:
        descarga = descargar_pulsos(estado, desde=desde, url_base=url_base)
        pulsos = descarga.pulsos
    except ErrorColector as error:
        if not estado.brutos:
            raise  # nada guardado (p. ej., clave rechazada en la primera petición)
        meta["peticiones"] = estado.peticiones
        meta["error"] = str(error)
        almacen.guardar_json(f"{base}.meta.json", meta)
        raise

    ctx = Contexto(recogida=descarga.recibida, catalogo=catalogo, geo=geo, uso_especial=uso_especial)
    documentos, descartes, textos, validos = normalizar_pulsos(pulsos, ctx)
    resumen = resumir(pulsos, documentos, descartes, textos, validos, ctx)
    resumen["paginas"] = descarga.paginas
    resumen["pulsos_completados"] = descarga.completados

    fichero_ind = almacen.guardar_jsonl(f"{base}.indicadores.jsonl", documentos)
    fichero_desc = almacen.guardar_jsonl(f"{base}.descartes.jsonl", (d.como_documento(ctx, b) for d, b in descartes))
    fichero_tex = almacen.guardar_jsonl(f"{base}.textos.jsonl", textos)
    meta["peticiones"] = estado.peticiones
    meta["salida"] = {
        nombre: {"fichero": f.ruta_relativa, "sha256": f.sha256, "documentos": n}
        for nombre, f, n in (("indicadores", fichero_ind, len(documentos)),
                             ("descartes", fichero_desc, len(descartes)),
                             ("textos", fichero_tex, len(textos)))
    }
    meta["resumen"] = resumen
    fichero_meta = almacen.guardar_json(f"{base}.meta.json", meta)
    registro.info("OTX (modified_since=%s): %d páginas, %d pulsos de %s → %d indicadores, %d descartes, "
                  "%d textos; técnicas sin traducción: %s", desde, descarga.paginas, resumen["pulsos"]["validos"],
                  AUTOR_ADMITIDO, len(documentos), len(descartes), len(textos),
                  json.dumps(resumen["tecnicas"]["sin_traduccion"], sort_keys=True))
    return ResultadoRecogida(tuple(estado.brutos), fichero_ind, fichero_desc, fichero_tex, fichero_meta, resumen)


def _id_valido(valor: object) -> bool:
    return isinstance(valor, str) and len(valor) == 24 and all(c in "0123456789abcdef" for c in valor)


def _completar_indicadores(estado: Recogida, url_base: str, pulso: Mapping[str, Any]) -> dict[str, Any]:
    """Pulso con `more_indicators`: sustituye su lista por la completa de `/pulses/<id>/indicators`."""
    id_pulso = str(pulso["id"])
    url = f"{url_base}{RUTA_INDICADORES.format(id=id_pulso)}?" + urlencode({"limit": LIMITE_INDICADORES})
    indicadores: list[Mapping[str, Any]] = []
    for pagina in estado.paginas(url, f"{id_pulso}.i"):
        indicadores.extend(pagina.resultados)
    registro.info("Pulso %s: %d indicadores completados (traía %d)", id_pulso, len(indicadores),
                  len(pulso.get("indicators") or []))
    return {**pulso, "indicators": indicadores}


def _meta_comun(dias: int, desde: str, inicio: datetime, catalogo: Catalogo) -> dict[str, Any]:
    return {
        "fuente": FUENTE,
        "colector": {"modulo": __name__, "version": VERSION_COLECTOR},
        "inicio": inicio.isoformat().replace("+00:00", "Z"),
        "parametros": {"dias": dias, "modified_since": desde, "limit": LIMITE_PAGINA,
                       "autor": AUTOR_ADMITIDO, "paginas_maximo": PAGINAS_MAXIMO},
        "user_agent": AGENTE_USUARIO,
        "cabeceras_secretas": [CABECERA_CLAVE],  # solo el nombre; el valor nunca se guarda
        "catalogo": {"version": catalogo.version, "sha256": catalogo.sha256},
        "referencias": {"dbip": FICHERO_DBIP, "uso_especial": list(FICHEROS_IANA),
                        "manifiesto_sha256": SHA256_MANIFIESTO, "atribucion": ATRIBUCION_DBIP},
        "terminos": TERMINOS,
    }


def resumir(pulsos: Sequence[tuple[Mapping[str, Any], Bruto]], documentos: list[dict[str, Any]],
            descartes: Sequence[tuple[Any, Bruto]], textos: list[dict[str, Any]], validos: list[Pulso],
            ctx: Contexto) -> dict[str, Any]:
    """Recuentos de una recogida (también los usa la instantánea)."""
    motivos: Counter[str] = Counter(d.motivo for d, _ in descartes)
    por_tipo_fuente: Counter[str] = Counter()
    for pulso in validos:
        for i in pulso.indicadores:
            por_tipo_fuente[str(i.get("type")) if isinstance(i, Mapping) else "?"] += 1
    por_tipo_ecs: Counter[str] = Counter(d["threat"]["indicator"]["type"] for d in documentos)
    por_pais: Counter[str] = Counter(p for d in documentos
                                     if (p := d["threat"]["indicator"].get("geo", {}).get("country_iso_code")))
    geo: dict[str, Counter[str]] = {GEO_INDICADOR_IP: Counter(), GEO_ANFITRION_URL: Counter()}
    for d in documentos:
        enr = d["Enriquecimiento"]
        if "geo_origen" in enr:
            geo[enr["geo_origen"]][enr["geo_resultado"]] += 1

    # Técnicas, contadas por pulso (no por indicador): lo que dice el feed.
    estados: Counter[str] = Counter()
    sin_traduccion: Counter[str] = Counter()
    revocadas: Counter[str] = Counter()
    for pulso in validos:
        for t in pulso.traduccion.traducidas:
            estados[str(t.estado)] += 1
            if t.estado is Estado.REVOCADA:
                revocadas[f"{t.tecnica_original} → {t.tecnica}"] += 1
        for t in pulso.traduccion.sin_traduccion:
            estados["sin_traduccion"] += 1
            sin_traduccion[t.tecnica_original] += 1
    ids_origen = sum(len(p.attack_ids) for p in validos)

    return {
        "pulsos": {
            "recibidos": len(pulsos),
            "validos": len(validos),
            "con_attack_ids": sum(bool(p.attack_ids) for p in validos),
            "con_tecnicas": sum(bool(p.traduccion.traducidas) for p in validos),
            "sin_indicadores": sum(not p.indicadores for p in validos),
        },
        "elementos": sum(por_tipo_fuente.values()),
        "indicadores": len(documentos),
        "descartes": len(descartes),
        "por_tipo_fuente": dict(sorted(por_tipo_fuente.items())),
        "por_tipo_ecs": dict(sorted(por_tipo_ecs.items())),
        "motivos_descarte": dict(sorted(motivos.items())),
        "tecnicas": {
            "ids_origen": ids_origen,
            # repetidos dentro de un pulso (dos ids que llevan a la misma técnica) no cuentan en estados
            "por_estado": dict(sorted(estados.items())),
            "revocadas_traducidas": dict(sorted(revocadas.items())),
            "sin_traduccion": dict(sorted(sin_traduccion.items())),
            "version_attack": ctx.catalogo.version,
        },
        "textos": {
            "documentos": len(textos),
            "pulsos_sin_descripcion": sum(not p.descripcion for p in validos),
            "posible_corte": sum(t["texto"]["posible_corte"] for t in textos),
            "longitud_corte": LONGITUD_CORTE,
            "caracteres_max": max((t["texto"]["caracteres"] for t in textos), default=0),
        },
        "geolocalizacion": {origen: {"candidatas": sum(c.values()), **dict(sorted(c.items()))}
                            for origen, c in geo.items()},
        "paises_distintos": len(por_pais),
        "paises_principales": dict(por_pais.most_common(10)),
        "geolocalizacion_activa": ctx.geo is not None,
    }
