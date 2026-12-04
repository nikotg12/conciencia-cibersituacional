"""Normalización de los indicadores de ThreatFox (`get_iocs`) al modelo común sobre ECS 9.5.

Correspondencia (`ioc_type` → ECS):

| ThreatFox                     | `threat.indicator.type`     | Campos                                         |
|-------------------------------|-----------------------------|------------------------------------------------|
| `ip:port`                     | `ipv4-addr` / `ipv6-addr`   | `ip`, `port`, `geo.country_iso_code` (DB-IP)   |
| `domain`                      | `domain-name`               | `url.domain` (como la integración de Elastic)  |
| `url`                         | `url`                       | `url.original`, `url.scheme`, `url.domain`…    |
| `md5_hash`/`sha1_hash`/`sha256_hash` | `file`               | `file.hash.md5` / `sha1` / `sha256`            |

Otros campos: `first_seen`/`last_seen` (UTC, ISO 8601), `confidence` (escala de STIX 2.1),
`description` (`threat_type_desc`), `reference` (ficha del indicador en ThreatFox),
`threat.software` (familia de malware) y `tags`. Lo propio de la fuente va en
`Enriquecimiento.*`, con `metodo = feed`. **No se copia `reporter`** (alias de quien lo publicó:
no hace falta y así se minimizan datos personales); sigue en el bruto.

**Geolocalización:** solo direcciones IP literales presentes en el propio
indicador; nunca se resuelven dominios. Hay dos orígenes (`Enriquecimiento.geo_origen`):
- `indicador_ip`: la IP de un `ip:port`;
- `anfitrion_url`: el anfitrión de una URL cuando es una IP en forma canónica (IPv4 decimal con
  puntos o IPv6 entre corchetes). La IP se queda en `url.domain` (donde la pone ECS); **no** se
  copia a `threat.indicator.ip` ni cambia el tipo, que sigue siendo `url`.

`Enriquecimiento.geo_resultado` dice qué pasó: `con_pais`, `sin_pais` (DB-IP no da país),
`uso_especial` (registros de IANA: no se geolocaliza) o, solo en URL, `ip_ofuscada` (entero, octal,
hexadecimal o con menos de cuatro partes, p. ej. `http://3405803781/`: no se geolocaliza y se
cuenta aparte). El país va en `threat.indicator.geo.country_iso_code`, solo con `con_pais`.

Lo que no se puede normalizar se devuelve como `Descarte` con un motivo fijo, para el JSONL de
descartes. **Términos de abuse.ch:** estos indicadores no se pasan al LLM
(`Enriquecimiento.excluido_llm = true`).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from tfg_middleware.colectores.confianza import NO_ESPECIFICADA, etiqueta_stix
from tfg_middleware.referencias.dbip import Geolocalizador
from tfg_middleware.referencias.uso_especial import UsoEspecial

FUENTE = "threatfox"
NOMBRE_FEED = "ThreatFox"
URL_FEED = "https://threatfox.abuse.ch/"
URL_FICHA = "https://threatfox.abuse.ch/ioc/{id}/"

# Motivos de descarte (valores fijos, para contarlos).
MOTIVO_CAMPO = "campo_ausente_o_no_valido"
MOTIVO_TIPO = "tipo_no_admitido"
MOTIVO_VALOR = "valor_no_valido"
MOTIVO_FECHA = "fecha_no_valida"
MOTIVO_DUPLICADO = "id_duplicado"

_HASHES = {"md5_hash": ("md5", 32), "sha1_hash": ("sha1", 40), "sha256_hash": ("sha256", 64)}
_PATRON_HEX = re.compile(r"[0-9a-f]+")
_PATRON_FECHA = re.compile(r"(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) UTC")
_PATRON_ETIQUETA_DNS = re.compile(r"[a-z0-9_-]{1,63}")
_ESQUEMAS_URL = frozenset({"http", "https", "ftp", "tcp", "udp", "ws", "wss"})
# Anfitrión que parece una IPv4 escrita de otra forma: 1 a 4 partes decimales, octales (0…) o
# hexadecimales (0x…). Si `ipaddress` no lo acepta como IPv4 canónica, es una IP ofuscada.
_PATRON_IPV4_OFUSCADA = re.compile(r"(0x[0-9a-f]*|\d+)(\.(0x[0-9a-f]*|\d+)){0,3}")

GEO_INDICADOR_IP = "indicador_ip"
GEO_ANFITRION_URL = "anfitrion_url"
GEO_CON_PAIS = "con_pais"
GEO_SIN_PAIS = "sin_pais"
GEO_USO_ESPECIAL = "uso_especial"
GEO_IP_OFUSCADA = "ip_ofuscada"
FUENTE_GEO = "DB-IP Country Lite 2026-11"


@dataclass(frozen=True, slots=True)
class Contexto:
    """Datos de la recogida que comparten todos los documentos de una respuesta."""

    recogida: datetime  # UTC
    bruto_fichero: str  # ruta relativa del bruto en el almacén
    bruto_sha256: str
    geo: Geolocalizador | None = None
    uso_especial: UsoEspecial | None = None  # sin él, no se filtra (solo en pruebas)


@dataclass(frozen=True, slots=True)
class Descarte:
    motivo: str
    detalle: str
    id_fuente: str | None
    tipo_fuente: str | None

    def como_documento(self, ctx: Contexto) -> dict[str, Any]:
        return {
            "@timestamp": _iso(ctx.recogida),
            "event": {"kind": "enrichment", "category": ["threat"], "type": ["indicator"],
                      "dataset": "threatfox.iocs", "outcome": "failure"},
            "Enriquecimiento": {
                "metodo": "feed",
                "fuente": FUENTE,
                "id_fuente": self.id_fuente,
                "motivo_descarte": self.motivo,
                "detalle_descarte": self.detalle,
                "bruto": {"fichero": ctx.bruto_fichero, "sha256": ctx.bruto_sha256},
                "threatfox": {"ioc_type": self.tipo_fuente},
            },
        }


@dataclass(frozen=True, slots=True)
class Avisos:
    """Incidencias que no descartan el indicador (se cuentan en el resumen)."""

    confianza_no_valida: bool = False


def _iso(instante: datetime) -> str:
    """ISO 8601 en UTC con «Z» y milisegundos (como `@timestamp` en Elasticsearch)."""
    return instante.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def fecha_threatfox(valor: object) -> str | None:
    """`2026-11-04 16:34:05 UTC` → `2026-11-04T16:34:05.000Z`. `None` → `None`; otro formato → ValueError."""
    if valor is None:
        return None
    if not isinstance(valor, str) or not (m := _PATRON_FECHA.fullmatch(valor.strip())):
        raise ValueError(f"fecha con formato desconocido: {valor!r}")
    instante = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}").replace(tzinfo=UTC)
    return _iso(instante)


def separar_ip_puerto(valor: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]:
    """`1.2.3.4:443` o `[2001:db8::1]:443` → (IP, puerto). Lanza ValueError si no encaja."""
    valor = valor.strip()
    if valor.startswith("["):
        cierre = valor.find("]:")
        if cierre < 0:
            raise ValueError(f"IPv6 sin «]:puerto»: {valor!r}")
        texto_ip, texto_puerto = valor[1:cierre], valor[cierre + 2:]
    else:
        if valor.count(":") != 1:
            raise ValueError(f"IP:puerto ambiguo (IPv6 sin corchetes o sin puerto): {valor!r}")
        texto_ip, texto_puerto = valor.split(":")
    if not texto_puerto.isdigit() or not 0 <= int(texto_puerto) <= 65535:
        raise ValueError(f"puerto no válido en {valor!r}")
    ip = ipaddress.ip_address(texto_ip)
    if valor.startswith("[") and ip.version != 6:
        raise ValueError(f"IPv4 entre corchetes: {valor!r}")
    return ip, int(texto_puerto)


def normalizar_dominio(valor: str) -> str:
    """Minúsculas, sin punto final y en ASCII (IDNA). Lanza ValueError si no es un nombre válido."""
    nombre = valor.strip().rstrip(".").lower()
    if not nombre.isascii():
        nombre = nombre.encode("idna").decode("ascii")  # UnicodeError es subclase de ValueError
    etiquetas = nombre.split(".")
    if len(nombre) > 253 or len(etiquetas) < 2 or not all(_PATRON_ETIQUETA_DNS.fullmatch(e) for e in etiquetas):
        raise ValueError(f"nombre de dominio no válido: {valor!r}")
    try:
        ipaddress.ip_address(nombre)
    except ValueError:
        return nombre
    raise ValueError(f"es una IP, no un dominio: {valor!r}")


Direccion = ipaddress.IPv4Address | ipaddress.IPv6Address


def anfitrion_ip(anfitrion: str) -> tuple[Direccion | None, bool]:
    """Clasifica el anfitrión de una URL (ya sin corchetes): (IP canónica o None, ¿IP ofuscada?).

    Canónica: IPv4 decimal con puntos (`ipaddress` rechaza ceros a la izquierda) o IPv6 (urllib
    solo deja «:» en el anfitrión si venía entre corchetes). Ofuscada: parece una IPv4 escrita como
    entero, en octal, en hexadecimal o con menos de cuatro partes, p. ej. `3405803781`, `0xcb.0.0.1`.
    """
    try:
        return ipaddress.ip_address(anfitrion), False
    except ValueError:
        return None, bool(_PATRON_IPV4_OFUSCADA.fullmatch(anfitrion))


def geolocalizar(ip: Direccion, ctx: Contexto) -> tuple[str, str | None]:
    """(geo_resultado, país) de una IP literal; primero se excluyen las de uso especial."""
    assert ctx.geo is not None
    if ctx.uso_especial is not None and ctx.uso_especial.es_especial(ip):
        return GEO_USO_ESPECIAL, None
    pais = ctx.geo.pais(ip)
    return (GEO_CON_PAIS, pais) if pais is not None else (GEO_SIN_PAIS, None)


def campos_url(valor: str) -> dict[str, Any]:
    """Campos `url.*` de ECS de una URL (también la usa el colector de OTX). ValueError si no vale."""
    original = valor.strip()
    if not original or any(c.isspace() for c in original):
        raise ValueError(f"URL vacía o con espacios: {valor!r}")
    partes = urlsplit(original)
    esquema = partes.scheme.lower()
    if esquema not in _ESQUEMAS_URL or not partes.hostname:
        raise ValueError(f"URL sin esquema admitido o sin anfitrión: {valor!r}")
    campos: dict[str, Any] = {"original": original, "scheme": esquema}
    anfitrion = partes.hostname  # ya en minúsculas y sin corchetes
    try:
        es_ipv6 = ipaddress.ip_address(anfitrion).version == 6
    except ValueError:
        es_ipv6 = False
    campos["domain"] = f"[{anfitrion}]" if es_ipv6 else anfitrion  # ECS: IPv6 con corchetes
    try:
        if partes.port is not None:
            campos["port"] = partes.port
    except ValueError as error:  # puerto fuera de rango
        raise ValueError(f"puerto no válido en la URL {valor!r}") from error
    if partes.path:
        campos["path"] = partes.path
    return campos


def _texto(registro: Mapping[str, Any], campo: str) -> str | None:
    valor = registro.get(campo)
    return valor.strip() if isinstance(valor, str) and valor.strip() else None


def normalizar(registro: Mapping[str, Any], ctx: Contexto) -> tuple[dict[str, Any], Avisos] | Descarte:
    """Convierte un elemento de `data` en un documento del modelo común, o en un `Descarte`."""
    id_crudo = registro.get("id")
    id_fuente = str(id_crudo) if isinstance(id_crudo, (str, int)) and not isinstance(id_crudo, bool) else None
    tipo = _texto(registro, "ioc_type")
    ioc = _texto(registro, "ioc")
    if id_fuente is None or not id_fuente.isdigit() or tipo is None or ioc is None:
        return Descarte(MOTIVO_CAMPO, "falta id numérico, ioc o ioc_type", id_fuente, tipo)

    indicador: dict[str, Any] = {}
    geo_origen: str | None = None  # solo si el indicador contiene una IP literal (o lo parece)
    geo_resultado: str | None = None
    try:
        if tipo == "ip:port":
            ip, puerto = separar_ip_puerto(ioc)
            indicador = {"type": f"ipv{ip.version}-addr", "ip": str(ip), "port": puerto}
            if ctx.geo is not None:
                geo_origen = GEO_INDICADOR_IP
                geo_resultado, pais = geolocalizar(ip, ctx)
                if pais is not None:
                    indicador["geo"] = {"country_iso_code": pais}
        elif tipo == "domain":
            indicador = {"type": "domain-name", "url": {"domain": normalizar_dominio(ioc)}}
        elif tipo == "url":
            indicador = {"type": "url", "url": campos_url(ioc)}
            ip_url, ofuscada = anfitrion_ip(indicador["url"]["domain"].strip("[]"))
            if ctx.geo is not None and (ip_url is not None or ofuscada):
                geo_origen = GEO_ANFITRION_URL
                if ip_url is None:
                    geo_resultado, pais = GEO_IP_OFUSCADA, None
                else:
                    geo_resultado, pais = geolocalizar(ip_url, ctx)
                if pais is not None:
                    indicador["geo"] = {"country_iso_code": pais}
        elif tipo in _HASHES:
            algoritmo, longitud = _HASHES[tipo]
            resumen = ioc.lower()
            if len(resumen) != longitud or not _PATRON_HEX.fullmatch(resumen):
                raise ValueError(f"{algoritmo} no válido: longitud {len(resumen)}")
            indicador = {"type": "file", "file": {"hash": {algoritmo: resumen}}}
        else:
            return Descarte(MOTIVO_TIPO, f"ioc_type {tipo!r} sin correspondencia", id_fuente, tipo)
    except ValueError as error:
        return Descarte(MOTIVO_VALOR, str(error)[:300], id_fuente, tipo)

    try:
        primera = fecha_threatfox(registro.get("first_seen"))
        ultima = fecha_threatfox(registro.get("last_seen"))
    except ValueError as error:
        return Descarte(MOTIVO_FECHA, str(error)[:300], id_fuente, tipo)
    if primera is None:
        return Descarte(MOTIVO_FECHA, "falta first_seen", id_fuente, tipo)
    indicador["first_seen"] = primera
    if ultima is not None:
        indicador["last_seen"] = ultima

    nivel = registro.get("confidence_level")
    try:
        indicador["confidence"] = etiqueta_stix(nivel)
        avisos = Avisos()
    except ValueError:
        indicador["confidence"] = NO_ESPECIFICADA
        avisos = Avisos(confianza_no_valida=True)
        nivel = None  # no se guarda un valor que no cumple la escala
    if (descripcion := _texto(registro, "threat_type_desc")) is not None:
        indicador["description"] = descripcion
    indicador["reference"] = URL_FICHA.format(id=id_fuente)

    amenaza: dict[str, Any] = {"feed": {"name": NOMBRE_FEED, "reference": URL_FEED}, "indicator": indicador}
    software = _software(registro)
    if software:
        amenaza["software"] = software

    propios: dict[str, Any] = {
        "ioc_type": tipo,
        "threat_type": _texto(registro, "threat_type"),
        "malware": _texto(registro, "malware"),
        "is_compromised": registro.get("is_compromised") if isinstance(registro.get("is_compromised"), bool) else None,
        "referencia_externa": _texto(registro, "reference"),
    }
    documento: dict[str, Any] = {
        "@timestamp": _iso(ctx.recogida),
        "event": {"kind": "enrichment", "category": ["threat"], "type": ["indicator"],
                  "dataset": "threatfox.iocs", "created": _iso(ctx.recogida)},
        "threat": amenaza,
        "Enriquecimiento": {
            "metodo": "feed",
            "fuente": FUENTE,
            "id_fuente": id_fuente,
            "confianza_fuente": nivel,
            "escala_confianza": "STIX 2.1, apéndice A (None/Low/Med/High)",
            "excluido_llm": True,
            "bruto": {"fichero": ctx.bruto_fichero, "sha256": ctx.bruto_sha256},
            "threatfox": {k: v for k, v in propios.items() if v is not None},
        },
    }
    if geo_origen is not None:
        enr = documento["Enriquecimiento"]
        enr["geo_origen"] = geo_origen
        enr["geo_resultado"] = geo_resultado
        if "geo" in indicador:
            enr["geo_fuente"] = FUENTE_GEO
    etiquetas = registro.get("tags")
    if isinstance(etiquetas, list):
        limpias = sorted({e.strip() for e in etiquetas if isinstance(e, str) and e.strip()})
        if limpias:
            documento["tags"] = limpias
    return documento, avisos


def _software(registro: Mapping[str, Any]) -> dict[str, Any]:
    """Familia de malware en `threat.software` (sin «unknown»: no aporta)."""
    nombre = _texto(registro, "malware_printable")
    if nombre is None or nombre.lower() == "unknown malware":
        return {}
    software: dict[str, Any] = {"name": nombre}
    alias = _texto(registro, "malware_alias")
    if alias:
        software["alias"] = sorted({a.strip() for a in alias.split(",") if a.strip()})
    if (referencia := _texto(registro, "malware_malpedia")) is not None:
        software["reference"] = referencia
    return software
