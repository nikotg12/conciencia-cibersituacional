"""Normalización de una alerta del indexador de Wazuh al modelo común (ECS 9.5).

Solo se copian campos elegidos, nunca `data` entero: así no pasan a `tfg-alertas` ni
`full_log` ni `commandLine` (pueden llevar contraseñas en claro).

Observables (solo los casos ya vistos en el laboratorio; el resto, sin observables y contado):
- Suricata (`rule.groups` con `suricata`): IP de destino y, en DNS, `dns.queries[].rrname`.
- Sysmon 22: `queryName` (dominio).
- Sysmon 3: la IP remota, según `initiated` (`true`: destino; `false`: origen).
- Sysmon con `hashes` (eventos 1 y 7): MD5, SHA1 y SHA256.
Van en los campos ECS (`destination.ip`, `dns.question.name`, `file.hash.*`) y, para la
correlación por IoC, en `related.ip`, `related.hosts` y `related.hash`.

Técnica: de la firma de Suricata (`alert.metadata.mitre_technique_id`) si la tiene; si no, de la
regla de Wazuh (`rule.mitre.id`). Se traduce al catálogo (19.2) con `revoked-by`; el `RuleName`
de Sysmon no se usa (no es fiable). Sin confianza en las alertas.

`_id` determinista: `wazuh:<id de la alerta>`, salvo en Suricata, donde las retransmisiones
repiten la alerta: `suricata:<flow_id>:<dns.id o ->:<signature_id>`. Con `create`, la segunda
copia no se escribe: así se deduplica.
"""

from __future__ import annotations

import html
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from tfg_middleware.catalogo import Catalogo, traducir_identificadores
from tfg_middleware.colectores.otx.normalizacion import campos_attack

FUENTE_WAZUH = "wazuh"
FUENTE_SURICATA = "suricata"
METODO_REGLA = "regla_wazuh"
METODO_FIRMA = "firma_suricata"
METODO_SIN_TECNICA = "sin_tecnica"

CANAL_SYSMON = "Microsoft-Windows-Sysmon/Operational"
OMITIDA = "[línea de órdenes omitida]"

_PATRON_HASH = {
    "md5": re.compile(r"^[0-9a-f]{32}$"),
    "sha1": re.compile(r"^[0-9a-f]{40}$"),
    "sha256": re.compile(r"^[0-9a-f]{64}$"),
}


class ErrorNormalizacion(Exception):
    """La alerta no tiene lo mínimo (id y hora de Wazuh) para escribirla."""


@dataclass(frozen=True, slots=True)
class AlertaNormalizada:
    id_documento: str
    fuente: str  # wazuh | suricata
    documento: dict[str, Any]

    @property
    def observables(self) -> tuple[str, ...]:
        return tuple(self.documento["Enriquecimiento"]["observables"])


# --- Utilidades ----------------------------------------------------------------------------

def _obtener(datos: Mapping[str, Any], ruta: str) -> Any:
    """Valor de una ruta con puntos (`data.win.eventdata.image`) o None."""
    actual: Any = datos
    for parte in ruta.split("."):
        if not isinstance(actual, Mapping):
            return None
        actual = actual.get(parte)
    return actual


def limpiar(valor: Any) -> str | None:
    """Texto de Wazuh sin entidades XML (`&lt;`) ni barras invertidas duplicadas, como llegan del indexador."""
    if not isinstance(valor, str):
        return None
    texto = html.unescape(valor).replace("\\\\", "\\").strip()
    return texto or None


def _entero(valor: Any) -> int | None:
    """Puerto o similar, que Wazuh guarda como texto."""
    try:
        return int(str(valor))
    except (TypeError, ValueError):
        return None


def _lista(valor: Any) -> list[str]:
    if isinstance(valor, str):
        return [valor]
    if isinstance(valor, list):
        return [v for v in valor if isinstance(v, str)]
    return []


def hora_iso(valor: Any) -> str | None:
    """Fecha de Wazuh, Suricata (`…+0000`) o Sysmon (`2026-11-10 16:40:29.933`, UTC) en ISO 8601 UTC."""
    if not isinstance(valor, str) or not valor.strip():
        return None
    texto = valor.strip()
    for formato in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            momento = datetime.strptime(texto.replace("Z", "+0000"), formato)
        except ValueError:
            continue
        if momento.tzinfo is None:  # Sysmon: utcTime ya está en UTC
            momento = momento.replace(tzinfo=UTC)
        return momento.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return None


def flow_id_entero(valor: Any) -> str | None:
    """`flow_id` de Suricata sin los decimales que añade Wazuh (`"1496657970367129.000000"`).

    Se trata como texto (sin pasar por float) para no perder precisión.
    """
    texto = str(valor).strip() if valor is not None else ""
    entero = texto.split(".", 1)[0]
    return entero if entero.isdigit() else None


def dominio(valor: Any) -> str | None:
    """Nombre de dominio en minúsculas y sin el punto final."""
    texto = limpiar(valor)
    if texto is None:
        return None
    return texto.lower().rstrip(".") or None


def hashes_sysmon(valor: Any) -> dict[str, str]:
    """`SHA1=…,MD5=…,SHA256=…,IMPHASH=…` → {md5, sha1, sha256} en minúsculas (IMPHASH no se usa)."""
    salida: dict[str, str] = {}
    texto = limpiar(valor)
    if not texto:
        return salida
    for trozo in texto.split(","):
        nombre, _, resumen = trozo.partition("=")
        clave = nombre.strip().lower()
        resumen = resumen.strip().lower()
        if clave in _PATRON_HASH and _PATRON_HASH[clave].fullmatch(resumen):
            salida[clave] = resumen
    return salida


# --- Normalización ---------------------------------------------------------------------------

def _descripcion(alerta: Mapping[str, Any]) -> str | None:
    """Descripción de la regla sin la línea de órdenes (dos reglas de Wazuh la incrustan)."""
    descripcion = limpiar(_obtener(alerta, "rule.description"))
    if descripcion is None:
        return None
    for campo in ("commandLine", "parentCommandLine"):
        orden = _obtener(alerta, f"data.win.eventdata.{campo}")
        for variante in {orden, limpiar(orden)}:
            if isinstance(variante, str) and len(variante.strip()) > 0 and variante in descripcion:
                descripcion = descripcion.replace(variante, OMITIDA)
    return descripcion


def _observables_suricata(datos: Mapping[str, Any], doc: dict[str, Any], rel: dict[str, list[str]]) -> None:
    origen, destino = datos.get("src_ip"), datos.get("dest_ip")
    if isinstance(origen, str):
        doc["source"] = {"ip": origen, **_puerto(datos.get("src_port"))}
    if isinstance(destino, str):
        doc["destination"] = {"ip": destino, **_puerto(datos.get("dest_port"))}
        rel["ip"].append(destino)
    if isinstance(datos.get("proto"), str):
        doc["network"] = {"transport": datos["proto"].lower()}
    dns = datos.get("dns")
    if isinstance(dns, Mapping):
        nombres = [dominio(c.get("rrname")) for c in dns.get("queries") or [] if isinstance(c, Mapping)]
        nombres.append(dominio(dns.get("rrname")))  # formato antiguo de eve.json
        nombres_validos = list(dict.fromkeys(n for n in nombres if n))
        if nombres_validos:
            doc["dns"] = {"question": {"name": nombres_validos[0]}}
            rel["hosts"].extend(nombres_validos)


def _puerto(valor: Any) -> dict[str, int]:
    puerto = _entero(valor)
    return {"port": puerto} if puerto is not None else {}


def _observables_sysmon(eventdata: Mapping[str, Any], evento: str | None, doc: dict[str, Any],
                        rel: dict[str, list[str]]) -> None:
    imagen = limpiar(eventdata.get("image"))
    if imagen:
        doc["process"] = {"executable": imagen}
    if evento == "22":
        nombre = dominio(eventdata.get("queryName"))
        if nombre:
            doc["dns"] = {"question": {"name": nombre}}
            rel["hosts"].append(nombre)
    elif evento == "3":
        origen, destino = limpiar(eventdata.get("sourceIp")), limpiar(eventdata.get("destinationIp"))
        if origen:
            doc["source"] = {"ip": origen, **_puerto(eventdata.get("sourcePort"))}
        if destino:
            doc["destination"] = {"ip": destino, **_puerto(eventdata.get("destinationPort"))}
        iniciada = str(eventdata.get("initiated", "")).lower() == "true"
        red: dict[str, str] = {"direction": "outbound" if iniciada else "inbound"}
        if isinstance(eventdata.get("protocol"), str):
            red["transport"] = eventdata["protocol"].lower()
        doc["network"] = red
        remota = destino if iniciada else origen
        if remota:
            rel["ip"].append(remota)
    resumenes = hashes_sysmon(eventdata.get("hashes"))
    if resumenes:
        doc["file"] = {"hash": resumenes}
        rel["hash"].extend(resumenes[k] for k in ("md5", "sha1", "sha256") if k in resumenes)


def id_documento(alerta: Mapping[str, Any], fuente: str) -> str:
    """`_id` determinista (ver el docstring del módulo)."""
    id_wazuh = str(alerta.get("id") or "").strip()
    if fuente == FUENTE_SURICATA:
        datos = alerta.get("data") or {}
        flujo = flow_id_entero(datos.get("flow_id"))
        firma = str(_obtener(datos, "alert.signature_id") or "").strip()
        if flujo and firma.isdigit():
            id_dns = str(_obtener(datos, "dns.id") or "-").strip() or "-"
            return f"suricata:{flujo}:{id_dns}:{firma}"
    return f"wazuh:{id_wazuh}"


def normalizar(alerta: Mapping[str, Any], catalogo: Catalogo, *, ahora: datetime | None = None) -> AlertaNormalizada:
    """Convierte el `_source` de una alerta de `wazuh-alerts-4.x-*` en un documento de `tfg-alertas`."""
    id_wazuh = str(alerta.get("id") or "").strip()
    creada = hora_iso(alerta.get("timestamp"))
    if not id_wazuh or ":" in id_wazuh or creada is None:
        raise ErrorNormalizacion(f"alerta sin id o sin timestamp válidos (id={id_wazuh!r})")

    grupos = _lista(_obtener(alerta, "rule.groups"))
    fuente = FUENTE_SURICATA if "suricata" in grupos else FUENTE_WAZUH
    datos = alerta.get("data") if isinstance(alerta.get("data"), Mapping) else {}
    eventdata = _obtener(datos, "win.eventdata")
    eventdata = eventdata if isinstance(eventdata, Mapping) else {}
    canal = _obtener(datos, "win.system.channel")
    evento = _obtener(datos, "win.system.eventID")

    # Hora del evento original (Suricata o Sysmon); si no hay, la de Wazuh.
    if fuente == FUENTE_SURICATA:
        hora_evento = hora_iso(datos.get("timestamp"))
    elif canal == CANAL_SYSMON:
        hora_evento = hora_iso(eventdata.get("utcTime"))
    else:
        hora_evento = None

    regla: dict[str, Any] = {}
    if _obtener(alerta, "rule.id") is not None:
        regla["id"] = str(_obtener(alerta, "rule.id"))
    if _entero(_obtener(alerta, "rule.level")) is not None:
        regla["level"] = _entero(_obtener(alerta, "rule.level"))
    descripcion = _descripcion(alerta)
    if descripcion:
        regla["description"] = descripcion

    doc: dict[str, Any] = {
        "@timestamp": hora_evento or creada,
        "event": {
            "kind": "alert",
            "provider": fuente,
            "dataset": "suricata.eve" if fuente == FUENTE_SURICATA else "wazuh.alerts",
            "id": id_wazuh,
            "created": creada,  # hora de la alerta en el gestor de Wazuh (marca de lectura)
            "ingested": (ahora or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        },
        "rule": regla,
    }
    agente = {k: str(v) for k, v in ((k, _obtener(alerta, f"agent.{k}")) for k in ("id", "name")) if v is not None}
    if agente:
        doc["agent"] = agente

    rel: dict[str, list[str]] = {"ip": [], "hosts": [], "hash": []}
    enriquecimiento: dict[str, Any] = {"fuente": fuente, "id_fuente": id_wazuh, "version_attack": catalogo.version}
    if fuente == FUENTE_SURICATA:
        _observables_suricata(datos, doc, rel)
        firma = _obtener(datos, "alert.signature_id")
        if firma is not None:
            enriquecimiento["firma"] = {"id": str(firma), "nombre": limpiar(_obtener(datos, "alert.signature"))}
    elif canal == CANAL_SYSMON:
        _observables_sysmon(eventdata, str(evento) if evento is not None else None, doc, rel)

    # Técnica: prevalece la firma de Suricata; si no tiene, la regla de Wazuh.
    ids_firma = _lista(_obtener(datos, "alert.metadata.mitre_technique_id")) if fuente == FUENTE_SURICATA else []
    ids_regla = _lista(_obtener(alerta, "rule.mitre.id"))
    metodo, originales = (METODO_FIRMA, ids_firma) if ids_firma else (METODO_REGLA, ids_regla)
    traduccion = traducir_identificadores(catalogo, originales, contexto=f"alerta {id_wazuh}")
    campos_tecnica = campos_attack(catalogo, traduccion) if traduccion.traducidas else {}
    if campos_tecnica:
        doc["threat"] = campos_tecnica
    else:
        metodo = METODO_SIN_TECNICA
    enriquecimiento["metodo"] = metodo
    if originales:
        enriquecimiento["tecnicas_originales"] = originales

    relacionados = {k: list(dict.fromkeys(v)) for k, v in rel.items() if v}
    if relacionados:
        doc["related"] = relacionados
    nombres = {"ip": "ip", "hosts": "dominio", "hash": "hash"}
    enriquecimiento["observables"] = [nombres[k] for k in ("ip", "hosts", "hash") if k in relacionados]
    doc["Enriquecimiento"] = enriquecimiento
    return AlertaNormalizada(id_documento(alerta, fuente), fuente, doc)
