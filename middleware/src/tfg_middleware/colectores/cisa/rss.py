"""Detección de avisos AA nuevos por el RSS de CISA.

El RSS **solo** sirve para saber que hay un aviso nuevo: se registra para descargarlo
a mano. Aunque el `description` de cada elemento trae el HTML completo del aviso, **no se
guarda ni se usa**: del cuerpo solo quedan su SHA256 y su tamaño en el `.meta.json`.

Ficheros, en `<raíz>/cisa/AAAA/MM/DD/cisa-rss-<sello>`:
- `.avisos.jsonl`: un documento por AA del RSS (aviso, título, enlace, fecha) con `nuevo = true`
  si no está en ningún `avisos.csv` de la entrada y es de 2025 en adelante;
- `.meta.json`: petición, respuesta (sin el cuerpo) y recuentos.
"""

from __future__ import annotations

import hashlib
import logging
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

from tfg_middleware.colectores.almacen import Almacen, FicheroGuardado
from tfg_middleware.colectores.configuracion import AGENTE_USUARIO
from tfg_middleware.colectores.errores import ErrorFuente
from tfg_middleware.colectores.http import ClienteHttp

registro = logging.getLogger(__name__)

URL_RSS = "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml"
FUENTE = "cisa"
ANO_MINIMO = 2025
_PATRON_AVISO = re.compile(r"/(aa\d{2}-\d{3}[a-z])(?:[/?#]|$)", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class ResultadoRss:
    avisos: FicheroGuardado
    meta: FicheroGuardado
    nuevos: tuple[str, ...]


def interpretar_rss(cuerpo: bytes) -> list[dict[str, Any]]:
    """AA del RSS: aviso, título, enlace y fecha (ISO, UTC). Lo demás del elemento se ignora."""
    try:
        raiz = ET.fromstring(cuerpo)  # expat ≥ 2.4.1 limita la expansión de entidades
    except ET.ParseError as error:
        raise ErrorFuente(f"El RSS de CISA no es XML válido: {error}") from None
    avisos: list[dict[str, Any]] = []
    for item in raiz.findall("./channel/item"):
        enlace = (item.findtext("link") or "").strip()
        m = _PATRON_AVISO.search(enlace)
        if m is None:
            continue
        fecha = None
        if texto := (item.findtext("pubDate") or "").strip():
            try:
                fecha = parsedate_to_datetime(texto).astimezone(UTC).isoformat().replace("+00:00", "Z")
            except (TypeError, ValueError):
                fecha = None
        avisos.append({"aviso": m.group(1).upper(), "titulo": (item.findtext("title") or "").strip()[:300],
                       "enlace": enlace, "publicado_rss": fecha})
    return avisos


def detectar(*, cliente: ClienteHttp, almacen: Almacen, conocidos: set[str], url: str = URL_RSS,
             ahora: datetime | None = None) -> ResultadoRss:
    inicio = ahora or datetime.now(UTC)
    respuesta = cliente.get(url, cabeceras={"Accept": "application/rss+xml, application/xml"})
    avisos = interpretar_rss(respuesta.cuerpo)
    nuevos: list[str] = []
    for a in avisos:
        ano = 2000 + int(a["aviso"][2:4])
        a["nuevo"] = a["aviso"] not in conocidos and ano >= ANO_MINIMO
        if a["nuevo"]:
            nuevos.append(a["aviso"])
    base = f"{Almacen.carpeta_del_dia(FUENTE, inicio)}/{FUENTE}-rss-{Almacen.sello(inicio)}"
    fichero = almacen.guardar_jsonl(f"{base}.avisos.jsonl", avisos)
    meta = {
        "fuente": FUENTE,
        "uso": "solo detectar AA nuevos para su descarga manual; el cuerpo no se guarda",
        "inicio": inicio.isoformat().replace("+00:00", "Z"),
        "peticion": {"metodo": "GET", "url": url, "user_agent": AGENTE_USUARIO},
        "respuesta": {"estado_http": respuesta.estado, "cabeceras": dict(respuesta.cabeceras),
                      "bytes": len(respuesta.cuerpo), "sha256": hashlib.sha256(respuesta.cuerpo).hexdigest(),
                      "intentos": respuesta.intentos,
                      "recibida": respuesta.recibida.isoformat().replace("+00:00", "Z")},
        "avisos_en_rss": len(avisos),
        "conocidos": len(conocidos),
        "nuevos": nuevos,
        "salida": {"fichero": fichero.ruta_relativa, "sha256": fichero.sha256},
    }
    fichero_meta = almacen.guardar_json(f"{base}.meta.json", meta)
    if nuevos:
        registro.warning("AA nuevos en el RSS, para descargar a mano: %s", ", ".join(nuevos))
    else:
        registro.info("RSS de CISA: %d AA, ninguno nuevo", len(avisos))
    return ResultadoRss(fichero, fichero_meta, tuple(nuevos))
