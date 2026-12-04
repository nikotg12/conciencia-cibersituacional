"""IoC del texto por expresiones regulares: IPv4, dominios, URL y hashes, tras el refang.

Reglas, deliberadamente simples:
- se aplica antes el `refang` (`1.2.3[.]4` → `1.2.3.4`, `hxxps` → `https`);
- **URL**: con esquema `http`, `https` o `ftp`; se quitan los signos de puntuación finales. Su
  anfitrión no se cuenta además como dominio ni como IP;
- **IPv4**: cuatro octetos válidos; solo direcciones globales (`ipaddress.is_global`, que sigue el
  registro de uso especial de IANA): se quitan las privadas, las de documentación, etc.;
- **dominio**: etiquetas de letras, cifras y guiones con un último nivel de 2–24 letras; se quitan
  los que terminan en una extensión de fichero habitual (`.exe`, `.dll`, `.ps1`…: en estos textos
  son nombres de fichero) y los de los propios editores (CISA, sus socios, MITRE y AlienVault);
- **hash**: secuencias hexadecimales aisladas de 32 (MD5), 40 (SHA-1) o 64 (SHA-256) caracteres.
Los valores se devuelven en minúsculas (salvo la ruta de las URL), sin repetir, en orden de aparición.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from tfg_middleware.texto.refang import refang

# Tipos con los nombres del STIX (los de CISA), para comparar en la evaluación.
IPV4, DOMINIO, URL, MD5, SHA1, SHA256 = "ipv4-addr", "domain-name", "url", "md5", "sha1", "sha256"
_HASH_POR_LONGITUD = {32: MD5, 40: SHA1, 64: SHA256}

# Dominios de los editores de los textos (y de sus enlaces de referencia): no son indicadores.
DOMINIOS_EDITORES = frozenset({
    "cisa.gov", "us-cert.gov", "fbi.gov", "ic3.gov", "nsa.gov", "ncsc.gov.uk", "cyber.gov.au", "cyber.gc.ca",
    "ncsc.govt.nz", "mitre.org", "alienvault.com", "levelblue.com",
})
# Revisión de la carga (`texto_indice`): valores de los avisos que no son indicadores (web de
# CISA, extensión de ransomware, genéricos, nombres de fichero y servicios legítimos: Cloudflare,
# GitHub, Google, el DNS de Google en un `ping`). Solo se aplica en la carga (`texto_indice`), no en
# `extraer_iocs`, para no cambiar la evaluación.
EXCLUIDOS_CARGA = frozenset({
    "stopransomware.gov", "with.safepay", "tor.onion", "netscan.lic",
    "104.26.2.223", "140.82.114.4", "185.199.108.133", "173.194.194.94", "8.8.8.8",
})
# Terminaciones que en los informes son extensiones de fichero, aunque algunas sean TLD (.zip, .sh).
EXTENSIONES = frozenset({
    "exe", "dll", "sys", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "hta", "lnk", "scr", "msi", "jar",
    "py", "sh", "pl", "rb", "php", "asp", "aspx", "jsp", "html", "htm", "xml", "json", "yaml", "yml", "ini",
    "cfg", "conf", "log", "txt", "csv", "dat", "tmp", "bin", "elf", "so", "zip", "rar", "gz", "tar", "iso",
    "img", "vhd", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "rtf", "png", "jpg",
    "gif", "db", "sql", "bak", "key", "pem", "crt", "pfx", "evtx", "dmp", "md",
})

_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`()\[\]{}|\\^]+", re.IGNORECASE)
_IPV4 = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
                   r"(?![\w-]|\.\d)")
_DOMINIO = re.compile(r"(?<![\w.@/-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-]|\.\w)",
                      re.IGNORECASE)
_HEX = re.compile(r"(?<![0-9a-z])[0-9a-f]{32,64}(?![0-9a-z])", re.IGNORECASE)
_PUNTUACION_FINAL = ".,;:!?'\""


@dataclass(frozen=True, slots=True)
class Ioc:
    tipo: str
    valor: str


def _es_editor(dominio: str) -> bool:
    return any(dominio == d or dominio.endswith("." + d) for d in DOMINIOS_EDITORES)


def _url_normalizada(url: str) -> str | None:
    """URL sin puntuación final, con esquema y anfitrión en minúsculas; None si es de un editor."""
    url = url.rstrip(_PUNTUACION_FINAL)
    esquema, _, resto = url.partition("://")
    anfitrion, barra, ruta = resto.partition("/")
    anfitrion = anfitrion.lower()
    if not anfitrion or _es_editor(anfitrion.split(":")[0].split("@")[-1]):
        return None
    return f"{esquema.lower()}://{anfitrion}{barra}{ruta}"


def extraer_iocs(texto: str) -> list[Ioc]:
    """IoC del texto, sin repetir, en orden de aparición (por tipo: URL, IP, dominio, hash)."""
    limpio = refang(texto)
    encontrados: list[Ioc] = []

    def anadir(tipo: str, valor: str) -> None:
        ioc = Ioc(tipo, valor)
        if ioc not in encontrados:
            encontrados.append(ioc)

    # 1. URL; después se borran del texto para no contar su anfitrión como dominio o IP.
    for coincidencia in _URL.finditer(limpio):
        if (url := _url_normalizada(coincidencia.group())) is not None:
            anadir(URL, url)
    sin_urls = _URL.sub(" ", limpio)

    for coincidencia in _IPV4.finditer(sin_urls):
        if ipaddress.ip_address(coincidencia.group()).is_global:
            anadir(IPV4, coincidencia.group())
    for coincidencia in _DOMINIO.finditer(sin_urls):
        dominio = coincidencia.group().lower()
        if dominio.rsplit(".", 1)[1] not in EXTENSIONES and not _es_editor(dominio):
            anadir(DOMINIO, dominio)
    for coincidencia in _HEX.finditer(sin_urls):
        valor = coincidencia.group().lower()
        if (tipo := _HASH_POR_LONGITUD.get(len(valor))) is not None:
            anadir(tipo, valor)
    return encontrados
