"""Direcciones IP de uso especial según los registros de IANA congelados.

Ficheros: `iana-ipv4-special-registry-1.csv` e `iana-ipv6-special-registry-1.csv` (comprobados
contra el manifiesto `3404b4af…`). Es el mismo conjunto offline que se usa para la cota superior de
la precisión y, además, para no geolocalizar esas direcciones.

Criterio: una dirección es de uso especial si el **bloque más específico** del registro que la
contiene tiene *Globally Reachable* = `False` (con o sin nota, p. ej. `False [1]`). Hace falta el
más específico porque hay bloques anidados con valores distintos: `2001::/23` es `False [1]`,
pero `2001:4:112::/48` (AS112-v6), dentro de él, es `True`. Los bloques con el campo vacío o `N/A`
(obsoletos, Teredo, 6to4) no cuentan como de uso especial.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import logging
import re
from collections.abc import Iterable
from pathlib import Path

from tfg_middleware.referencias.manifiesto import SHA256_MANIFIESTO, ErrorReferencia, verificar_fichero

registro = logging.getLogger(__name__)

FICHEROS_IANA = ("iana-ipv4-special-registry-1.csv", "iana-ipv6-special-registry-1.csv")
_NOTA = re.compile(r"\s*\[\d+\]\s*$")  # «192.0.0.0/24 [2]», «False [1]»

Red = ipaddress.IPv4Network | ipaddress.IPv6Network


class UsoEspecial:
    """Consulta de si una IP pertenece a un bloque de uso especial no alcanzable globalmente."""

    def __init__(self, bloques: Iterable[tuple[Red, bool]]) -> None:
        # Ordenados del más específico al más general: el primero que contiene la IP decide.
        self._bloques = sorted(bloques, key=lambda b: b[0].prefixlen, reverse=True)

    @property
    def bloques(self) -> int:
        return len(self._bloques)

    def es_especial(self, ip: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        direccion = ipaddress.ip_address(ip) if isinstance(ip, str) else ip
        for red, no_global in self._bloques:
            if red.version == direccion.version and direccion in red:
                return no_global
        return False


def bloques_de_csv(texto: str, *, origen: str = "memoria") -> list[tuple[Red, bool]]:
    """Lee un registro de IANA (CSV con cabecera) y devuelve (bloque, no alcanzable globalmente)."""
    lector = csv.DictReader(io.StringIO(texto))
    if lector.fieldnames is None or not {"Address Block", "Globally Reachable"} <= set(lector.fieldnames):
        raise ErrorReferencia(f"{origen}: faltan las columnas Address Block o Globally Reachable")
    bloques: list[tuple[Red, bool]] = []
    for numero, fila in enumerate(lector, 2):
        alcanzable = _NOTA.sub("", (fila["Globally Reachable"] or "").strip())
        no_global = alcanzable == "False"
        for texto_bloque in (fila["Address Block"] or "").split(","):
            texto_bloque = _NOTA.sub("", texto_bloque.strip())
            try:
                bloques.append((ipaddress.ip_network(texto_bloque), no_global))
            except ValueError as error:
                raise ErrorReferencia(f"{origen}, línea {numero}: bloque no válido {texto_bloque!r} ({error})") from None
    if not bloques:
        raise ErrorReferencia(f"{origen}: registro vacío")
    return bloques


def cargar_uso_especial(directorio: Path | None = None, *,
                        sha256_manifiesto: str | None = SHA256_MANIFIESTO) -> UsoEspecial:
    """Carga los dos registros de IANA tras comprobarlos contra el manifiesto."""
    bloques: list[tuple[Red, bool]] = []
    for nombre in FICHEROS_IANA:
        ruta = verificar_fichero(nombre, directorio, sha256_manifiesto=sha256_manifiesto)
        try:
            texto = ruta.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise ErrorReferencia(f"No se puede leer {ruta}: {error}") from None
        bloques.extend(bloques_de_csv(texto, origen=str(ruta)))
    resultado = UsoEspecial(bloques)
    registro.info("Registros de uso especial de IANA cargados: %d bloques (%d no alcanzables globalmente)",
                  resultado.bloques, sum(1 for _, n in bloques if n))
    return resultado
