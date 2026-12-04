"""Geolocalización por país con DB-IP IP to Country Lite 2026-11 (CC BY 4.0, atribución a DB-IP.com).

Criterio: **solo IP y solo país**; no se resuelven dominios. El CSV
(`inicio,fin,país`, IPv4 e IPv6, sin cabecera) se carga en memoria en dos listas ordenadas por
versión y se busca con bisección. Al cargarlo se comprueba que los rangos estén ordenados y no
se solapen: con rangos dudosos un país podría salir mal sin que nadie lo note.

El código `ZZ` de DB-IP (rango sin país: reservado o desconocido) se devuelve como `None`.
"""

from __future__ import annotations

import bisect
import csv
import gzip
import io
import ipaddress
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from tfg_middleware.referencias.manifiesto import SHA256_MANIFIESTO, ErrorReferencia, verificar_fichero

registro = logging.getLogger(__name__)

FICHERO_DBIP = "dbip-country-lite-2026-11.csv.gz"
ATRIBUCION_DBIP = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
_SIN_PAIS = "ZZ"
_PATRON_PAIS = re.compile(r"[A-Z]{2}")


@dataclass(frozen=True, slots=True)
class _Tabla:
    inicios: list[int]
    finales: list[int]
    paises: list[str]


class Geolocalizador:
    """Consulta de país por dirección IP (inmutable una vez construido)."""

    def __init__(self, v4: _Tabla, v6: _Tabla, *, origen: str) -> None:
        self._tablas = {4: v4, 6: v6}
        self.origen = origen

    @property
    def rangos(self) -> tuple[int, int]:
        """Número de rangos (IPv4, IPv6)."""
        return len(self._tablas[4].inicios), len(self._tablas[6].inicios)

    def pais(self, ip: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
        """Código ISO 3166-1 alfa-2 del país de `ip`, o `None` si no tiene país en DB-IP.

        Una dirección IPv4 mapeada en IPv6 (`::ffff:1.2.3.4`) se busca como IPv4.
        Lanza `ValueError` si `ip` no es una dirección válida.
        """
        direccion = ipaddress.ip_address(ip) if isinstance(ip, str) else ip
        if isinstance(direccion, ipaddress.IPv6Address) and direccion.ipv4_mapped is not None:
            direccion = direccion.ipv4_mapped
        tabla = self._tablas[direccion.version]
        valor = int(direccion)
        posicion = bisect.bisect_right(tabla.inicios, valor) - 1
        if posicion < 0 or valor > tabla.finales[posicion]:
            return None
        pais = tabla.paises[posicion]
        return None if pais == _SIN_PAIS else pais


def construir_geolocalizador(filas: Iterable[list[str]], *, origen: str = "memoria") -> Geolocalizador:
    """Construye el geolocalizador a partir de filas `[inicio, fin, país]` ya ordenadas."""
    datos: dict[int, tuple[list[int], list[int], list[str]]] = {4: ([], [], []), 6: ([], [], [])}
    for numero, fila in enumerate(filas, 1):
        if len(fila) != 3:
            raise ErrorReferencia(f"{origen}, fila {numero}: se esperaban 3 columnas, hay {len(fila)}")
        try:
            inicio, fin = ipaddress.ip_address(fila[0]), ipaddress.ip_address(fila[1])
        except ValueError as error:
            raise ErrorReferencia(f"{origen}, fila {numero}: {error}") from None
        pais = fila[2]
        if inicio.version != fin.version or int(inicio) > int(fin):
            raise ErrorReferencia(f"{origen}, fila {numero}: rango incoherente {fila[0]}–{fila[1]}")
        if not _PATRON_PAIS.fullmatch(pais):
            raise ErrorReferencia(f"{origen}, fila {numero}: código de país no válido {pais!r}")
        inicios, finales, paises = datos[inicio.version]
        if finales and int(inicio) <= finales[-1]:
            raise ErrorReferencia(f"{origen}, fila {numero}: rango desordenado o solapado ({fila[0]})")
        inicios.append(int(inicio))
        finales.append(int(fin))
        paises.append(pais)
    return Geolocalizador(_Tabla(*datos[4]), _Tabla(*datos[6]), origen=origen)


def cargar_dbip(directorio: Path | None = None, *, nombre: str = FICHERO_DBIP,
                sha256_manifiesto: str | None = SHA256_MANIFIESTO) -> Geolocalizador:
    """Carga DB-IP desde las referencias congeladas, tras comprobar manifiesto y fichero."""
    ruta = verificar_fichero(nombre, directorio, sha256_manifiesto=sha256_manifiesto)
    try:
        with gzip.open(ruta, "rb") as comprimido:
            texto = io.TextIOWrapper(comprimido, encoding="ascii", newline="")
            geo = construir_geolocalizador(csv.reader(texto), origen=str(ruta))
    except (OSError, EOFError, UnicodeDecodeError, csv.Error) as error:
        raise ErrorReferencia(f"No se puede leer {ruta}: {error}") from None
    v4, v6 = geo.rangos
    registro.info("DB-IP cargada: %s (%d rangos IPv4, %d IPv6)", ruta.name, v4, v6)
    return geo
