"""Geolocalización con DB-IP: búsqueda por rangos, ZZ, coherencia y manifiesto.

Las primeras pruebas usan un CSV pequeño hecho a mano; la última, la DB-IP congelada del SOC
(se salta si no está).
"""

from __future__ import annotations

import gzip
import hashlib
import os
from pathlib import Path

import pytest

from tfg_middleware.referencias import (
    FICHERO_DBIP,
    SHA256_MANIFIESTO,
    ErrorReferencia,
    cargar_dbip,
    construir_geolocalizador,
    leer_manifiesto,
)

FILAS = [
    ["0.0.0.0", "0.255.255.255", "ZZ"],
    ["1.0.0.0", "1.0.0.255", "AU"],
    ["1.0.1.0", "1.0.3.255", "CN"],
    ["8.8.8.0", "8.8.8.255", "US"],
    ["::", "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ZZ"],
    ["2001:db8::", "2001:db8::ffff", "ES"],
]


def test_busqueda_por_rangos() -> None:
    geo = construir_geolocalizador(FILAS)
    assert geo.rangos == (4, 2)
    assert geo.pais("1.0.0.0") == "AU"
    assert geo.pais("1.0.0.255") == "AU"
    assert geo.pais("1.0.2.7") == "CN"
    assert geo.pais("8.8.8.8") == "US"
    assert geo.pais("0.1.2.3") is None  # ZZ: sin país
    assert geo.pais("1.0.4.0") is None  # hueco entre rangos
    assert geo.pais("255.255.255.255") is None
    assert geo.pais("2001:db8::1") == "ES"
    assert geo.pais("2001:db8::1:0") is None
    assert geo.pais("::ffff:8.8.8.8") == "US"  # IPv4 mapeada
    with pytest.raises(ValueError):
        geo.pais("no-es-ip")


@pytest.mark.parametrize(
    "filas",
    [
        [["1.0.0.0", "1.0.0.255", "AU"], ["1.0.0.128", "1.0.1.255", "CN"]],  # solapado
        [["1.0.1.0", "1.0.1.255", "CN"], ["1.0.0.0", "1.0.0.255", "AU"]],  # desordenado
        [["1.0.0.9", "1.0.0.1", "AU"]],  # inicio > fin
        [["1.0.0.0", "::1", "AU"]],  # versiones distintas
        [["1.0.0.0", "1.0.0.255", "au"]],  # país en minúsculas
        [["1.0.0.0", "1.0.0.255"]],  # columnas
        [["1.0.0.x", "1.0.0.255", "AU"]],
    ],
)
def test_rechaza_datos_incoherentes(filas: list[list[str]]) -> None:
    with pytest.raises(ErrorReferencia):
        construir_geolocalizador(filas)


def _referencias_falsas(directorio: Path) -> str:
    """Crea un DB-IP pequeño y su manifiesto; devuelve el SHA256 del manifiesto."""
    datos = gzip.compress("".join(",".join(f) + "\n" for f in FILAS).encode("ascii"))
    (directorio / FICHERO_DBIP).write_bytes(datos)
    manifiesto = f"{hashlib.sha256(datos).hexdigest()}  {FICHERO_DBIP}\n".encode()
    (directorio / "MANIFIESTO.sha256").write_bytes(manifiesto)
    return hashlib.sha256(manifiesto).hexdigest()


def test_carga_con_manifiesto(tmp_path: Path) -> None:
    sha = _referencias_falsas(tmp_path)
    assert cargar_dbip(tmp_path, sha256_manifiesto=sha).pais("8.8.8.8") == "US"


def test_manifiesto_distinto_del_fijado(tmp_path: Path) -> None:
    _referencias_falsas(tmp_path)
    with pytest.raises(ErrorReferencia, match="se esperaba 3404b4af"):
        cargar_dbip(tmp_path)  # usa el SHA256 fijado del manifiesto real


def test_fichero_cambiado(tmp_path: Path) -> None:
    sha = _referencias_falsas(tmp_path)
    (tmp_path / FICHERO_DBIP).write_bytes(gzip.compress(b"1.0.0.0,1.0.0.255,AU\n"))
    with pytest.raises(ErrorReferencia, match="el manifiesto dice"):
        cargar_dbip(tmp_path, sha256_manifiesto=sha)


REFERENCIAS = Path(os.environ.get("TFG_REFERENCIAS") or "/opt/tfg/middleware/datos/referencias")


@pytest.mark.skipif(not (REFERENCIAS / FICHERO_DBIP).exists(), reason="DB-IP congelada no disponible")
def test_dbip_real_congelada() -> None:
    assert len(leer_manifiesto(REFERENCIAS, sha256_esperado=SHA256_MANIFIESTO)) == 9
    geo = cargar_dbip(REFERENCIAS)
    v4, v6 = geo.rangos
    # Cifras de la edición congelada: 732 796 rangos, 369 798 de IPv6.
    assert (v4 + v6, v6) == (732_796, 369_798)
    assert geo.pais("1.0.0.1") == "AU"  # primeras filas del CSV
    assert geo.pais("1.0.1.1") == "CN"
    assert geo.pais("10.10.10.20") is None  # laboratorio (privada)
    assert geo.pais("2000::1") == "CH"
