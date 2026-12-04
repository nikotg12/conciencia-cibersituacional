"""Almacén: manifiesto SHA256, sin sobrescribir, permisos y verificación."""

from __future__ import annotations

import hashlib
import json
import stat
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from tfg_middleware.colectores.almacen import NOMBRE_MANIFIESTO, Almacen, json_canonico
from tfg_middleware.colectores.errores import ErrorColector

INSTANTE = datetime(2026, 11, 9, 17, 8, 29, 123456, tzinfo=UTC)


def test_rutas_por_fecha_utc() -> None:
    assert Almacen.carpeta_del_dia("threatfox", INSTANTE) == "threatfox/2026/11/09"
    assert Almacen.sello(INSTANTE) == "20261109T170829.123456Z"
    with pytest.raises(ValueError):
        Almacen.carpeta_del_dia("threatfox", INSTANTE.replace(tzinfo=None))
    with pytest.raises(ValueError):
        Almacen.carpeta_del_dia("threatfox", INSTANTE.astimezone(timezone(timedelta(hours=1))))


def test_guarda_y_anota_en_el_manifiesto(tmp_path: Path) -> None:
    almacen = Almacen(tmp_path)
    g = almacen.guardar_bytes("threatfox/2026/11/09/a.json", b'{"x":1}')
    assert g.ruta.read_bytes() == b'{"x":1}'
    assert g.sha256 == hashlib.sha256(b'{"x":1}').hexdigest() and g.bytes == 7
    j = almacen.guardar_jsonl("threatfox/2026/11/09/a.jsonl", [{"b": 2, "a": "ñ"}, {"c": None}])
    assert j.ruta.read_text(encoding="utf-8") == '{"a":"ñ","b":2}\n{"c":null}\n'
    lineas = (tmp_path / NOMBRE_MANIFIESTO).read_text(encoding="utf-8").splitlines()
    # Formato de sha256sum: «<sha256>  <ruta>», comprobable con «sha256sum -c» desde la raíz.
    assert lineas == [f"{g.sha256}  threatfox/2026/11/09/a.json", f"{j.sha256}  threatfox/2026/11/09/a.jsonl"]
    assert almacen.verificar() == []


def test_permisos_aunque_la_umask_sea_abierta(tmp_path: Path) -> None:
    import os

    anterior = os.umask(0o000)
    try:
        g = Almacen(tmp_path).guardar_bytes("f/2026/11/09/a.json", b"1")
    finally:
        os.umask(anterior)
    assert stat.S_IMODE(g.ruta.stat().st_mode) == 0o640
    assert stat.S_IMODE((tmp_path / "f").stat().st_mode) == 0o750
    assert stat.S_IMODE((tmp_path / "f/2026/11/09").stat().st_mode) == 0o750
    assert stat.S_IMODE((tmp_path / NOMBRE_MANIFIESTO).stat().st_mode) == 0o640


def test_no_sobrescribe_ni_deja_temporales(tmp_path: Path) -> None:
    almacen = Almacen(tmp_path)
    almacen.guardar_bytes("f/a.json", b"1")
    with pytest.raises(ErrorColector, match="no sobrescribe"):
        almacen.guardar_bytes("f/a.json", b"2")
    assert (tmp_path / "f/a.json").read_bytes() == b"1"
    assert sorted(p.name for p in (tmp_path / "f").iterdir()) == ["a.json"]
    assert len((tmp_path / NOMBRE_MANIFIESTO).read_text().splitlines()) == 1


@pytest.mark.parametrize("ruta", ["../fuera.json", "/etc/x", "", "a/../../b", NOMBRE_MANIFIESTO, "f/MANIFIESTO.sha256"])
def test_rutas_no_validas(tmp_path: Path, ruta: str) -> None:
    with pytest.raises(ErrorColector):
        Almacen(tmp_path).guardar_bytes(ruta, b"1")


def test_raiz_inexistente(tmp_path: Path) -> None:
    with pytest.raises(ErrorColector, match="No existe la raíz"):
        Almacen(tmp_path / "no").guardar_bytes("a.json", b"1")


def test_verificar_detecta_cambios(tmp_path: Path) -> None:
    almacen = Almacen(tmp_path)
    almacen.guardar_bytes("f/a.json", b"1")
    almacen.guardar_bytes("f/b.json", b"2")
    (tmp_path / "f/a.json").chmod(0o600)
    (tmp_path / "f/a.json").write_bytes(b"cambiado")
    (tmp_path / "f/b.json").unlink()
    (tmp_path / "f/intruso.json").write_bytes(b"3")
    assert almacen.verificar() == [
        "f/a.json: SHA256 distinto del manifiesto",
        "f/b.json: falta en el disco",
        "f/intruso.json: no está en el manifiesto",
    ]


def test_json_canonico_estable() -> None:
    assert json_canonico({"b": [1, 2], "a": {"d": 1, "c": "é"}}) == '{"a":{"c":"é","d":1},"b":[1,2]}'
    with pytest.raises(ValueError):
        json_canonico({"x": float("nan")})


def test_guardar_json_legible(tmp_path: Path) -> None:
    g = Almacen(tmp_path).guardar_json("f/m.json", {"b": 1, "a": "ñ"})
    assert json.loads(g.ruta.read_text(encoding="utf-8")) == {"a": "ñ", "b": 1}
    assert g.ruta.read_text(encoding="utf-8").endswith("}\n")
