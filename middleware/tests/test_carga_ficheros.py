"""Selección de ficheros de la carga: orden de recogida y `--ultimas-horas`."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tfg_middleware.carga.__main__ import ficheros_en_orden
from tfg_middleware.carga.identificadores import ErrorCarga


def _jsonl(ruta: Path, marca: str | None) -> Path:
    """Fichero JSONL de una línea con ese `@timestamp` (vacío si `marca` es None)."""
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text("" if marca is None else json.dumps({"@timestamp": marca}) + "\n", encoding="utf-8")
    return ruta


@pytest.fixture
def datos(tmp_path: Path) -> Path:
    _jsonl(tmp_path / "instantanea_20261109T192318Z/threatfox/a.indicadores.jsonl", "2026-11-09T19:23:18.000Z")
    _jsonl(tmp_path / "threatfox/2026/11/12/b.indicadores.jsonl", "2026-11-12T10:10:05.000Z")
    _jsonl(tmp_path / "otx/2026/11/12/c.indicadores.jsonl", "2026-11-12T09:25:03.000Z")
    _jsonl(tmp_path / "otx/2026/11/12/d.indicadores.jsonl", None)  # vacío: nunca se carga
    return tmp_path


def test_sin_limite_todos_en_orden_de_recogida(datos: Path) -> None:
    assert [f.name for f in ficheros_en_orden(datos, "*indicadores.jsonl")] == [
        "a.indicadores.jsonl", "c.indicadores.jsonl", "b.indicadores.jsonl"]


def test_ultimas_horas_deja_fuera_la_instantanea(datos: Path) -> None:
    desde = datetime(2026, 11, 11, 11, 0, tzinfo=UTC)  # «las últimas 24 h» a las 11:00 del día 12
    assert [f.name for f in ficheros_en_orden(datos, "*indicadores.jsonl", desde)] == [
        "c.indicadores.jsonl", "b.indicadores.jsonl"]


def test_el_limite_es_inclusivo(datos: Path) -> None:
    desde = datetime(2026, 11, 12, 10, 10, 5, tzinfo=UTC)
    assert [f.name for f in ficheros_en_orden(datos, "*indicadores.jsonl", desde)] == ["b.indicadores.jsonl"]


def test_marca_sin_zona_o_no_iso_falla(tmp_path: Path) -> None:
    _jsonl(tmp_path / "x.indicadores.jsonl", "2026-11-12T10:10:05")
    with pytest.raises(ErrorCarga, match="sin zona"):
        ficheros_en_orden(tmp_path, "*indicadores.jsonl", datetime(2026, 11, 12, tzinfo=UTC))
    _jsonl(tmp_path / "x.indicadores.jsonl", "ayer")
    with pytest.raises(ErrorCarga, match="ISO 8601"):
        ficheros_en_orden(tmp_path, "*indicadores.jsonl", datetime(2026, 11, 12, tzinfo=UTC))
