"""Pruebas de la lógica de la latencia."""

from __future__ import annotations

from typing import Any

from tfg_middleware.latencia.logica import marcas, resumen, tramos

ALERTA: dict[str, Any] = {
    "@timestamp": "2026-11-10T16:39:57.611Z",
    "event": {"created": "2026-11-10T16:39:58.792Z", "ingested": "2026-11-10T16:40:30.000000Z"},
}
CORRELACION: dict[str, Any] = {"event": {"created": "2026-11-10T16:40:30.250000Z"}}


def test_tramos_suman_el_total() -> None:
    t = tramos(ALERTA, CORRELACION)
    assert t["evento_wazuh"] == 1.181
    assert t["wazuh_indice"] == 31.208
    assert t["indice_correlacion"] == 0.25
    assert t["total"] == round(t["evento_wazuh"] + t["wazuh_indice"] + t["indice_correlacion"], 6)


def test_marca_que_falta_deja_el_tramo_vacio() -> None:
    sin_ingesta = {"@timestamp": ALERTA["@timestamp"], "event": {"created": ALERTA["event"]["created"]}}
    t = tramos(sin_ingesta, CORRELACION)
    assert t["wazuh_indice"] is None and t["indice_correlacion"] is None
    assert t["evento_wazuh"] == 1.181 and t["total"] is not None


def test_hora_sin_zona_o_ilegible_no_se_usa() -> None:
    m = marcas({"@timestamp": "2026-11-10T16:39:57", "event": {"created": "ayer"}}, {})
    assert m == {"evento": None, "wazuh": None, "indice": None, "correlacion": None}


def test_resumen_con_mediana_y_tramo_sin_medidas() -> None:
    filas = [{"evento_wazuh": 1.0, "wazuh_indice": None, "indice_correlacion": 0.2, "total": 10.0},
             {"evento_wazuh": 3.0, "wazuh_indice": None, "indice_correlacion": 0.4, "total": 30.0},
             {"evento_wazuh": 2.0, "wazuh_indice": None, "indice_correlacion": 0.3, "total": 20.0}]
    r = resumen(filas)
    assert r["evento_wazuh"] == {"n": 3, "min": 1.0, "mediana": 2.0, "max": 3.0}
    assert r["wazuh_indice"] == {"n": 0}
