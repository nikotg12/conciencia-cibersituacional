"""Pruebas de la lógica de la correlación por IoC.

Alertas e indicadores con la forma de los documentos reales de `tfg-alertas` y `tfg-indicadores`,
recortados a los campos que importan.
"""

from __future__ import annotations

from typing import Any

from tfg_middleware.correlacion.logica import (
    coincidencia,
    consulta_indicadores,
    documento,
    id_correlacion,
    observables,
    ultima_observacion,
)

ALERTA_DNS: dict[str, Any] = {
    "@timestamp": "2026-11-04T16:51:28.841Z",
    "rule": {"id": "100100", "level": 3},
    "agent": {"name": "tfg-victima"},
    "dns": {"question": {"name": "Agreement-RC.com"}},
    "related": {"hosts": ["Agreement-RC.com"]},
    "threat": {"technique": {"id": ["T1041"]}},
    "Enriquecimiento": {"fuente": "wazuh"},
}
ALERTA_C2: dict[str, Any] = {
    "@timestamp": "2026-11-10T16:51:34.588Z",
    "rule": {"id": "86601"},
    "destination": {"ip": "203.0.113.10", "port": 443},
    "related": {"ip": ["10.10.10.20", "203.0.113.10"]},
    "Enriquecimiento": {"fuente": "suricata"},
}
ALERTA_HASH: dict[str, Any] = {
    "@timestamp": "2026-11-07T17:08:14.189Z",
    "related": {"hash": ["DF9E41FF2CF7430B4A29B24BB86AB7B0", "1e3292a4c58708ca4e3a73b82db0e9ca4a2c1fc640526b9a14337a1a55a36aa7"]},
}

IND_DOMINIO: dict[str, Any] = {
    "threat": {
        "feed": {"name": "ThreatFox"},
        "software": {"name": "NetSupportManager RAT"},
        "indicator": {"type": "domain-name", "url": {"domain": "agreement-rc.com"},
                      "first_seen": "2026-11-04T09:32:34.000Z", "confidence": "High"},
    },
    "Enriquecimiento": {"fuente": "threatfox"},
}
IND_URL_MISMO_DOMINIO: dict[str, Any] = {
    "threat": {"indicator": {"type": "url", "url": {"domain": "agreement-rc.com", "full": "https://agreement-rc.com/x"}}},
}
IND_IP: dict[str, Any] = {
    "threat": {
        "feed": {"name": "AlienVault OTX"},
        "technique": {"id": ["T1071"], "name": ["Application Layer Protocol"]},
        "indicator": {"type": "ipv4-addr", "ip": "203.0.113.10", "geo": {"country_iso_code": "DE"},
                      "first_seen": "2026-11-01T00:00:00Z", "last_seen": "2026-11-09T00:00:00Z"},
    },
}
IND_HASH: dict[str, Any] = {
    "threat": {"indicator": {"type": "file", "file": {"hash": {"md5": "df9e41ff2cf7430b4a29b24bb86ab7b0"}}}},
}


def test_observables_por_tipo_en_minusculas() -> None:
    assert observables(ALERTA_DNS) == {"dominio": {"agreement-rc.com"}}
    assert observables(ALERTA_C2) == {"ip": {"10.10.10.20", "203.0.113.10"}}
    assert observables(ALERTA_HASH)["hash"] == {"df9e41ff2cf7430b4a29b24bb86ab7b0",
                                                "1e3292a4c58708ca4e3a73b82db0e9ca4a2c1fc640526b9a14337a1a55a36aa7"}
    assert observables({"related": {"ip": [], "hosts": [""]}}) == {}


def test_coincidencia_por_ip_dominio_y_hash() -> None:
    ip = coincidencia(ALERTA_C2, IND_IP)
    assert ip is not None and (ip.tipo, ip.campo_alerta, ip.valor) == ("ip", "related.ip", "203.0.113.10")
    dom = coincidencia(ALERTA_DNS, IND_DOMINIO)
    assert dom is not None and (dom.tipo, dom.valor) == ("dominio", "agreement-rc.com")
    hsh = coincidencia(ALERTA_HASH, IND_HASH)
    assert hsh is not None and (hsh.tipo, hsh.valor) == ("hash", "df9e41ff2cf7430b4a29b24bb86ab7b0")


def test_sin_coincidencia() -> None:
    assert coincidencia(ALERTA_C2, IND_DOMINIO) is None
    assert coincidencia(ALERTA_DNS, IND_IP) is None


def test_dominio_de_indicador_url_no_coincide() -> None:
    # El dominio de una URL es el del alojamiento: no se correlaciona.
    assert coincidencia(ALERTA_DNS, IND_URL_MISMO_DOMINIO) is None


def test_ultima_observacion_usa_first_seen_si_falta_last_seen() -> None:
    assert ultima_observacion(IND_IP) == "2026-11-09T00:00:00Z"
    assert ultima_observacion(IND_DOMINIO) == "2026-11-04T09:32:34.000Z"


def test_consulta_filtra_vigencia_y_tipo_de_dominio() -> None:
    cuerpo = consulta_indicadores({"dominio": {"b.com", "a.com"}, "hash": {"x"}}, "2026-10-05T00:00:00Z", 100)
    consulta = cuerpo["query"]["bool"]
    vigencia = consulta["filter"][0]["bool"]["should"]
    assert vigencia[0] == {"range": {"threat.indicator.last_seen": {"gte": "2026-10-05T00:00:00Z"}}}
    assert vigencia[1]["bool"]["filter"] == {"range": {"threat.indicator.first_seen": {"gte": "2026-10-05T00:00:00Z"}}}
    dominio = consulta["should"][0]["bool"]["filter"]
    assert dominio == [{"terms": {"threat.indicator.url.domain": ["a.com", "b.com"]}},
                       {"term": {"threat.indicator.type": "domain-name"}}]
    # Un término por campo de hash (md5, sha1, sha256).
    assert len(consulta["should"]) == 4 and consulta["minimum_should_match"] == 1


def test_documento_copia_pais_feed_familia_y_tecnica() -> None:
    encontrada = coincidencia(ALERTA_C2, IND_IP)
    assert encontrada is not None
    doc = documento("suricata:1:-:1000001", ALERTA_C2, "otx:p:1", IND_IP, encontrada, "2026-11-12T12:00:00.000000Z")
    assert doc["@timestamp"] == ALERTA_C2["@timestamp"]
    assert doc["event"]["created"] == "2026-11-12T12:00:00.000000Z"
    assert doc["event"]["id"] == id_correlacion("suricata:1:-:1000001", "otx:p:1") == "suricata:1:-:1000001|otx:p:1"
    enr = doc["threat"]["enrichments"]
    assert enr["matched"] == {"atomic": "203.0.113.10", "field": "related.ip", "type": "indicator_match_rule",
                              "id": "otx:p:1", "index": "tfg-indicadores", "occurred": ALERTA_C2["@timestamp"]}
    assert enr["indicator"]["geo"] == {"country_iso_code": "DE"}
    assert enr["indicator"]["last_seen"] == "2026-11-09T00:00:00Z"
    assert doc["threat"]["feed"] == {"name": "AlienVault OTX"}
    assert doc["threat"]["technique"]["id"] == ["T1071"]
    assert doc["destination"] == {"ip": "203.0.113.10", "port": 443}
    assert doc["Enriquecimiento"]["tipo_coincidencia"] == "ip"


def test_documento_con_familia_y_sin_pais() -> None:
    encontrada = coincidencia(ALERTA_DNS, IND_DOMINIO)
    assert encontrada is not None
    doc = documento("wazuh:1", ALERTA_DNS, "threatfox:2014101", IND_DOMINIO, encontrada, "2026-11-12T12:00:00Z")
    assert doc["threat"]["software"] == {"name": "NetSupportManager RAT"}
    assert "geo" not in doc["threat"]["enrichments"]["indicator"]
    assert doc["Enriquecimiento"]["tecnicas_alerta"] == ["T1041"]
