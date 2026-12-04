"""Pruebas de la normalización de alertas.

Las alertas de ejemplo copian la forma de las reales del indexador de Wazuh,
recortadas a los campos que importan.
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from typing import Any

import pytest

from tfg_middleware.alertas.normalizacion import (
    METODO_FIRMA,
    METODO_REGLA,
    METODO_SIN_TECNICA,
    OMITIDA,
    ErrorNormalizacion,
    flow_id_entero,
    hashes_sysmon,
    hora_iso,
    limpiar,
    normalizar,
)
from tfg_middleware.catalogo import Catalogo

AHORA = datetime(2026, 11, 12, 12, 0, tzinfo=UTC)

SURICATA_DNS: dict[str, Any] = {
    "id": "1793817088.123",
    "timestamp": "2026-11-04T16:51:30.699+0000",
    "agent": {"id": "000", "name": "wazuh.manager"},
    "rule": {"id": "86601", "level": 3, "groups": ["ids", "suricata"],
             "description": "Suricata: Alert - ET INFO Transportation Cargo Theft Domain in DNS Lookup"},
    "data": {
        "timestamp": "2026-11-04T16:51:28.841521+0000", "flow_id": "236609471032987.000000",
        "src_ip": "10.10.10.20", "src_port": "64738", "dest_ip": "10.10.10.10", "dest_port": "53",
        "proto": "UDP", "app_proto": "dns", "tx_id": "0",
        "dns": {"id": "31207", "type": "request", "tx_id": "0",
                "queries": [{"rrname": "Agreement-RC.com.", "rrtype": "A"}]},
        "alert": {"signature_id": "2069147", "signature": "ET INFO Transportation Cargo Theft Domain in DNS Lookup",
                  "metadata": {"mitre_technique_id": ["T1562.001"]}},
    },
}

SURICATA_C2: dict[str, Any] = {
    "id": "1794328798.274393",
    "timestamp": "2026-11-10T16:39:58.792+0000",
    "rule": {"id": "86601", "level": 3, "groups": ["ids", "suricata"], "description": "Suricata: Alert - TFG"},
    "data": {"timestamp": "2026-11-10T16:39:57.610611+0000", "flow_id": "1496657970367129.000000",
             "src_ip": "10.10.10.20", "src_port": "49674", "dest_ip": "203.0.113.10", "dest_port": "443",
             "proto": "TCP", "alert": {"signature_id": "1000001", "signature": "TFG intento de conexion"}},
}


def _sysmon(evento: str, eventdata: dict[str, Any], mitre: list[str] | None = None) -> dict[str, Any]:
    regla: dict[str, Any] = {"id": "100100", "level": 3, "groups": ["local", "sysmon"], "description": "Sysmon"}
    if mitre is not None:
        regla["mitre"] = {"id": mitre}
    return {
        "id": f"1794328835.{evento}",
        "timestamp": "2026-11-10T16:40:35.194+0000",
        "agent": {"id": "001", "name": "tfg-victima"},
        "rule": regla,
        "full_log": "{\"commandLine\": \"net user prueba Secreto.123 /add\"}",
        "data": {"win": {"system": {"eventID": evento, "channel": "Microsoft-Windows-Sysmon/Operational"},
                         "eventdata": {"utcTime": "2026-11-10 16:40:29.933", **eventdata}}},
    }


def test_suricata_dns(catalogo_minimo: Catalogo) -> None:
    n = normalizar(SURICATA_DNS, catalogo_minimo, ahora=AHORA)
    d = n.documento
    assert n.fuente == "suricata"
    assert n.id_documento == "suricata:236609471032987:31207:2069147"
    assert d["@timestamp"] == "2026-11-04T16:51:28.841521Z"  # hora del paquete
    assert d["event"]["created"] == "2026-11-04T16:51:30.699000Z"  # hora de Wazuh
    assert d["destination"] == {"ip": "10.10.10.10", "port": 53}
    assert d["dns"]["question"]["name"] == "agreement-rc.com"
    assert d["related"] == {"ip": ["10.10.10.10"], "hosts": ["agreement-rc.com"]}
    assert d["Enriquecimiento"]["observables"] == ["ip", "dominio"]
    assert d["Enriquecimiento"]["firma"] == {"id": "2069147", "nombre": SURICATA_DNS["data"]["alert"]["signature"]}


def test_suricata_retransmisiones_comparten_id(catalogo_minimo: Catalogo) -> None:
    otra = copy.deepcopy(SURICATA_DNS)
    otra["id"], otra["data"]["tx_id"], otra["data"]["dns"]["tx_id"] = "1793817090.999", "3", "3"
    assert normalizar(otra, catalogo_minimo).id_documento == normalizar(SURICATA_DNS, catalogo_minimo).id_documento
    # Otra firma sobre la misma consulta es otra alerta.
    otra["data"]["alert"]["signature_id"] = "2022918"
    assert normalizar(otra, catalogo_minimo).id_documento == "suricata:236609471032987:31207:2022918"


def test_suricata_tecnica_de_la_firma_traducida(catalogo_minimo: Catalogo) -> None:
    d = normalizar(SURICATA_DNS, catalogo_minimo).documento
    assert d["Enriquecimiento"]["metodo"] == METODO_FIRMA
    assert d["Enriquecimiento"]["tecnicas_originales"] == ["T1562.001"]
    assert d["threat"]["technique"]["id"] == ["T1685"]  # revoked-by
    assert d["Enriquecimiento"]["version_attack"] == catalogo_minimo.version


def test_suricata_c2_sin_dns_ni_tecnica(catalogo_minimo: Catalogo) -> None:
    n = normalizar(SURICATA_C2, catalogo_minimo)
    assert n.id_documento == "suricata:1496657970367129:-:1000001"
    assert n.documento["related"] == {"ip": ["203.0.113.10"]}
    assert n.documento["destination"] == {"ip": "203.0.113.10", "port": 443}
    assert n.documento["network"] == {"transport": "tcp"}
    assert n.documento["Enriquecimiento"]["metodo"] == METODO_SIN_TECNICA
    assert "threat" not in n.documento


def test_sysmon_22_dominio_y_rutas_limpias(catalogo_minimo: Catalogo) -> None:
    alerta = _sysmon("22", {"queryName": "WPAD", "image": "C:\\\\Program Files (x86)\\\\Edge\\\\msedge.exe"})
    n = normalizar(alerta, catalogo_minimo)
    assert n.fuente == "wazuh" and n.id_documento == "wazuh:1794328835.22"
    assert n.documento["dns"]["question"]["name"] == "wpad"
    assert n.documento["related"] == {"hosts": ["wpad"]}
    assert n.documento["process"]["executable"] == "C:\\Program Files (x86)\\Edge\\msedge.exe"
    assert n.documento["@timestamp"] == "2026-11-10T16:40:29.933000Z"  # utcTime de Sysmon


@pytest.mark.parametrize(("iniciada", "remota", "direccion"), [
    ("true", "198.51.100.7", "outbound"),
    ("false", "10.10.10.30", "inbound"),
])
def test_sysmon_3_ip_remota_segun_initiated(catalogo_minimo: Catalogo, iniciada: str, remota: str,
                                            direccion: str) -> None:
    if iniciada == "true":
        origen, destino = "10.10.10.20", "198.51.100.7"
    else:
        origen, destino = "10.10.10.30", "10.10.10.20"
    alerta = _sysmon("3", {"initiated": iniciada, "sourceIp": origen, "sourcePort": "49676",
                           "destinationIp": destino, "destinationPort": "18080", "protocol": "tcp",
                           "image": "&lt;unknown process&gt;"})
    d = normalizar(alerta, catalogo_minimo).documento
    assert d["related"] == {"ip": [remota]}
    assert d["network"] == {"direction": direccion, "transport": "tcp"}
    assert d["destination"]["port"] == 18080
    assert d["process"]["executable"] == "<unknown process>"


def test_sysmon_1_hashes_y_tecnica_de_la_regla(catalogo_minimo: Catalogo) -> None:
    alerta = _sysmon("1", {
        "hashes": "SHA1=A80C0C7FA18B61B33F34EBDFA6B5927DC6344FA8,MD5=040194D8B98280C088C5B435EDA3DD1F,"
                  "SHA256=15CD209C995B7D3009C91CA40892D5B8F1FB162F3E5F10716642EA278E8E0D7B,"
                  "IMPHASH=B0F049C014592B156EB1FA857E99CEB9",
        "ruleName": "technique_id=T1070,technique_name=Indicator Removal",
    }, mitre=["T1059.001"])
    d = normalizar(alerta, catalogo_minimo).documento
    assert d["file"]["hash"] == {
        "sha1": "a80c0c7fa18b61b33f34ebdfa6b5927dc6344fa8",
        "md5": "040194d8b98280c088c5b435eda3dd1f",
        "sha256": "15cd209c995b7d3009c91ca40892d5b8f1fb162f3e5f10716642ea278e8e0d7b",
    }
    assert len(d["related"]["hash"]) == 3
    assert d["Enriquecimiento"]["observables"] == ["hash"]
    # Técnica de rule.mitre, no del RuleName de Sysmon.
    assert d["Enriquecimiento"]["metodo"] == METODO_REGLA
    assert d["threat"]["technique"]["id"] == ["T1059"]
    assert d["threat"]["technique"]["subtechnique"]["id"] == ["T1059.001"]


def test_sin_traduccion_queda_sin_tecnica(catalogo_minimo: Catalogo) -> None:
    d = normalizar(_sysmon("13", {}, mitre=["T1064"]), catalogo_minimo).documento  # obsoleta
    assert d["Enriquecimiento"]["metodo"] == METODO_SIN_TECNICA
    assert d["Enriquecimiento"]["tecnicas_originales"] == ["T1064"]
    assert "threat" not in d


def test_otros_eventos_sin_observables(catalogo_minimo: Catalogo) -> None:
    defender = {
        "id": "1794328768.215365", "timestamp": "2026-11-10T16:39:28.999+0000",
        "rule": {"id": "62154", "level": 5, "groups": ["windows", "windows_defender"], "description": "Defender"},
        "data": {"win": {"system": {"eventID": "5007", "channel": "Microsoft-Windows-Windows Defender/Operational"},
                         "eventdata": {"new Value": "HKLM\\\\SOFTWARE\\\\x = 0x1"}}},
    }
    d = normalizar(defender, catalogo_minimo).documento
    assert d["Enriquecimiento"]["observables"] == []
    assert "related" not in d
    assert d["@timestamp"] == d["event"]["created"] == "2026-11-10T16:39:28.999000Z"
    # Tampoco Sysmon sin campos conocidos (p. ej., evento 13 del registro).
    assert normalizar(_sysmon("13", {"targetObject": "HKLM\\\\x"}), catalogo_minimo).observables == ()


def test_no_copia_linea_de_ordenes_ni_full_log(catalogo_minimo: Catalogo) -> None:
    orden = "net user prueba Secreto.123 /add"
    alerta = _sysmon("1", {"commandLine": orden, "parentCommandLine": "cmd.exe /c " + orden})
    alerta["rule"]["description"] = f"PSEXEC was used to execute: {orden}"
    d = normalizar(alerta, catalogo_minimo).documento
    texto = json.dumps(d, ensure_ascii=False)
    assert "Secreto.123" not in texto and "full_log" not in texto and "commandLine" not in texto
    assert d["rule"]["description"] == f"PSEXEC was used to execute: {OMITIDA}"


def test_alerta_sin_id_o_sin_hora(catalogo_minimo: Catalogo) -> None:
    with pytest.raises(ErrorNormalizacion):
        normalizar({"timestamp": "2026-11-10T16:39:28.999+0000"}, catalogo_minimo)
    with pytest.raises(ErrorNormalizacion):
        normalizar({"id": "1.2", "timestamp": "ayer"}, catalogo_minimo)


@pytest.mark.parametrize(("entrada", "salida"), [
    ("2026-11-10T16:39:58.792+0000", "2026-11-10T16:39:58.792000Z"),
    ("2026-11-10T16:39:57.610611+0000", "2026-11-10T16:39:57.610611Z"),
    ("2026-11-10 16:40:29.933", "2026-11-10T16:40:29.933000Z"),
    ("2026-11-10T17:00:00+0100", "2026-11-10T16:00:00.000000Z"),
    ("2026-11-10T16:00:00.5Z", "2026-11-10T16:00:00.500000Z"),
    ("no", None),
])
def test_hora_iso(entrada: str, salida: str | None) -> None:
    assert hora_iso(entrada) == salida


def test_auxiliares() -> None:
    assert flow_id_entero("1496657970367129.000000") == "1496657970367129"
    assert flow_id_entero(None) is None
    assert limpiar("&lt;unknown process&gt;") == "<unknown process>"
    assert hashes_sysmon("MD5=xyz,SHA256=") == {}
