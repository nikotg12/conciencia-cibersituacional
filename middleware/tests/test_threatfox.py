"""Colector de ThreatFox: normalización a ECS, descartes y recogida completa contra un servidor local.

Los registros imitan la estructura real de `get_iocs` (la de una respuesta de la API), con valores
inventados: IP de documentación (RFC 5737/3849) y dominios `.example`.
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from conftest import ServidorGuionizado
from tfg_middleware.colectores.almacen import NOMBRE_MANIFIESTO, Almacen
from tfg_middleware.colectores.errores import ErrorFuente, ErrorHttp
from tfg_middleware.colectores.http import ClienteHttp
from tfg_middleware.colectores.secretos import Secreto
from tfg_middleware.colectores.threatfox import Contexto, Descarte, interpretar, normalizar, recoger
from tfg_middleware.colectores.threatfox.normalizacion import fecha_threatfox, normalizar_dominio, separar_ip_puerto
from tfg_middleware.colectores.threatfox.recogida import cuerpo_peticion
from tfg_middleware.referencias import construir_geolocalizador

CLAVE = "0123456789abcdef" * 3
RECOGIDA = datetime(2026, 11, 9, 17, 30, 0, tzinfo=UTC)
GEO = construir_geolocalizador([["8.8.8.0", "8.8.8.255", "US"], ["192.0.2.0", "192.0.2.255", "NL"],
                              ["2001:db8::", "2001:db8::ffff", "DE"], ["2a00::", "2a00::ffff", "IE"]])
CTX = Contexto(recogida=RECOGIDA, bruto_fichero="threatfox/2026/11/09/x.json", bruto_sha256="a" * 64, geo=GEO)

BASE: dict[str, Any] = {
    "id": "2014657",
    "ioc": "192.0.2.10:4521",
    "threat_type": "botnet_cc",
    "threat_type_desc": "Indicator that identifies a botnet command&control server (C&C)",
    "ioc_type": "ip:port",
    "ioc_type_desc": "ip:port combination that is used for botnet Command&control (C&C)",
    "malware": "win.remcos",
    "malware_printable": "Remcos",
    "malware_alias": "RemcosRAT,Remvio,Socmer",
    "malware_malpedia": "https://malpedia.caad.fkie.fraunhofer.de/details/win.remcos",
    "confidence_level": 75,
    "is_compromised": False,
    "first_seen": "2026-11-04 16:34:05 UTC",
    "last_seen": None,
    "reference": "https://blog.example/informe",
    "reporter": "alias_de_alguien",
    "tags": ["RAT", "remcos", "RAT", " "],
}


def _registro(**cambios: Any) -> dict[str, Any]:
    r = copy.deepcopy(BASE)
    r.update(cambios)
    return r


def _documento(**cambios: Any) -> dict[str, Any]:
    resultado = normalizar(_registro(**cambios), CTX)
    assert not isinstance(resultado, Descarte), resultado
    return resultado[0]


def test_ip_puerto_completo() -> None:
    d = _documento()
    assert d["@timestamp"] == "2026-11-09T17:30:00.000Z"
    assert d["event"] == {"kind": "enrichment", "category": ["threat"], "type": ["indicator"],
                          "dataset": "threatfox.iocs", "created": "2026-11-09T17:30:00.000Z"}
    ind = d["threat"]["indicator"]
    assert ind == {
        "type": "ipv4-addr",
        "ip": "192.0.2.10",
        "port": 4521,
        "geo": {"country_iso_code": "NL"},
        "first_seen": "2026-11-04T16:34:05.000Z",
        "confidence": "High",
        "description": "Indicator that identifies a botnet command&control server (C&C)",
        "reference": "https://threatfox.abuse.ch/ioc/2014657/",
    }
    assert d["threat"]["feed"] == {"name": "ThreatFox", "reference": "https://threatfox.abuse.ch/"}
    assert d["threat"]["software"] == {
        "name": "Remcos",
        "alias": ["RemcosRAT", "Remvio", "Socmer"],
        "reference": "https://malpedia.caad.fkie.fraunhofer.de/details/win.remcos",
    }
    assert d["tags"] == ["RAT", "remcos"]
    enr = d["Enriquecimiento"]
    assert enr["metodo"] == "feed" and enr["fuente"] == "threatfox" and enr["id_fuente"] == "2014657"
    assert enr["confianza_fuente"] == 75 and enr["excluido_llm"] is True
    assert (enr["geo_origen"], enr["geo_resultado"], enr["geo_fuente"]) == ("indicador_ip", "con_pais", "DB-IP Country Lite 2026-11")
    assert enr["bruto"] == {"fichero": "threatfox/2026/11/09/x.json", "sha256": "a" * 64}
    assert enr["threatfox"] == {"ioc_type": "ip:port", "threat_type": "botnet_cc", "malware": "win.remcos",
                                "is_compromised": False, "referencia_externa": "https://blog.example/informe"}
    # Minimización: el alias de quien lo publicó no pasa al documento.
    assert "alias_de_alguien" not in json.dumps(d)


def test_ip_sin_pais_y_sin_geo() -> None:
    d = _documento(ioc="198.51.100.7:80")
    assert "geo" not in d["threat"]["indicator"] and "geo_fuente" not in d["Enriquecimiento"]
    assert (d["Enriquecimiento"]["geo_origen"], d["Enriquecimiento"]["geo_resultado"]) == ("indicador_ip", "sin_pais")
    sin_geo = normalizar(_registro(), Contexto(RECOGIDA, "b", "a" * 64, geo=None))
    assert not isinstance(sin_geo, Descarte) and "geo" not in sin_geo[0]["threat"]["indicator"]


def test_ipv6_con_corchetes() -> None:
    ind = _documento(ioc="[2001:DB8::0001]:443")["threat"]["indicator"]
    assert (ind["type"], ind["ip"], ind["port"], ind["geo"]) == ("ipv6-addr", "2001:db8::1", 443, {"country_iso_code": "DE"})


def test_dominio() -> None:
    d = _documento(ioc_type="domain", ioc="Malo.Example.", threat_type="payload_delivery")
    ind = d["threat"]["indicator"]
    assert ind["type"] == "domain-name" and ind["url"] == {"domain": "malo.example"}
    assert "ip" not in ind and "geo" not in ind  # no se resuelve


def test_url() -> None:
    ind = _documento(ioc_type="url", ioc="https://Malo.example:8443/a/b.php?x=1")["threat"]["indicator"]
    assert ind["type"] == "url"
    assert ind["url"] == {"original": "https://Malo.example:8443/a/b.php?x=1", "scheme": "https",
                          "domain": "malo.example", "port": 8443, "path": "/a/b.php"}
    ipv6 = _documento(ioc_type="url", ioc="http://[2001:db8::1]/x")["threat"]["indicator"]
    assert ipv6["url"]["domain"] == "[2001:db8::1]" and "ip" not in ipv6  # no se copia a threat.indicator.ip


@pytest.mark.parametrize(("tipo", "campo", "valor"), [
    ("md5_hash", "md5", "D41D8CD98F00B204E9800998ECF8427E"),
    ("sha1_hash", "sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
    ("sha256_hash", "sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
])
def test_hashes(tipo: str, campo: str, valor: str) -> None:
    ind = _documento(ioc_type=tipo, ioc=valor, threat_type="payload")["threat"]["indicator"]
    assert ind["type"] == "file" and ind["file"] == {"hash": {campo: valor.lower()}}


def test_fechas_confianza_y_software_desconocido() -> None:
    d = _documento(last_seen="2026-11-05 01:02:03 UTC", confidence_level=50,
                   malware_printable="Unknown malware", malware_alias=None, tags=None)
    assert d["threat"]["indicator"]["last_seen"] == "2026-11-05T01:02:03.000Z"
    assert d["threat"]["indicator"]["confidence"] == "Medium"
    assert "software" not in d["threat"] and "tags" not in d


def test_confianza_no_valida_queda_sin_especificar() -> None:
    resultado = normalizar(_registro(confidence_level="alta"), CTX)
    assert not isinstance(resultado, Descarte)
    documento, avisos = resultado
    assert documento["threat"]["indicator"]["confidence"] == "Not Specified"
    assert documento["Enriquecimiento"]["confianza_fuente"] is None and avisos.confianza_no_valida
    sin = normalizar(_registro(confidence_level=None), CTX)
    assert not isinstance(sin, Descarte) and sin[0]["threat"]["indicator"]["confidence"] == "Not Specified"
    assert not sin[1].confianza_no_valida


@pytest.mark.parametrize(("cambios", "motivo"), [
    ({"id": None}, "campo_ausente_o_no_valido"),
    ({"id": True}, "campo_ausente_o_no_valido"),
    ({"ioc": "  "}, "campo_ausente_o_no_valido"),
    ({"ioc_type": "ja3_fingerprint"}, "tipo_no_admitido"),
    ({"ioc": "192.0.2.10"}, "valor_no_valido"),  # sin puerto
    ({"ioc": "192.0.2.10:70000"}, "valor_no_valido"),
    ({"ioc": "2001:db8::1:443"}, "valor_no_valido"),  # IPv6 sin corchetes: ambiguo
    ({"ioc": "999.0.2.10:80"}, "valor_no_valido"),
    ({"ioc_type": "domain", "ioc": "sin-punto"}, "valor_no_valido"),
    ({"ioc_type": "domain", "ioc": "192.0.2.10"}, "valor_no_valido"),
    ({"ioc_type": "domain", "ioc": "mal dominio.example"}, "valor_no_valido"),
    ({"ioc_type": "url", "ioc": "javascript:alert(1)"}, "valor_no_valido"),
    ({"ioc_type": "url", "ioc": "https://a.example:99999/"}, "valor_no_valido"),
    ({"ioc_type": "sha256_hash", "ioc": "abc"}, "valor_no_valido"),
    ({"ioc_type": "md5_hash", "ioc": "z" * 32}, "valor_no_valido"),
    ({"first_seen": "04/11/2026"}, "fecha_no_valida"),
    ({"first_seen": None}, "fecha_no_valida"),
    ({"last_seen": 12345}, "fecha_no_valida"),
])
def test_descartes(cambios: dict[str, Any], motivo: str) -> None:
    resultado = normalizar(_registro(**cambios), CTX)
    assert isinstance(resultado, Descarte) and resultado.motivo == motivo
    doc = resultado.como_documento(CTX)
    assert doc["Enriquecimiento"]["motivo_descarte"] == motivo and doc["event"]["outcome"] == "failure"


def test_auxiliares() -> None:
    assert fecha_threatfox("2026-11-04 16:34:05 UTC") == "2026-11-04T16:34:05.000Z"
    assert str(separar_ip_puerto("192.0.2.1:0")[0]) == "192.0.2.1"
    with pytest.raises(ValueError):
        separar_ip_puerto("[192.0.2.1]:80")
    assert normalizar_dominio("bücher.example") == "xn--bcher-kva.example"


def test_interpretar() -> None:
    assert interpretar(b'{"query_status":"no_result","data":"Your search did not yield any results"}') == ("no_result", [])
    assert interpretar(b'{"query_status":"ok","data":[{"id":"1"}]}') == ("ok", [{"id": "1"}])
    for malo, texto in [(b"<html>", "no es JSON"), (b"[]", "query_status"),
                        (b'{"query_status":"unknown_auth_key"}', "unknown_auth_key"),
                        (b'{"query_status":"ok","data":{}}', "lista")]:
        with pytest.raises(ErrorFuente, match=texto):
            interpretar(malo)


def test_cuerpo_peticion() -> None:
    assert cuerpo_peticion(1) == b'{"query":"get_iocs","days":1}'
    for malo in (0, 8, True, "1"):
        with pytest.raises(ValueError):
            cuerpo_peticion(malo)  # type: ignore[arg-type]


# --- Recogida completa contra un servidor local ------------------------------------------------

def _respuesta_api(*registros: dict[str, Any]) -> bytes:
    return json.dumps({"query_status": "ok", "data": list(registros)}).encode()


def test_recogida_completa(servidor_http: ServidorGuionizado, tmp_path: Path) -> None:
    cuerpo = _respuesta_api(
        _registro(),
        _registro(id="2", ioc_type="domain", ioc="malo.example"),
        _registro(id="3", ioc="no-es-ip:80"),
        _registro(),  # id repetido
        _registro(id="4", ioc_type="sha256_hash", ioc="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                  confidence_level=50),
    )
    servidor_http.respuestas = [(503, {}, b""), (200, {"Content-Type": "application/json"}, cuerpo)]
    cliente = ClienteHttp(permitir_http=True, espera_base=0.0, dormir=lambda s: None)
    almacen = Almacen(tmp_path)
    r = recoger(cliente=cliente, clave=Secreto(CLAVE), almacen=almacen, dias=2, geo=GEO,
                url=servidor_http.url + "/api/v1/", ahora=RECOGIDA)

    # Una sola consulta lógica (dos intentos por el 503), con el cuerpo y las cabeceras esperadas.
    assert len(servidor_http.peticiones) == 2
    p = servidor_http.peticiones[-1]
    assert json.loads(p.cuerpo) == {"query": "get_iocs", "days": 2}
    assert p.cabeceras["Auth-Key"] == CLAVE and p.cabeceras["User-Agent"].startswith("tfg-middleware/0.1")

    base = "threatfox/2026/11/09/threatfox-get_iocs-20261109T173000.000000Z"
    assert r.bruto.ruta_relativa == f"{base}.json" and r.bruto.ruta.read_bytes() == cuerpo
    indicadores = [json.loads(l) for l in r.indicadores.ruta.read_text(encoding="utf-8").splitlines()]
    descartes = [json.loads(l) for l in r.descartes.ruta.read_text(encoding="utf-8").splitlines()]
    assert [d["Enriquecimiento"]["id_fuente"] for d in indicadores] == ["2014657", "2", "4"]
    assert sorted(d["Enriquecimiento"]["motivo_descarte"] for d in descartes) == ["id_duplicado", "valor_no_valido"]
    assert all(d["Enriquecimiento"]["bruto"]["sha256"] == r.bruto.sha256 for d in indicadores + descartes)

    meta = json.loads(r.meta.ruta.read_text(encoding="utf-8"))
    assert meta["peticion"]["cuerpo"] == {"query": "get_iocs", "days": 2}
    assert meta["respuesta"]["intentos"] == 2 and meta["respuesta"]["estado_http"] == 200
    assert meta["resumen"]["por_confianza"] == {"High": 2, "Medium": 1}
    assert meta["resumen"]["por_tipo_ecs"] == {"domain-name": 1, "file": 1, "ipv4-addr": 1}
    assert meta["resumen"]["motivos_descarte"] == {"id_duplicado": 1, "valor_no_valido": 1}
    assert meta["resumen"]["geolocalizacion"] == {"indicador_ip": {"candidatas": 1, "con_pais": 1}, "anfitrion_url": {"candidatas": 0}}
    assert meta["resumen"]["paises_principales"] == {"NL": 1}
    assert meta["referencias"]["uso_especial"] == ["iana-ipv4-special-registry-1.csv", "iana-ipv6-special-registry-1.csv"]
    assert meta["salida"]["indicadores"]["sha256"] == r.indicadores.sha256

    # La clave no aparece en ningún fichero del almacén.
    for fichero in tmp_path.rglob("*"):
        if fichero.is_file():
            assert CLAVE.encode() not in fichero.read_bytes(), fichero
    # Cuatro ficheros en el manifiesto, en el orden en que se escribieron, y todo cuadra.
    lineas = (tmp_path / NOMBRE_MANIFIESTO).read_text().splitlines()
    assert [l.split("  ")[1] for l in lineas] == [f"{base}.json", f"{base}.indicadores.jsonl",
                                                   f"{base}.descartes.jsonl", f"{base}.meta.json"]
    assert almacen.verificar() == []


def test_recogida_con_respuesta_no_valida_guarda_bruto_y_meta(servidor_http: ServidorGuionizado, tmp_path: Path) -> None:
    servidor_http.respuestas = [(200, {}, b'{"query_status":"illegal_days"}')]
    cliente = ClienteHttp(permitir_http=True)
    with pytest.raises(ErrorFuente, match="illegal_days"):
        recoger(cliente=cliente, clave=Secreto(CLAVE), almacen=Almacen(tmp_path), dias=1, geo=None,
                url=servidor_http.url + "/", ahora=RECOGIDA)
    nombres = sorted(p.name for p in (tmp_path / "threatfox/2026/11/09").iterdir())
    assert nombres == ["threatfox-get_iocs-20261109T173000.000000Z.json",
                       "threatfox-get_iocs-20261109T173000.000000Z.meta.json"]
    meta = json.loads((tmp_path / "threatfox/2026/11/09" / nombres[1]).read_text())
    assert "illegal_days" in meta["error"]


def test_recogida_con_clave_rechazada_no_escribe(servidor_http: ServidorGuionizado, tmp_path: Path) -> None:
    servidor_http.respuestas = [(401, {}, b'{"query_status":"unknown_auth_key"}')]
    with pytest.raises(ErrorHttp, match="unknown_auth_key"):
        recoger(cliente=ClienteHttp(permitir_http=True), clave=Secreto(CLAVE), almacen=Almacen(tmp_path),
                dias=1, geo=None, url=servidor_http.url + "/", ahora=RECOGIDA)
    assert list(tmp_path.iterdir()) == []


def test_main_sin_clave_falla_antes_de_la_red(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                             caplog: pytest.LogCaptureFixture) -> None:
    import os

    from tfg_middleware.colectores.threatfox.__main__ import main

    monkeypatch.setenv("TFG_SECRETOS", str(tmp_path))
    anterior = os.umask(0o022)
    try:
        assert main(["--dias", "1", "--sin-geo", "--destino", str(tmp_path)]) == 1
    finally:
        os.umask(anterior)
    assert "No se puede leer la clave de threatfox" in caplog.text
    with pytest.raises(SystemExit):
        main(["--dias", "8"])


# --- IP literal como anfitrión de una URL --------------------------------------------------------

def _uso_especial_iana() -> Any:
    """Extracto de los registros de IANA, con la misma lógica que los congelados."""
    from tfg_middleware.referencias import UsoEspecial, bloques_de_csv

    cabecera = ("Address Block,Name,RFC,Allocation Date,Termination Date,Source,Destination,Forwardable,"
                "Globally Reachable,Reserved-by-Protocol\n")
    v4 = cabecera + ("10.0.0.0/8,Private-Use,[RFC 1918],1996-02,N/A,True,True,True,False,False\n"
                     "192.0.2.0/24,Documentation (TEST-NET-1),[RFC 5737],2010-01,N/A,False,False,False,False,False\n"
                     "127.0.0.0/8,Loopback,x,1981-09,N/A,False [1],False [1],False [1],False [1],True\n")
    v6 = cabecera + "2001:db8::/32,Documentation,[RFC 3849],2004-07,N/A,False,False,False,False,False\n"
    return UsoEspecial(bloques_de_csv(v4) + bloques_de_csv(v6))


CTX_URL_IP = Contexto(recogida=RECOGIDA, bruto_fichero="b", bruto_sha256="a" * 64, geo=GEO,
                   uso_especial=_uso_especial_iana())


def _url(ioc: str, ctx: Contexto = CTX_URL_IP) -> dict[str, Any]:
    resultado = normalizar(_registro(ioc_type="url", ioc=ioc, threat_type="payload_delivery"), ctx)
    assert not isinstance(resultado, Descarte), resultado
    return resultado[0]


@pytest.mark.parametrize(("ioc", "dominio", "pais"), [
    ("http://8.8.8.8/descarga.exe", "8.8.8.8", "US"),
    ("https://8.8.8.8:8443/a", "8.8.8.8", "US"),  # con puerto
    ("http://[2A00::1]/x", "[2a00::1]", "IE"),  # IPv6 entre corchetes
    ("http://[2a00::1]:8080/x", "[2a00::1]", "IE"),
])
def test_url_con_ip_canonica_se_geolocaliza(ioc: str, dominio: str, pais: str) -> None:
    d = _url(ioc)
    ind = d["threat"]["indicator"]
    assert ind["type"] == "url" and ind["url"]["domain"] == dominio
    assert ind["geo"] == {"country_iso_code": pais}
    assert "ip" not in ind  # no se copia a threat.indicator.ip
    enr = d["Enriquecimiento"]
    assert (enr["geo_origen"], enr["geo_resultado"], enr["geo_fuente"]) == (
        "anfitrion_url", "con_pais", "DB-IP Country Lite 2026-11")


@pytest.mark.parametrize("ioc", [
    "http://3405803781/",  # entero (203.0.113.5)
    "http://0313.0.0.1/",  # octal
    "http://0xcb.0x0.0x71.0x5/",  # hexadecimal por partes
    "http://0xCB007105/x",  # hexadecimal entero (urllib lo pasa a minúsculas)
    "http://203.113.5/",  # menos de cuatro partes
    "http://08.8.8.8/",  # cero a la izquierda: ipaddress no lo acepta
])
def test_url_con_ip_ofuscada_no_se_geolocaliza(ioc: str) -> None:
    d = _url(ioc)
    assert "geo" not in d["threat"]["indicator"]
    enr = d["Enriquecimiento"]
    assert (enr["geo_origen"], enr["geo_resultado"]) == ("anfitrion_url", "ip_ofuscada")
    assert "geo_fuente" not in enr


@pytest.mark.parametrize("ioc", ["http://10.1.2.3/x", "http://192.0.2.10/x", "http://127.0.0.1:8080/",
                                 "http://[2001:db8::1]/x"])
def test_url_con_ip_de_uso_especial_no_se_geolocaliza(ioc: str) -> None:
    d = _url(ioc)
    # 192.0.2.0/24 y 2001:db8::/32 tienen país en el DB-IP sintético: aun así no se geolocalizan.
    assert "geo" not in d["threat"]["indicator"]
    assert (d["Enriquecimiento"]["geo_origen"], d["Enriquecimiento"]["geo_resultado"]) == (
        "anfitrion_url", "uso_especial")


def test_ip_puerto_de_uso_especial_tampoco() -> None:
    resultado = normalizar(_registro(ioc="192.0.2.10:443"), CTX_URL_IP)
    assert not isinstance(resultado, Descarte)
    d = resultado[0]
    assert "geo" not in d["threat"]["indicator"]
    assert (d["Enriquecimiento"]["geo_origen"], d["Enriquecimiento"]["geo_resultado"]) == (
        "indicador_ip", "uso_especial")


@pytest.mark.parametrize("ioc", ["http://malo.example/x", "http://8.8.8.8.example/", "http://1e100.example/",
                                 "http://xn--bcher-kva.example/"])
def test_url_con_nombre_no_se_geolocaliza_ni_se_resuelve(ioc: str) -> None:
    d = _url(ioc)
    assert "geo" not in d["threat"]["indicator"]
    assert not {"geo_origen", "geo_resultado", "geo_fuente"} & set(d["Enriquecimiento"])


def test_sin_geolocalizador_no_hay_campos_geo() -> None:
    ctx = Contexto(recogida=RECOGIDA, bruto_fichero="b", bruto_sha256="a" * 64, geo=None)
    for d in (_url("http://8.8.8.8/x", ctx), _url("http://3405803781/", ctx)):
        assert "geo" not in d["threat"]["indicator"] and "geo_origen" not in d["Enriquecimiento"]


def test_resumen_desglosado_por_origen(servidor_http: ServidorGuionizado, tmp_path: Path) -> None:
    cuerpo = _respuesta_api(
        _registro(id="1", ioc="8.8.8.8:80"),
        _registro(id="2", ioc="10.0.0.1:80"),
        _registro(id="3", ioc_type="url", ioc="http://8.8.8.8/a"),
        _registro(id="4", ioc_type="url", ioc="http://3405803781/"),
        _registro(id="5", ioc_type="url", ioc="http://[2001:db8::5]/"),
        _registro(id="6", ioc_type="url", ioc="http://malo.example/"),
        _registro(id="7", ioc="203.0.113.9:80"),  # fuera del extracto de IANA y del DB-IP sintético
    )
    servidor_http.respuestas = [(200, {}, cuerpo)]
    r = recoger(cliente=ClienteHttp(permitir_http=True), clave=Secreto(CLAVE), almacen=Almacen(tmp_path), dias=1,
                geo=GEO, uso_especial=_uso_especial_iana(), url=servidor_http.url + "/", ahora=RECOGIDA)
    assert r.resumen["geolocalizacion"] == {
        "indicador_ip": {"candidatas": 3, "con_pais": 1, "sin_pais": 1, "uso_especial": 1},
        "anfitrion_url": {"candidatas": 3, "con_pais": 1, "ip_ofuscada": 1, "uso_especial": 1},
    }
    assert r.resumen["paises_principales"] == {"US": 2}
