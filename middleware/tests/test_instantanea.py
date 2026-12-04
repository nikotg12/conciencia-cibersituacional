"""Instantánea retrospectiva: ventana, filtros, duplicados, exportación mal formada y recogida.

Sin red: la exportación de ThreatFox y las páginas de OTX las sirve un servidor local con datos
inventados (IP de documentación de RFC 5737, dominios `.example`), con la estructura
observada en las respuestas reales.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import logging
import subprocess
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from conftest import ServidorGuionizado
from tfg_middleware.catalogo import Catalogo
from tfg_middleware.colectores.almacen import Almacen
from tfg_middleware.colectores.errores import ErrorFuente, ErrorHttp
from tfg_middleware.colectores.http import ClienteHttp
from tfg_middleware.colectores.instantanea import (
    NOMBRE_SUMAS,
    Ventana,
    filtrar_otx,
    filtrar_threatfox,
    nombre_instantanea,
    resumen_valores,
    tomar,
    valor_indicador,
)
from tfg_middleware.colectores.otx.normalizacion import Bruto
from tfg_middleware.colectores.secretos import Secreto
from tfg_middleware.colectores.threatfox import exportacion
from tfg_middleware.colectores.threatfox.normalizacion import Contexto as ContextoTF
from tfg_middleware.colectores.threatfox.recogida import normalizar_todos
from tfg_middleware.referencias import construir_geolocalizador

CLAVE_TF = "a1b2c3d4e5f6" * 4  # 48 caracteres, como la de ThreatFox
CLAVE_OTX = "0123456789abcdef" * 4
AHORA = datetime(2026, 11, 9, 19, 0, 0, 123456, tzinfo=UTC)
FIN = AHORA.replace(microsecond=0)
VENTANA = Ventana.hacia_atras(FIN, 30)  # 2026-10-10T19:00:00Z – 2026-11-09T19:00:00Z
GEO = construir_geolocalizador([["192.0.2.0", "192.0.2.255", "NL"], ["198.51.100.0", "198.51.100.255", "US"]])
BRUTO = Bruto("instantanea_x/otx/otx-subscribed.p001.json.gz", "c" * 64)
PULSO_A, PULSO_B, PULSO_C = "6af1c04bc9cb5773cc15b8b1", "6af1c04bc9cb5773cc15b8b2", "6af1c04bc9cb5773cc15b8b3"


# --- Datos de prueba -------------------------------------------------------------------------

def _registro_tf(valor: str, tipo: str, first_seen: str | None, **cambios: Any) -> dict[str, Any]:
    base = {"ioc_value": valor, "ioc_type": tipo, "threat_type": "botnet_cc", "malware": "win.prueba",
            "malware_alias": "Alias1,Alias2", "malware_printable": "Prueba", "first_seen_utc": first_seen,
            "last_seen_utc": None, "confidence_level": 75, "is_compromised": False, "reference": None,
            "tags": "uno, dos,uno", "anonymous": 0, "reporter": "alguien"}
    base.update(cambios)
    return base


def _json_exportacion() -> bytes:
    """Exportación con una clave repetida (100): se escribe a mano porque un dict no lo permite."""
    partes = [
        ("100", [_registro_tf("192.0.2.10:443", "ip:port", "2026-11-09 18:00:00")]),
        ("101", [_registro_tf("malo.example", "domain", "2026-10-10 19:00:00")]),  # justo en el inicio
        ("102", [_registro_tf("viejo.example", "domain", "2026-10-10 18:59:59")]),  # 1 s antes
        ("103", [_registro_tf("a" * 64, "sha256_hash", "2026-09-01 00:00:00")]),
        ("104", [_registro_tf("sinfecha.example", "domain", None)]),
        ("105", [_registro_tf("http://198.51.100.7/x", "url", "2026-11-01 10:00:00")]),
        ("106", [_registro_tf("futuro.example", "domain", "2026-11-09 19:00:01")]),  # 1 s después
        ("100", [_registro_tf("192.0.2.10:443", "ip:port", "2026-11-09 18:00:00")]),  # repetida
    ]
    return ("{" + ",".join(f'"{k}": {json.dumps(v)}' for k, v in partes) + "}").encode()


def _zip(miembros: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for nombre, datos in miembros.items():
            z.writestr(nombre, datos)
    return buffer.getvalue()


def _indicador(id_: int, valor: str, tipo: str, created: str | None) -> dict[str, Any]:
    return {"id": id_, "indicator": valor, "type": tipo, "created": created, "content": "", "title": "",
            "description": "", "expiration": None, "is_active": 1, "role": None}


def _pulso(id_: str, created: str, indicadores: list[dict[str, Any]]) -> dict[str, Any]:
    return {"id": id_, "name": f"Pulso {id_[-1]}", "description": "Texto de prueba.", "author_name": "AlienVault",
            "created": created, "modified": "2026-11-08T10:00:00.000000", "public": 1, "tlp": "white",
            "attack_ids": ["T1059.001"], "malware_families": [], "tags": [], "references": [],
            "more_indicators": False, "indicators": indicadores}


def _pulsos() -> list[dict[str, Any]]:
    return [
        # A: creado en la ventana; un indicador dentro, otro antes y el dominio que comparte con B.
        _pulso(PULSO_A, "2026-11-01T09:00:00.000000", [
            _indicador(1, "192.0.2.20", "IPv4", "2026-11-01T09:00:00"),
            _indicador(2, "192.0.2.21", "IPv4", "2026-09-01T09:00:00"),
            _indicador(77, "compartido.example", "domain", "2026-11-01T09:00:00"),
        ]),
        # B: creado antes, modificado en la ventana; conserva el indicador de dentro.
        _pulso(PULSO_B, "2026-09-01T09:00:00.000000", [
            _indicador(77, "compartido.example", "domain", "2026-11-02T09:00:00"),
            _indicador(3, "192.0.2.22", "IPv4", "2026-09-01T09:00:00"),
        ]),
        # C: todos sus indicadores son anteriores a la ventana: se queda fuera entero.
        _pulso(PULSO_C, "2026-09-01T09:00:00.000000", [_indicador(4, "192.0.2.23", "IPv4", "2026-09-01T09:00:00")]),
    ]


# --- Ventana ---------------------------------------------------------------------------------

def test_ventana_cerrada_por_los_dos_extremos() -> None:
    assert VENTANA.inicio == datetime(2026, 10, 10, 19, tzinfo=UTC) and VENTANA.fin == FIN
    assert VENTANA.posicion(VENTANA.inicio) == VENTANA.posicion(VENTANA.fin) == "dentro"
    assert VENTANA.posicion(VENTANA.inicio - timedelta(seconds=1)) == "antes"
    assert VENTANA.posicion(VENTANA.fin + timedelta(seconds=1)) == "despues"
    assert VENTANA.como_dict() == {"inicio": "2026-10-10T19:00:00.000Z", "fin": "2026-11-09T19:00:00.000Z", "dias": 30.0}


@pytest.mark.parametrize("dias", [0, 31, True, 1.5])
def test_ventana_rechaza_dias_fuera_de_rango(dias: Any) -> None:
    with pytest.raises(ValueError):
        Ventana.hacia_atras(FIN, dias)


def test_ventana_exige_utc() -> None:
    with pytest.raises(ValueError, match="UTC"):
        Ventana.hacia_atras(datetime(2026, 11, 9), 30)


def test_nombre_instantanea() -> None:
    assert nombre_instantanea(FIN) == "instantanea_20261109T190000Z"


# --- Exportación de ThreatFox ----------------------------------------------------------------

def test_adaptar_a_la_forma_de_get_iocs() -> None:
    e = exportacion.adaptar("100", _registro_tf("192.0.2.10:443", "ip:port", "2026-11-09 18:00:00",
                                                last_seen_utc="2026-11-09 18:30:00"))
    assert e["id"] == "100" and e["ioc"] == "192.0.2.10:443" and e["ioc_type"] == "ip:port"
    assert e["first_seen"] == "2026-11-09 18:00:00 UTC" and e["last_seen"] == "2026-11-09 18:30:00 UTC"
    assert e["tags"] == ["uno", "dos", "uno"] and e["confidence_level"] == 75
    assert "reporter" not in e and "anonymous" not in e
    assert exportacion.adaptar("1", _registro_tf("x.example", "domain", ""))["first_seen"] is None


def test_interpretar_junta_claves_repetidas_y_la_normalizacion_las_descarta() -> None:
    exp = exportacion.interpretar(_json_exportacion())
    assert exp.claves_repetidas == 1 and exp.total == 8 and len(exp.registros) == 7
    filtro = filtrar_threatfox(exp, VENTANA)
    ctx = ContextoTF(recogida=FIN, bruto_fichero="x", bruto_sha256="0" * 64, geo=GEO)
    documentos, descartes, resumen = normalizar_todos(filtro.elementos, ctx)
    assert [d["Enriquecimiento"]["id_fuente"] for d in documentos] == ["100", "101", "105"]
    assert sorted(d.motivo for d in descartes) == ["fecha_no_valida", "id_duplicado"]
    assert documentos[0]["tags"] == ["dos", "uno"]  # etiquetas sin repetir
    assert documentos[0]["threat"]["indicator"]["first_seen"] == "2026-11-09T18:00:00.000Z"
    assert "description" not in documentos[0]["threat"]["indicator"]  # sin threat_type_desc en la exportación


def test_filtro_threatfox_por_first_seen() -> None:
    filtro = filtrar_threatfox(exportacion.interpretar(_json_exportacion()), VENTANA)
    assert dict(filtro.posiciones) == {"dentro": 4, "antes": 2, "despues": 1, "sin_fecha": 1}
    assert [e["id"] for e in filtro.elementos] == ["100", "100", "101", "104", "105"]
    assert filtro.como_dict()["first_seen_min"] == "2026-09-01T00:00:00.000Z"
    assert filtro.como_dict()["first_seen_max"] == "2026-11-09T19:00:01.000Z"


def test_descomprimir_exportacion_valida() -> None:
    datos = _json_exportacion()
    assert exportacion.descomprimir(_zip({"full.json": datos})) == datos


@pytest.mark.parametrize("caso", ["truncado", "crc", "dos_miembros", "otro_nombre", "no_zip", "vacio"])
def test_descomprimir_rechaza_zip_mal_formado_o_truncado(caso: str) -> None:
    bueno = _zip({"full.json": _json_exportacion()})
    datos = {
        "truncado": bueno[: len(bueno) // 2],
        "crc": bueno.replace(b"viejo", b"VIEJO") if b"viejo" in bueno else _zip_con_crc_roto(),
        "dos_miembros": _zip({"full.json": b"{}", "otro.json": b"{}"}),
        "otro_nombre": _zip({"full.csv": b"x"}),
        "no_zip": b"<html>error</html>",
        "vacio": b"",
    }[caso]
    with pytest.raises(ErrorFuente):
        exportacion.descomprimir(datos)


def _zip_con_crc_roto() -> bytes:
    """ZIP sin compresión con un byte cambiado en los datos: el CRC ya no coincide."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as z:
        z.writestr("full.json", b'{"1": []}')
    datos = bytearray(buffer.getvalue())
    posicion = datos.index(b'{"1": []}')
    datos[posicion + 2] = ord("9")
    return bytes(datos)


def test_descomprimir_crc_roto() -> None:
    with pytest.raises(ErrorFuente, match="íntegro"):
        exportacion.descomprimir(_zip_con_crc_roto())


def test_descomprimir_rechaza_miembro_demasiado_grande(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(exportacion, "TAMANO_MAXIMO", 10)
    with pytest.raises(ErrorFuente, match="no se descomprime"):
        exportacion.descomprimir(_zip({"full.json": b"{" + b" " * 100 + b"}"}))


@pytest.mark.parametrize("datos", [
    b'{"100": [{"ioc_value": "x"', b"", b"[1, 2]", b'{"100": "no es lista", "101": 5}', b"\xff\xfe"])
def test_interpretar_rechaza_json_mal_formado_o_truncado(datos: bytes) -> None:
    with pytest.raises(ErrorFuente):
        exportacion.interpretar(datos)


def test_interpretar_cuenta_valores_raros_sin_fallar() -> None:
    exp = exportacion.interpretar(b'{"100": [{"ioc_value": "a.example"}], "101": "raro"}')
    assert list(exp.registros) == ["100"] and dict(exp.tipos_raros) == {"str": 1}


# --- OTX -------------------------------------------------------------------------------------

def test_filtro_otx_por_created_del_indicador() -> None:
    filtro = filtrar_otx([(p, BRUTO) for p in _pulsos()], VENTANA)
    assert [p["id"] for p, _ in filtro.pulsos] == [PULSO_A, PULSO_B]
    assert [[i["id"] for i in p["indicators"]] for p, _ in filtro.pulsos] == [[1, 77], [77]]
    assert filtro.como_dict() == {
        "pulsos": {"recibidos": 3, "conservados": 2, "sin_indicadores_en_ventana": 1, "creados_antes_de_la_ventana": 1},
        "indicadores": {"antes": 3, "dentro": 3},
    }


def test_filtro_otx_pulsos_sin_indicadores_y_fechas_raras() -> None:
    sin_ind_dentro = _pulso(PULSO_A, "2026-11-01T09:00:00.000000", [])
    sin_ind_fuera = _pulso(PULSO_B, "2026-09-01T09:00:00.000000", [])
    fecha_rara = _pulso(PULSO_C, "2026-09-01T09:00:00.000000", [_indicador(9, "192.0.2.9", "IPv4", "ayer"), "no"])
    sin_lista = {**_pulso(PULSO_C, "2026-11-01T09:00:00.000000", []), "indicators": None}
    filtro = filtrar_otx([(p, BRUTO) for p in (sin_ind_dentro, sin_ind_fuera, fecha_rara, sin_lista)], VENTANA)
    # Las fechas raras no se filtran: pasan para que la normalización las descarte con su motivo.
    assert [len(p["indicators"] or []) for p, _ in filtro.pulsos] == [0, 2, 0]
    assert filtro.pulsos_sin_indicadores_en_ventana == 1 and dict(filtro.indicadores) == {"sin_fecha": 2}


def test_valores_distintos_y_por_dia() -> None:
    def doc(tipo: str, first_seen: str, **ind: Any) -> dict[str, Any]:
        return {"threat": {"indicator": {"type": tipo, "first_seen": first_seen, **ind}}}

    docs = [doc("ipv4-addr", "2026-11-01T00:00:00.000Z", ip="192.0.2.1", port=80),
            doc("ipv4-addr", "2026-11-01T01:00:00.000Z", ip="192.0.2.1", port=443),
            doc("domain-name", "2026-11-02T00:00:00.000Z", url={"domain": "a.example"}),
            doc("domain-name", "2026-11-02T00:00:00.000Z", url={"domain": "a.example"}),
            doc("url", "2026-11-03T00:00:00.000Z", url={"original": "http://a.example/x", "domain": "a.example"}),
            doc("file", "2026-11-03T00:00:00.000Z", file={"hash": {"md5": "0" * 32}})]
    assert valor_indicador(docs[0]) == ("ipv4-addr", "192.0.2.1:80")
    assert valor_indicador(docs[5]) == ("file", "md5:" + "0" * 32)
    r = resumen_valores(docs)
    assert r["documentos"] == 6 and r["valores_distintos"] == 5
    assert r["por_tipo"]["domain-name"] == {"documentos": 2, "valores_distintos": 1}
    assert r["por_dia_first_seen"] == {"2026-11-01": 2, "2026-11-02": 2, "2026-11-03": 2}


# --- Cliente HTTP con la clave en la URL -----------------------------------------------------

def test_cliente_tacha_la_clave_de_la_url(servidor_http: ServidorGuionizado, caplog: pytest.LogCaptureFixture) -> None:
    servidor_http.respuestas = [(200, {}, b"bien"), (404, {}, b"no existe " + CLAVE_TF.encode())]
    cliente = ClienteHttp(permitir_http=True, espera_base=0.0, dormir=lambda s: None)
    url = f"{servidor_http.url}/v2/files/exports/{CLAVE_TF}/full.json.zip"
    with caplog.at_level(logging.DEBUG):
        r = cliente.get(url, secretos_en_url=[Secreto(CLAVE_TF)])
        with pytest.raises(ErrorHttp) as error:
            cliente.get(url, secretos_en_url=[Secreto(CLAVE_TF)])
    assert servidor_http.peticiones[0].ruta == f"/v2/files/exports/{CLAVE_TF}/full.json.zip"  # sí se envía
    assert r.url.endswith("/v2/files/exports/***/full.json.zip")
    assert CLAVE_TF not in str(error.value) and "***" in str(error.value)
    assert CLAVE_TF not in caplog.text and "/exports/***/" in caplog.text


# --- Instantánea completa contra un servidor local -------------------------------------------

def _pagina_otx(resultados: list[dict[str, Any]]) -> tuple[int, dict[str, str], bytes]:
    return 200, {"Content-Type": "application/json"}, json.dumps(
        {"count": len(resultados), "results": resultados, "previous": None, "next": None}).encode()


def _tomar(servidor: ServidorGuionizado, almacen: Almacen, catalogo: Catalogo):  # type: ignore[no-untyped-def]
    return tomar(cliente=ClienteHttp(permitir_http=True, espera_base=0.0, dormir=lambda s: None),
                 clave_threatfox=Secreto(CLAVE_TF), clave_otx=Secreto(CLAVE_OTX), almacen=almacen, dias=30,
                 catalogo=catalogo, geo=GEO,
                 url_threatfox=f"{servidor.url}/v2/files/exports/{{clave}}/full.json.zip",
                 url_base_otx=servidor.url, ahora=AHORA)


def _jsonl(ruta: Path) -> list[dict[str, Any]]:
    return [json.loads(l) for l in ruta.read_text(encoding="utf-8").splitlines()]


def test_instantanea_completa(servidor_http: ServidorGuionizado, tmp_path: Path, catalogo_minimo: Catalogo) -> None:
    zip_tf = _zip({"full.json": _json_exportacion()})
    pagina = _pagina_otx(_pulsos())
    servidor_http.respuestas = [(200, {"Content-Type": "application/zip", "ETag": '"e"'}, zip_tf), pagina]
    almacen = Almacen(tmp_path)
    r = _tomar(servidor_http, almacen, catalogo_minimo)
    assert r.errores == {} and r.nombre == "instantanea_20261109T190000Z"

    rutas = [p.ruta for p in servidor_http.peticiones]
    assert rutas == [f"/v2/files/exports/{CLAVE_TF}/full.json.zip",
                     "/api/v1/pulses/subscribed?limit=50&modified_since=2026-10-10T19%3A00%3A00"]
    assert {k.lower(): v for k, v in servidor_http.peticiones[1].cabeceras.items()}["x-otx-api-key"] == CLAVE_OTX

    carpeta = tmp_path / r.nombre
    nombres = sorted(p.relative_to(carpeta).as_posix() for p in carpeta.rglob("*") if p.is_file())
    assert nombres == [NOMBRE_SUMAS, "meta.json", "otx/descartes.jsonl", "otx/indicadores.jsonl",
                       "otx/otx-subscribed.p001.json.gz", "otx/textos.jsonl", "threatfox/descartes.jsonl",
                       "threatfox/indicadores.jsonl", "threatfox/threatfox-full.json.zip"]
    # Brutos: el ZIP tal cual y la página de OTX con gzip, que se descomprime en el cuerpo recibido.
    assert (carpeta / "threatfox/threatfox-full.json.zip").read_bytes() == zip_tf
    assert gzip.decompress((carpeta / "otx/otx-subscribed.p001.json.gz").read_bytes()) == pagina[2]

    tf = _jsonl(carpeta / "threatfox/indicadores.jsonl")
    assert [d["Enriquecimiento"]["id_fuente"] for d in tf] == ["100", "101", "105"]
    assert tf[0]["Enriquecimiento"]["recogida"] == {"modo": "instantanea", "id": r.nombre, "via": "exportacion_full_json"}
    assert tf[0]["threat"]["indicator"]["geo"] == {"country_iso_code": "NL"}
    assert tf[2]["Enriquecimiento"]["geo_origen"] == "anfitrion_url"
    assert sorted(d["Enriquecimiento"]["motivo_descarte"] for d in _jsonl(carpeta / "threatfox/descartes.jsonl")) == [
        "fecha_no_valida", "id_duplicado"]
    otx = _jsonl(carpeta / "otx/indicadores.jsonl")
    assert [(d["Enriquecimiento"]["otx"]["pulso_id"], d["Enriquecimiento"]["id_fuente"]) for d in otx] == [
        (PULSO_A, "1"), (PULSO_A, "77"), (PULSO_B, "77")]
    assert [t["otx"]["pulso_id"] for t in _jsonl(carpeta / "otx/textos.jsonl")] == [PULSO_A, PULSO_B]

    meta = json.loads((carpeta / "meta.json").read_text(encoding="utf-8"))
    assert meta["inicio"] == "2026-11-09T19:00:00.000Z" and meta["ventana"]["inicio"] == "2026-10-10T19:00:00.000Z"
    ftf, fotx = meta["feeds"]["threatfox"], meta["feeds"]["otx"]
    assert ftf["descarga"]["url"].endswith("/exports/***/full.json.zip") and ftf["descarga"]["cabeceras"]["etag"] == '"e"'
    assert ftf["bruto"]["sha256_full_json"] == hashlib.sha256(_json_exportacion()).hexdigest()
    assert ftf["exportacion"]["registros"] == 8 and ftf["exportacion"]["claves_repetidas"] == 1
    assert ftf["filtro"]["registros"] == {"antes": 2, "dentro": 4, "despues": 1, "sin_fecha": 1}
    assert ftf["valores"]["por_tipo"] == {"domain-name": {"documentos": 1, "valores_distintos": 1},
                                          "ipv4-addr": {"documentos": 1, "valores_distintos": 1},
                                          "url": {"documentos": 1, "valores_distintos": 1}}
    assert fotx["modified_since"] == "2026-10-10T19:00:00"
    assert fotx["filtro"]["pulsos"]["conservados"] == 2 and fotx["filtro"]["indicadores"] == {"antes": 3, "dentro": 3}
    assert fotx["valores"]["documentos"] == 3 and fotx["valores"]["valores_distintos"] == 2  # 77 en dos pulsos
    assert fotx["peticiones"][0]["bruto"]["sha256_sin_comprimir"] == hashlib.sha256(pagina[2]).hexdigest()
    assert r.resumen["otx"]["indicadores"] == 3 and r.resumen["threatfox"]["valores_distintos"] == 3

    # Manifiestos: el de la instantánea (sha256sum -c desde su carpeta) y el común del almacén.
    sumas = (carpeta / NOMBRE_SUMAS).read_text().splitlines()
    assert sorted(l.split("  ")[1] for l in sumas) == sorted(n for n in nombres if n != NOMBRE_SUMAS)
    for linea in sumas:
        sha, nombre = linea.split("  ")
        assert hashlib.sha256((carpeta / nombre).read_bytes()).hexdigest() == sha
    assert {f["fichero"] for f in meta["ficheros"]} == {n for n in nombres if n not in (NOMBRE_SUMAS, "meta.json")}
    assert almacen.verificar() == []
    for fichero in tmp_path.rglob("*"):
        if fichero.is_file() and fichero.suffix != ".gz":
            assert CLAVE_TF.encode() not in fichero.read_bytes() and CLAVE_OTX.encode() not in fichero.read_bytes()


def test_instantanea_con_exportacion_truncada_sigue_con_otx(servidor_http: ServidorGuionizado, tmp_path: Path,
                                                            catalogo_minimo: Catalogo) -> None:
    zip_tf = _zip({"full.json": _json_exportacion()})
    servidor_http.respuestas = [(200, {}, zip_tf[:-40]), _pagina_otx(_pulsos())]
    almacen = Almacen(tmp_path)
    r = _tomar(servidor_http, almacen, catalogo_minimo)
    assert list(r.errores) == ["threatfox"] and "truncada" in r.errores["threatfox"]
    carpeta = tmp_path / r.nombre
    assert (carpeta / "threatfox/threatfox-full.json.zip").read_bytes() == zip_tf[:-40]  # el bruto queda
    assert not (carpeta / "threatfox/indicadores.jsonl").exists()
    meta = json.loads((carpeta / "meta.json").read_text(encoding="utf-8"))
    assert "error" in meta["feeds"]["threatfox"] and meta["feeds"]["otx"]["valores"]["documentos"] == 3
    assert almacen.verificar() == []


def test_instantanea_con_exportacion_que_no_cubre_la_ventana(servidor_http: ServidorGuionizado, tmp_path: Path,
                                                             catalogo_minimo: Catalogo) -> None:
    reciente = json.dumps({"1": [_registro_tf("a.example", "domain", "2026-11-09 10:00:00")]}).encode()
    servidor_http.respuestas = [(200, {}, _zip({"full.json": reciente})), _pagina_otx([])]
    r = _tomar(servidor_http, Almacen(tmp_path), catalogo_minimo)
    assert "no cubre la ventana" in r.errores["threatfox"] and "otx" not in r.errores


def test_instantanea_con_fallo_http_de_otx(servidor_http: ServidorGuionizado, tmp_path: Path,
                                           catalogo_minimo: Catalogo) -> None:
    servidor_http.respuestas = [(200, {}, _zip({"full.json": _json_exportacion()})), (403, {}, b"no")]
    r = _tomar(servidor_http, Almacen(tmp_path), catalogo_minimo)
    assert list(r.errores) == ["otx"] and "403" in r.errores["otx"]
    assert r.resumen["threatfox"]["indicadores"] == 3


def test_main_sin_claves_falla_antes_de_la_red(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    from tfg_middleware.colectores.instantanea.__main__ import main

    monkeypatch.setenv("TFG_SECRETOS", str(tmp_path))
    anterior = os.umask(0o022)
    try:
        assert main(["--dias-atras", "30", "--sin-geo", "--destino", str(tmp_path)]) == 1
    finally:
        os.umask(anterior)
    assert list(tmp_path.iterdir()) == []


def test_main_rechaza_dias_fuera_de_rango() -> None:
    from tfg_middleware.colectores.instantanea.__main__ import main

    with pytest.raises(SystemExit):
        main(["--dias-atras", "31"])


def test_ayuda_del_subcomando() -> None:
    import sys

    salida = subprocess.run([sys.executable, "-m", "tfg_middleware.colectores.instantanea", "--help"],
                            capture_output=True, text=True, check=True, env={"PYTHONPATH": str(Path(__file__).parents[1] / "src")})
    assert "--dias-atras" in salida.stdout
