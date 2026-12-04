"""Colector de OTX: pulsos, técnicas, indicadores a ECS, textos y recogida contra un servidor local.

Los pulsos imitan la estructura real de `/api/v1/pulses/subscribed` con
valores inventados: IP de documentación (RFC 5737/3849), dominios `.example` y técnicas del STIX
mínimo de las pruebas (`tests/datos/stix_minimo.json`).
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from conftest import ServidorGuionizado
from tfg_middleware.catalogo import Catalogo
from tfg_middleware.colectores.almacen import NOMBRE_MANIFIESTO, Almacen
from tfg_middleware.colectores.errores import ErrorFuente, ErrorHttp
from tfg_middleware.colectores.http import ClienteHttp
from tfg_middleware.colectores.otx import (
    ORIGEN_TEXTO,
    Bruto,
    Contexto,
    Descarte,
    Pulso,
    analizar_pulso,
    interpretar_pagina,
    normalizar_indicador,
    normalizar_pulsos,
    recoger,
)
from tfg_middleware.colectores.otx import recogida as modulo_recogida
from tfg_middleware.colectores.otx.normalizacion import (
    campos_attack,
    documento_texto,
    fecha_otx,
    identificadores_attack,
)
from tfg_middleware.colectores.otx.recogida import mismo_recurso, modified_since
from tfg_middleware.colectores.secretos import Secreto
from tfg_middleware.catalogo import traducir_identificadores
from tfg_middleware.referencias import construir_geolocalizador

CLAVE = "0123456789abcdef" * 4  # 64 hexadecimales, como la de OTX
RECOGIDA = datetime(2026, 11, 9, 18, 0, 0, tzinfo=UTC)
GEO = construir_geolocalizador([["192.0.2.0", "192.0.2.255", "NL"], ["198.51.100.0", "198.51.100.255", "US"],
                                ["2001:db8::", "2001:db8::ffff", "DE"]])
BRUTO = Bruto("otx/2026/11/09/otx-subscribed-x.p001.json", "b" * 64)
ID_PULSO = "6af1c04bc9cb5773cc15b8bc"
ID_PULSO_2 = "6af1bfe0945ca03e48243de3"


def _indicador(**cambios: Any) -> dict[str, Any]:
    base = {"id": 4572028120, "indicator": "192.0.2.10", "type": "IPv4", "created": "2026-11-09T12:44:59",
            "content": "", "title": "", "description": "", "expiration": "2026-12-09T12:00:00",
            "is_active": 1, "role": None}
    base.update(cambios)
    return base


def _pulso(**cambios: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": ID_PULSO,
        "name": "Campaña de prueba",
        "description": "Descripción de prueba con 192.0.2.10 y malo.example.",
        "author_name": "AlienVault",
        "modified": "2026-11-09T12:55:34.126000",
        "created": "2026-11-09T12:44:59.049000",
        "revision": 1,
        "tlp": "white",
        "public": 1,
        "adversary": "Grupo de prueba",
        "targeted_countries": ["Spain"],
        "malware_families": ["FamiliaA", {"id": "x", "display_name": "FamiliaB"}],
        "industries": ["Hospitality"],
        "attack_ids": ["T1059.001", "T1070.001", "T1562.001", "T1426"],
        "references": ["https://informe.example/a"],
        "tags": ["phishing", "phishing", "hotel"],
        "extract_source": [],
        "more_indicators": False,
        "indicators": [_indicador()],
    }
    base.update(cambios)
    return base


@pytest.fixture
def ctx(catalogo_minimo: Catalogo) -> Contexto:
    return Contexto(recogida=RECOGIDA, catalogo=catalogo_minimo, geo=GEO)


def _pulso_valido(ctx: Contexto, **cambios: Any) -> Pulso:
    pulso = analizar_pulso(_pulso(**cambios), ctx, BRUTO)
    assert isinstance(pulso, Pulso), pulso
    return pulso


# --- Utilidades ------------------------------------------------------------------------------

def test_fecha_otx() -> None:
    assert fecha_otx("2026-11-09T12:55:34.126000") == "2026-11-09T12:55:34.126Z"
    assert fecha_otx("2026-11-09T12:44:59") == "2026-11-09T12:44:59.000Z"
    assert fecha_otx("2026-11-09T12:44:59Z") == "2026-11-09T12:44:59.000Z"
    assert fecha_otx("2026-11-09T12:44:59+00:00") == "2026-11-09T12:44:59.000Z"
    assert fecha_otx(None) is None
    for malo in ("2026-11-09T12:44:59+02:00", "2026-11-09 12:44:59", "ayer", 1731000000, ""):
        with pytest.raises(ValueError):
            fecha_otx(malo)


def test_identificadores_attack() -> None:
    assert identificadores_attack([" T1059 ", {"id": "T1070", "name": "x"}, 7, {"sin": "id"}]) == (
        "T1059", "T1070", "7", "None")
    assert identificadores_attack(None) == ()
    assert identificadores_attack("T1059") == ()


def test_campos_attack_padre_subtecnica_y_tacticas(catalogo_minimo: Catalogo) -> None:
    resultado = traducir_identificadores(catalogo_minimo, ["T1059.001", "T1070.001", "T1562.001", "T1426", "T1059.001"])
    campos = campos_attack(catalogo_minimo, resultado)
    assert campos["technique"]["id"] == ["T1059", "T1685"]
    assert campos["technique"]["name"] == ["Command and Scripting Interpreter", "Disable or Modify Tools"]
    assert campos["technique"]["subtechnique"] == {"id": ["T1059.001", "T1685.005"],
                                                   "name": ["PowerShell", "Clear Windows Event Logs"]}
    # Tácticas del catálogo (no de OTX), en el orden de la matriz y con id y nombre alineados.
    pares = dict(zip(campos["tactic"]["id"], campos["tactic"]["name"]))
    assert pares == {"TA0002": "Execution", "TA0112": "Defense Impairment", "TA0005": "Stealth"}
    orden = [t.id_externo for t in catalogo_minimo.tacticas.values() if t.id_externo in pares]
    assert campos["tactic"]["id"] == orden
    assert [t.tecnica_original for t in resultado.sin_traduccion] == ["T1426"]


def test_campos_attack_sin_tecnicas(catalogo_minimo: Catalogo) -> None:
    assert campos_attack(catalogo_minimo, traducir_identificadores(catalogo_minimo, ["T1426", "T1064"])) == {}


def test_tecnica_sin_subtecnica_no_lleva_subtechnique(catalogo_minimo: Catalogo) -> None:
    campos = campos_attack(catalogo_minimo, traducir_identificadores(catalogo_minimo, ["T1059", "T9001"]))
    assert campos["technique"] == {"id": ["T1059", "T1685"],
                                   "name": ["Command and Scripting Interpreter", "Disable or Modify Tools"]}


# --- Pulsos ----------------------------------------------------------------------------------

def test_analizar_pulso_valido(ctx: Contexto) -> None:
    p = _pulso_valido(ctx)
    assert p.id == ID_PULSO and p.tlp == "WHITE" and p.adversario == "Grupo de prueba"
    assert p.familias == ("FamiliaA", "FamiliaB")
    assert p.etiquetas == ("hotel", "phishing")
    assert p.modificado == "2026-11-09T12:55:34.126Z"
    assert p.traduccion.tecnicas == ("T1059.001", "T1685.005", "T1685")
    assert p.attack_ids == ("T1059.001", "T1070.001", "T1562.001", "T1426")


@pytest.mark.parametrize(("cambios", "motivo"), [
    ({"author_name": "otra_persona"}, "autor_no_admitido"),
    ({"author_name": None}, "autor_no_admitido"),
    ({"public": 0}, "pulso_no_publico"),
    ({"id": "../../etc"}, "pulso_no_valido"),
    ({"id": ID_PULSO.upper()}, "pulso_no_valido"),
    ({"name": "  "}, "pulso_no_valido"),
    ({"description": None}, "pulso_no_valido"),
    ({"indicators": None}, "pulso_no_valido"),
    ({"modified": "9 de noviembre"}, "fecha_no_valida"),
    ({"created": None}, "fecha_no_valida"),
])
def test_analizar_pulso_descartes(ctx: Contexto, cambios: dict[str, Any], motivo: str) -> None:
    resultado = analizar_pulso(_pulso(**cambios), ctx, BRUTO)
    assert isinstance(resultado, Descarte) and resultado.motivo == motivo


def test_descarte_de_autor_ajeno_no_copia_el_autor(ctx: Contexto) -> None:
    descarte = analizar_pulso(_pulso(author_name="persona_concreta"), ctx, BRUTO)
    assert isinstance(descarte, Descarte)
    documento = descarte.como_documento(ctx, BRUTO)
    assert "persona_concreta" not in json.dumps(documento)
    assert documento["Enriquecimiento"]["otx"] == {"pulso_id": ID_PULSO}
    assert documento["event"]["outcome"] == "failure" and documento["event"]["dataset"] == "otx.pulses"


def test_documento_texto_lleva_origen_otx(ctx: Contexto) -> None:
    texto = documento_texto(_pulso_valido(ctx), ctx)
    assert texto["origen"] == ORIGEN_TEXTO == "otx"
    assert texto["texto"]["id"] == f"otx:{ID_PULSO}"
    assert texto["texto"]["titulo"] == "Campaña de prueba" and texto["texto"]["posible_corte"] is False
    assert texto["Enriquecimiento"]["tecnicas"] == ["T1059.001", "T1685.005", "T1685"]
    assert texto["Enriquecimiento"]["tecnicas_sin_traduccion"] == ["T1426"]
    assert texto["Enriquecimiento"]["bruto"] == BRUTO.como_dict()
    assert texto["otx"]["targeted_countries"] == ["Spain"] and texto["otx"]["indicadores"] == 1


def test_documento_texto_marca_posible_corte(ctx: Contexto) -> None:
    texto = documento_texto(_pulso_valido(ctx, description="x" * 1024), ctx)
    assert texto["texto"]["caracteres"] == 1024 and texto["texto"]["posible_corte"] is True


# --- Indicadores -----------------------------------------------------------------------------

def test_indicador_ipv4_completo(ctx: Contexto) -> None:
    d = normalizar_indicador(_indicador(), _pulso_valido(ctx), ctx)
    assert isinstance(d, dict)
    ind = d["threat"]["indicator"]
    assert ind["type"] == "ipv4-addr" and ind["ip"] == "192.0.2.10"
    assert ind["geo"] == {"country_iso_code": "NL"}
    assert ind["first_seen"] == "2026-11-09T12:44:59.000Z"
    assert ind["modified_at"] == "2026-11-09T12:55:34.126Z"
    assert ind["confidence"] == "Not Specified"
    assert ind["marking"] == {"tlp": "WHITE"}
    assert ind["description"] == "Campaña de prueba"
    assert ind["reference"] == f"https://otx.alienvault.com/pulse/{ID_PULSO}"
    assert "last_seen" not in ind
    assert d["threat"]["feed"] == {"name": "AlienVault OTX", "reference": "https://otx.alienvault.com/"}
    assert d["threat"]["software"] == {"name": ["FamiliaA", "FamiliaB"]}
    assert d["threat"]["group"] == {"name": "Grupo de prueba"}
    assert d["threat"]["technique"]["id"] == ["T1059", "T1685"]
    assert d["threat"]["technique"]["subtechnique"]["id"] == ["T1059.001", "T1685.005"]
    assert d["tags"] == ["hotel", "phishing"]
    enr = d["Enriquecimiento"]
    assert enr["metodo"] == "feed" and enr["fuente"] == "otx" and enr["id_fuente"] == "4572028120"
    assert enr["confianza_fuente"] is None and enr["excluido_llm"] is True
    assert enr["version_attack"] == "19.2"
    assert enr["tecnicas_origen"] == ["T1059.001", "T1070.001", "T1562.001", "T1426"]
    assert enr["tecnicas_sin_traduccion"] == ["T1426"]
    assert enr["tecnica_nivel"] == "pulso"  # técnica heredada del pulso
    assert enr["otx"] == {"pulso_id": ID_PULSO, "tipo": "IPv4", "expiration": "2026-12-09T12:00:00.000Z",
                          "is_active": True}
    assert (enr["geo_origen"], enr["geo_resultado"], enr["geo_fuente"]) == ("indicador_ip", "con_pais",
                                                                           "DB-IP Country Lite 2026-11")
    assert d["event"]["kind"] == "enrichment" and d["@timestamp"] == "2026-11-09T18:00:00.000Z"


def test_indicador_sin_pais_y_sin_geo(ctx: Contexto, catalogo_minimo: Catalogo) -> None:
    d = normalizar_indicador(_indicador(indicator="203.0.113.5"), _pulso_valido(ctx), ctx)
    assert isinstance(d, dict)
    assert "geo" not in d["threat"]["indicator"] and d["Enriquecimiento"]["geo_resultado"] == "sin_pais"
    assert "geo_fuente" not in d["Enriquecimiento"]
    sin_geo = Contexto(recogida=RECOGIDA, catalogo=catalogo_minimo)
    d = normalizar_indicador(_indicador(), _pulso_valido(sin_geo), sin_geo)
    assert isinstance(d, dict) and "geo_origen" not in d["Enriquecimiento"]


def test_indicador_ipv6(ctx: Contexto) -> None:
    d = normalizar_indicador(_indicador(type="IPv6", indicator="2001:DB8::1", expiration=None), _pulso_valido(ctx), ctx)
    assert isinstance(d, dict)
    assert d["threat"]["indicator"]["type"] == "ipv6-addr" and d["threat"]["indicator"]["ip"] == "2001:db8::1"
    assert d["threat"]["indicator"]["geo"] == {"country_iso_code": "DE"}
    assert "expiration" not in d["Enriquecimiento"]["otx"]


def test_indicador_ip_de_uso_especial(catalogo_minimo: Catalogo) -> None:
    from tfg_middleware.referencias.uso_especial import UsoEspecial
    import ipaddress

    especial = UsoEspecial([(ipaddress.ip_network("192.0.2.0/24"), True)])
    c = Contexto(recogida=RECOGIDA, catalogo=catalogo_minimo, geo=GEO, uso_especial=especial)
    d = normalizar_indicador(_indicador(), _pulso_valido(c), c)
    assert isinstance(d, dict)
    assert "geo" not in d["threat"]["indicator"] and d["Enriquecimiento"]["geo_resultado"] == "uso_especial"


@pytest.mark.parametrize("tipo", ["domain", "hostname"])
def test_indicador_dominio(ctx: Contexto, tipo: str) -> None:
    d = normalizar_indicador(_indicador(type=tipo, indicator="Api.Malo.Example.", expiration=None), _pulso_valido(ctx), ctx)
    assert isinstance(d, dict)
    assert d["threat"]["indicator"]["type"] == "domain-name"
    assert d["threat"]["indicator"]["url"] == {"domain": "api.malo.example"}
    assert d["Enriquecimiento"]["otx"]["tipo"] == tipo and "geo_origen" not in d["Enriquecimiento"]


def test_indicador_url_con_y_sin_ip(ctx: Contexto) -> None:
    p = _pulso_valido(ctx)
    d = normalizar_indicador(_indicador(type="URL", indicator="http://198.51.100.7:8080/v1/api"), p, ctx)
    assert isinstance(d, dict)
    ind = d["threat"]["indicator"]
    assert ind["type"] == "url" and ind["url"]["domain"] == "198.51.100.7" and ind["url"]["port"] == 8080
    assert ind["geo"] == {"country_iso_code": "US"} and "ip" not in ind
    assert d["Enriquecimiento"]["geo_origen"] == "anfitrion_url"
    d = normalizar_indicador(_indicador(type="URL", indicator="http://3405803781/x"), p, ctx)
    assert isinstance(d, dict) and d["Enriquecimiento"]["geo_resultado"] == "ip_ofuscada"
    d = normalizar_indicador(_indicador(type="URL", indicator="https://malo.example/v1/api"), p, ctx)
    assert isinstance(d, dict) and "geo_origen" not in d["Enriquecimiento"]


@pytest.mark.parametrize(("tipo", "algoritmo", "longitud"), [
    ("FileHash-MD5", "md5", 32), ("FileHash-SHA1", "sha1", 40), ("FileHash-SHA256", "sha256", 64)])
def test_indicador_hash(ctx: Contexto, tipo: str, algoritmo: str, longitud: int) -> None:
    d = normalizar_indicador(_indicador(type=tipo, indicator="AB" * (longitud // 2)), _pulso_valido(ctx), ctx)
    assert isinstance(d, dict)
    assert d["threat"]["indicator"]["type"] == "file" and d["threat"]["indicator"]["file"] == {"hash": {algoritmo: "ab" * (longitud // 2)}}


@pytest.mark.parametrize(("cambios", "motivo"), [
    ({"type": "CVE", "indicator": "CVE-2026-0001"}, "tipo_no_admitido"),
    ({"type": "CIDR", "indicator": "192.0.2.0/24"}, "tipo_no_admitido"),
    ({"type": "IPv4", "indicator": "2001:db8::1"}, "valor_no_valido"),
    ({"type": "IPv4", "indicator": "192.0.2.300"}, "valor_no_valido"),
    ({"type": "domain", "indicator": "192.0.2.1"}, "valor_no_valido"),
    ({"type": "URL", "indicator": "malo.example/v1"}, "valor_no_valido"),
    ({"type": "FileHash-MD5", "indicator": "abc"}, "valor_no_valido"),
    ({"type": "FileHash-SHA1", "indicator": "z" * 40}, "valor_no_valido"),
    ({"id": None}, "campo_ausente_o_no_valido"),
    ({"id": True}, "campo_ausente_o_no_valido"),
    ({"indicator": " "}, "campo_ausente_o_no_valido"),
    ({"created": None}, "fecha_no_valida"),
    ({"expiration": "pronto"}, "fecha_no_valida"),
])
def test_indicador_descartes(ctx: Contexto, cambios: dict[str, Any], motivo: str) -> None:
    resultado = normalizar_indicador(_indicador(**cambios), _pulso_valido(ctx), ctx)
    assert isinstance(resultado, Descarte) and resultado.motivo == motivo
    assert resultado.pulso_id == ID_PULSO


def test_pulso_sin_tecnicas_ni_familia(ctx: Contexto) -> None:
    p = _pulso_valido(ctx, attack_ids=[], malware_families=[], adversary="", tlp=None)
    d = normalizar_indicador(_indicador(), p, ctx)
    assert isinstance(d, dict)
    for campo in ("technique", "tactic", "software", "group"):
        assert campo not in d["threat"]
    assert "marking" not in d["threat"]["indicator"]
    assert "tecnica_nivel" not in d["Enriquecimiento"]  # sin técnicas, no hay nivel
    assert d["Enriquecimiento"]["tecnicas_origen"] == [] and d["Enriquecimiento"]["tecnicas_sin_traduccion"] == []


def test_normalizar_pulsos_duplicados_y_textos(ctx: Contexto) -> None:
    repetido = _indicador(id=1, indicator="192.0.2.20")
    pulsos = [
        (_pulso(indicators=[_indicador(), repetido, copy.deepcopy(repetido), "no es un objeto"]), BRUTO),
        (_pulso(), BRUTO),  # el mismo pulso otra vez (paginación)
        (_pulso(id=ID_PULSO_2, description="", indicators=[_indicador()]), BRUTO),  # mismo indicador, otro pulso
        (_pulso(id="6af1bfe0945ca03e48243de4", author_name="otra"), BRUTO),
    ]
    documentos, descartes, textos, validos = normalizar_pulsos(pulsos, ctx)
    assert [(d["Enriquecimiento"]["otx"]["pulso_id"], d["Enriquecimiento"]["id_fuente"]) for d in documentos] == [
        (ID_PULSO, "4572028120"), (ID_PULSO, "1"), (ID_PULSO_2, "4572028120")]
    assert sorted(d.motivo for d, _ in descartes) == ["autor_no_admitido", "campo_ausente_o_no_valido",
                                                       "id_duplicado", "pulso_duplicado"]
    assert [t["texto"]["id"] for t in textos] == [f"otx:{ID_PULSO}"]  # el pulso sin descripción no da texto
    assert [p.id for p in validos] == [ID_PULSO, ID_PULSO_2]


# --- Página y parámetros ---------------------------------------------------------------------

def test_interpretar_pagina() -> None:
    assert interpretar_pagina(b'{"count":0,"results":[],"next":null}') == ([], None)
    assert interpretar_pagina(b'{"results":[{"id":"a"}],"next":"https://x/y?page=2"}') == ([{"id": "a"}], "https://x/y?page=2")
    for malo in (b"no json", b"[]", b'{"results":{}}', b'{"results":[1]}', b'{"results":[],"next":3}',
                 b'{"detail":"Authentication required"}'):
        with pytest.raises(ErrorFuente):
            interpretar_pagina(malo)


def test_mismo_recurso() -> None:
    inicial = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=x"
    assert mismo_recurso("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&page=2", inicial)
    assert not mismo_recurso("http://otx.alienvault.com/api/v1/pulses/subscribed?page=2", inicial)
    assert not mismo_recurso("https://otx.alienvault.com.example/api/v1/pulses/subscribed?page=2", inicial)
    assert not mismo_recurso("https://otx.alienvault.com/api/v1/pulses/my?page=2", inicial)
    assert not mismo_recurso("https://user@otx.alienvault.com/api/v1/pulses/subscribed?page=2", inicial)


def test_modified_since() -> None:
    assert modified_since(RECOGIDA, 1) == "2026-11-08T18:00:00"
    assert modified_since(RECOGIDA, 30) == "2026-10-10T18:00:00"
    for malo in (0, 31, True, "1"):
        with pytest.raises(ValueError):
            modified_since(RECOGIDA, malo)  # type: ignore[arg-type]


def _meta_otx(raiz: Path, dia: str, inicio: str, **extra: Any) -> None:
    carpeta = raiz / "otx" / dia
    carpeta.mkdir(parents=True, exist_ok=True)
    (carpeta / f"otx-subscribed-{inicio.replace(':', '')}.meta.json").write_text(
        json.dumps({"inicio": inicio, "salida": {}, **extra}), encoding="utf-8")


def test_desde_ultima_correcta(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    from tfg_middleware.colectores.otx.recogida import desde_ultima_correcta, ultima_correcta

    # Sin recogidas anteriores: --dias.
    assert desde_ultima_correcta(tmp_path, RECOGIDA, 2) == ("2026-11-07T18:00:00", "dias")
    _meta_otx(tmp_path, "2026/11/07", "2026-11-07T19:25:03.120000Z")
    _meta_otx(tmp_path, "2026/11/08", "2026-11-08T19:25:01.000000Z")
    # La más reciente falló (tiene error) y otra no llegó a escribir la salida: no cuentan.
    _meta_otx(tmp_path, "2026/11/09", "2026-11-09T19:25:00.000000Z", error="HTTP 503")
    carpeta = tmp_path / "otx/2026/11/09"
    (carpeta / "otx-subscribed-x.meta.json").write_text(json.dumps({"inicio": "2026-11-09T19:30:00Z"}))
    (carpeta / "otx-subscribed-y.meta.json").write_text("{roto")
    # Las de la instantánea no son recogidas diarias.
    (tmp_path / "instantanea_20261109T192318Z").mkdir()
    assert ultima_correcta(tmp_path) == datetime(2026, 11, 8, 19, 25, 1, tzinfo=UTC)
    assert desde_ultima_correcta(tmp_path, RECOGIDA, 2) == ("2026-11-07T19:25:01", "ultima_correcta")
    assert "otx-subscribed-y.meta.json" in caplog.text


def test_desde_ultima_correcta_recorta_a_30_dias(tmp_path: Path) -> None:
    from tfg_middleware.colectores.otx.recogida import desde_ultima_correcta

    _meta_otx(tmp_path, "2026/09/01", "2026-09-01T19:25:00.000000Z")
    assert desde_ultima_correcta(tmp_path, RECOGIDA, 2) == ("2026-10-10T18:00:00", "ultima_correcta_recortada")


def test_recogida_desde_ultima(servidor_http: ServidorGuionizado, tmp_path: Path, catalogo_minimo: Catalogo) -> None:
    _meta_otx(tmp_path, "2026/11/08", "2026-11-08T19:25:01.000000Z")
    servidor_http.respuestas = [_pagina([], None)]
    r = recoger(cliente=_cliente(), clave=Secreto(CLAVE), almacen=Almacen(tmp_path), dias=2,
                catalogo=catalogo_minimo, geo=None, url_base=servidor_http.url, ahora=RECOGIDA, desde_ultima=True)
    assert servidor_http.peticiones[0].ruta.endswith("modified_since=2026-11-07T19%3A25%3A01")
    meta = json.loads(r.meta.ruta.read_text(encoding="utf-8"))
    assert meta["parametros"]["modified_since"] == "2026-11-07T19:25:01"
    assert meta["parametros"]["origen_modified_since"] == "ultima_correcta"


# --- Recogida completa contra un servidor local ----------------------------------------------

def _pagina(resultados: list[dict[str, Any]], siguiente: str | None) -> tuple[int, dict[str, str], bytes]:
    cuerpo = json.dumps({"count": 99, "results": resultados, "previous": None, "next": siguiente}).encode()
    return 200, {"Content-Type": "application/json"}, cuerpo


def _cliente() -> ClienteHttp:
    return ClienteHttp(permitir_http=True, espera_base=0.0, dormir=lambda s: None)


def test_recogida_completa(servidor_http: ServidorGuionizado, tmp_path: Path, catalogo_minimo: Catalogo) -> None:
    ruta = "/api/v1/pulses/subscribed"
    grande = _pulso(id=ID_PULSO_2, more_indicators=True, attack_ids=[],
                    indicators=[_indicador(id=10, indicator="192.0.2.30")])
    servidor_http.respuestas = [
        (503, {}, b""),
        _pagina([_pulso(), _pulso(id="6af1bfe0945ca03e48243de4", author_name="otra")],
                f"{servidor_http.url}{ruta}?limit=50&page=2"),
        _pagina([grande], None),
        _pagina([_indicador(id=10, indicator="192.0.2.30"),
                 _indicador(id=11, type="CVE", indicator="CVE-2026-0001")], None),
    ]
    almacen = Almacen(tmp_path)
    r = recoger(cliente=_cliente(), clave=Secreto(CLAVE), almacen=almacen, dias=1, catalogo=catalogo_minimo,
                geo=GEO, url_base=servidor_http.url, ahora=RECOGIDA)

    # Peticiones: 503 + reintento, página 2 y los indicadores del pulso con more_indicators.
    rutas = [p.ruta for p in servidor_http.peticiones]
    assert rutas == [f"{ruta}?limit=50&modified_since=2026-11-08T18%3A00%3A00"] * 2 + [
        f"{ruta}?limit=50&page=2", f"/api/v1/pulses/{ID_PULSO_2}/indicators?limit=200"]
    # Las cabeceras HTTP no distinguen mayúsculas (urllib envía «X-otx-api-key»).
    cabeceras = [{k.lower(): v for k, v in p.cabeceras.items()} for p in servidor_http.peticiones]
    assert all(p.metodo == "GET" for p in servidor_http.peticiones)
    assert all(c["x-otx-api-key"] == CLAVE and c["user-agent"].startswith("tfg-middleware/0.1") for c in cabeceras)

    base = "otx/2026/11/09/otx-subscribed-20261109T180000.000000Z"
    indicadores = [json.loads(l) for l in r.indicadores.ruta.read_text(encoding="utf-8").splitlines()]
    descartes = [json.loads(l) for l in r.descartes.ruta.read_text(encoding="utf-8").splitlines()]
    textos = [json.loads(l) for l in r.textos.ruta.read_text(encoding="utf-8").splitlines()]
    assert [(d["Enriquecimiento"]["otx"]["pulso_id"], d["Enriquecimiento"]["id_fuente"]) for d in indicadores] == [
        (ID_PULSO, "4572028120"), (ID_PULSO_2, "10")]
    assert indicadores[0]["Enriquecimiento"]["bruto"]["fichero"] == f"{base}.p001.json"
    assert indicadores[1]["Enriquecimiento"]["bruto"]["fichero"] == f"{base}.p002.json"
    assert sorted(d["Enriquecimiento"]["motivo_descarte"] for d in descartes) == ["autor_no_admitido", "tipo_no_admitido"]
    assert [t["origen"] for t in textos] == ["otx", "otx"]

    meta = json.loads(r.meta.ruta.read_text(encoding="utf-8"))
    assert meta["parametros"]["modified_since"] == "2026-11-08T18:00:00" and meta["cabeceras_secretas"] == ["X-OTX-API-KEY"]
    assert [p["intentos"] for p in meta["peticiones"]] == [2, 1, 1]
    assert meta["catalogo"]["version"] == "19.2"
    res = meta["resumen"]
    assert res["paginas"] == 2 and res["pulsos_completados"] == 1
    assert res["pulsos"] == {"recibidos": 3, "validos": 2, "con_attack_ids": 1, "con_tecnicas": 1, "sin_indicadores": 0}
    assert res["por_tipo_fuente"] == {"CVE": 1, "IPv4": 2} and res["por_tipo_ecs"] == {"ipv4-addr": 2}
    assert res["motivos_descarte"] == {"autor_no_admitido": 1, "tipo_no_admitido": 1}
    assert res["tecnicas"]["ids_origen"] == 4
    assert res["tecnicas"]["por_estado"] == {"revocada": 2, "sin_traduccion": 1, "vigente": 1}
    assert res["tecnicas"]["revocadas_traducidas"] == {"T1070.001 → T1685.005": 1, "T1562.001 → T1685": 1}
    assert res["tecnicas"]["sin_traduccion"] == {"T1426": 1}
    assert res["textos"]["documentos"] == 2 and res["textos"]["posible_corte"] == 0
    assert res["geolocalizacion"]["indicador_ip"] == {"candidatas": 2, "con_pais": 2}
    assert res["paises_principales"] == {"NL": 2}
    assert meta["salida"]["textos"]["sha256"] == r.textos.sha256

    for fichero in tmp_path.rglob("*"):
        if fichero.is_file():
            assert CLAVE.encode() not in fichero.read_bytes(), fichero
    lineas = (tmp_path / NOMBRE_MANIFIESTO).read_text().splitlines()
    assert [l.split("  ")[1] for l in lineas] == [
        f"{base}.p001.json", f"{base}.p002.json", f"{base}.{ID_PULSO_2}.i001.json", f"{base}.indicadores.jsonl",
        f"{base}.descartes.jsonl", f"{base}.textos.jsonl", f"{base}.meta.json"]
    assert almacen.verificar() == []


def test_recogida_no_sigue_next_a_otro_servidor(servidor_http: ServidorGuionizado, tmp_path: Path,
                                               catalogo_minimo: Catalogo) -> None:
    servidor_http.respuestas = [_pagina([_pulso()], "https://otro.example/api/v1/pulses/subscribed?page=2")]
    with pytest.raises(ErrorFuente, match="otro recurso"):
        recoger(cliente=_cliente(), clave=Secreto(CLAVE), almacen=Almacen(tmp_path), dias=1,
                catalogo=catalogo_minimo, geo=None, url_base=servidor_http.url, ahora=RECOGIDA)
    assert len(servidor_http.peticiones) == 1
    carpeta = tmp_path / "otx/2026/11/09"
    nombres = sorted(p.name for p in carpeta.iterdir())
    assert nombres == ["otx-subscribed-20261109T180000.000000Z.meta.json", "otx-subscribed-20261109T180000.000000Z.p001.json"]
    meta = json.loads((carpeta / nombres[0]).read_text())
    assert "otro recurso" in meta["error"] and len(meta["peticiones"]) == 1


def test_recogida_con_demasiadas_paginas(servidor_http: ServidorGuionizado, tmp_path: Path,
                                        catalogo_minimo: Catalogo, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(modulo_recogida, "PAGINAS_MAXIMO", 2)
    siguiente = f"{servidor_http.url}/api/v1/pulses/subscribed?page=n"
    servidor_http.respuestas = [_pagina([], siguiente), _pagina([], siguiente), _pagina([], None)]
    with pytest.raises(ErrorFuente, match="más de 2 páginas"):
        recoger(cliente=_cliente(), clave=Secreto(CLAVE), almacen=Almacen(tmp_path), dias=1,
                catalogo=catalogo_minimo, geo=None, url_base=servidor_http.url, ahora=RECOGIDA)
    assert len(servidor_http.peticiones) == 2


def test_recogida_sin_pulsos(servidor_http: ServidorGuionizado, tmp_path: Path, catalogo_minimo: Catalogo) -> None:
    servidor_http.respuestas = [_pagina([], None)]
    r = recoger(cliente=_cliente(), clave=Secreto(CLAVE), almacen=Almacen(tmp_path), dias=1,
                catalogo=catalogo_minimo, geo=None, url_base=servidor_http.url, ahora=RECOGIDA)
    assert r.indicadores.bytes == r.descartes.bytes == r.textos.bytes == 0
    assert r.resumen["pulsos"]["recibidos"] == 0


def test_recogida_con_clave_rechazada_no_escribe(servidor_http: ServidorGuionizado, tmp_path: Path,
                                                catalogo_minimo: Catalogo) -> None:
    servidor_http.respuestas = [(403, {}, b'{"detail": "Authentication required"}')]
    with pytest.raises(ErrorHttp, match="403"):
        recoger(cliente=_cliente(), clave=Secreto(CLAVE), almacen=Almacen(tmp_path), dias=1,
                catalogo=catalogo_minimo, geo=None, url_base=servidor_http.url, ahora=RECOGIDA)
    assert list(tmp_path.iterdir()) == []


def test_main_sin_clave_falla_antes_de_la_red(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                             caplog: pytest.LogCaptureFixture) -> None:
    import os

    from tfg_middleware.colectores.otx.__main__ import main

    monkeypatch.setenv("TFG_SECRETOS", str(tmp_path))
    anterior = os.umask(0o022)
    try:
        assert main(["--dias", "1", "--sin-geo", "--destino", str(tmp_path)]) == 1
    finally:
        os.umask(anterior)
    assert "No se puede leer la clave de otx" in caplog.text
