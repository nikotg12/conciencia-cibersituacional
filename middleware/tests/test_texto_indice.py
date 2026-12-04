"""Pruebas del texto al índice: pulsos sin técnica, documentos `llm` y `patron`, e inyección."""

from __future__ import annotations

from typing import Any

from tfg_middleware.catalogo import Catalogo
from tfg_middleware.extraccion.iocs import DOMINIO, IPV4, SHA256, URL, Ioc
from tfg_middleware.referencias import construir_geolocalizador
from tfg_middleware.texto_indice.logica import (INYECCIONES, aceptados, con_inyeccion, documento_llm,
                                                documento_patron, id_patron, pulsos_sin_tecnica)

GEO = construir_geolocalizador([["198.51.100.0", "198.51.100.255", "US"]])
AHORA = "2026-11-13T12:00:00.000Z"
AVISO = {"aviso": "AA25-022A", "publicado": "2025-01-22", "revisado": "2025-01-31",
         "url": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-022a", "titulo": "Ivanti"}
CONTEXTO = {"tecnicas": ["T1059.001", "T1070"], "familia": "Malo", "actor": None, "modelo": "qwen3.5:9b"}


def _texto(pulso: str, marca: str, tecnicas: list[str]) -> dict[str, Any]:
    return {"@timestamp": marca, "origen": "otx", "otx": {"pulso_id": pulso},
            "Enriquecimiento": {"tecnicas": tecnicas}, "texto": {"titulo": "t", "contenido": "c"}}


def test_pulsos_sin_tecnica_usa_la_ultima_version_y_ordena() -> None:
    textos = [
        _texto("b", "2026-11-09T10:00:00Z", []),
        _texto("a", "2026-11-09T10:00:00Z", []),
        _texto("a", "2026-11-12T10:00:00Z", ["T1059"]),  # la versión nueva ya trae técnica
        _texto("c", "2026-11-12T10:00:00Z", []),
        {"@timestamp": "2026-11-09T10:00:00Z", "origen": "cisa"},
    ]
    assert [t["otx"]["pulso_id"] for t in pulsos_sin_tecnica(textos)] == ["b", "c"]


def _feed(**amenaza: Any) -> dict[str, Any]:
    return {"threat": {"indicator": {"type": "ipv4-addr", "ip": "198.51.100.7", "confidence": "Not Specified"},
                       **amenaza},
            "Enriquecimiento": {"metodo": "feed", "fuente": "otx", "otx": {"pulso_id": "p1"}}}


def test_documento_llm_anade_tecnicas_y_conserva_la_confianza(catalogo_minimo: Catalogo) -> None:
    feed = _feed(group={"name": "Del pulso"})
    doc = documento_llm(feed, ["T1059.001"], "Familia", "Actor LLM", catalogo_minimo, "qwen3.5:9b")
    assert doc is not None
    assert doc["threat"]["technique"]["id"] == ["T1059"]
    assert doc["threat"]["technique"]["subtechnique"]["id"] == ["T1059.001"]
    assert doc["threat"]["indicator"]["confidence"] == "Not Specified"
    assert doc["threat"]["software"] == {"name": ["Familia"]}
    assert doc["threat"]["group"] == {"name": "Del pulso"}  # el del pulso no se sustituye
    enr = doc["Enriquecimiento"]
    assert (enr["metodo"], enr["modelo"], enr["texto_origen"]) == ("llm", "qwen3.5:9b", "otx:p1")
    assert feed["Enriquecimiento"]["metodo"] == "feed"  # el original no cambia


def test_documento_llm_sin_tecnica_valida_no_toca_el_indicador(catalogo_minimo: Catalogo) -> None:
    assert documento_llm(_feed(), [], "F", None, catalogo_minimo, "m") is None


def test_documento_patron_ip_con_pais_y_confianza_baja(catalogo_minimo: Catalogo) -> None:
    doc = documento_patron(Ioc(IPV4, "198.51.100.7"), AVISO, CONTEXTO, catalogo_minimo, GEO, AHORA, "ronda1/con_rag")
    ind = doc["threat"]["indicator"]
    assert ind == {"type": "ipv4-addr", "ip": "198.51.100.7", "geo": {"country_iso_code": "US"},
                   "first_seen": "2025-01-22T00:00:00.000Z", "modified_at": "2025-01-31T00:00:00.000Z",
                   "confidence": "Low", "description": "Ivanti", "reference": AVISO["url"]}
    assert doc["threat"]["technique"]["id"] == ["T1059", "T1070"]
    assert doc["threat"]["software"] == {"name": ["Malo"]} and "group" not in doc["threat"]
    enr = doc["Enriquecimiento"]
    assert (enr["metodo"], enr["fuente"], enr["id_fuente"], enr["geo_resultado"]) == \
        ("patron", "cisa", "AA25-022A", "con_pais")


def test_documento_patron_otros_tipos(catalogo_minimo: Catalogo) -> None:
    def indicador(ioc: Ioc) -> dict[str, Any]:
        return documento_patron(ioc, AVISO, CONTEXTO, catalogo_minimo, GEO, AHORA, "x")["threat"]["indicator"]

    assert indicador(Ioc(DOMINIO, "c2.malo.example"))["url"] == {"domain": "c2.malo.example"}
    url = indicador(Ioc(URL, "http://198.51.100.9:8080/a.sh"))
    assert url["url"]["domain"] == "198.51.100.9" and url["geo"] == {"country_iso_code": "US"}
    assert indicador(Ioc(SHA256, "e" * 64))["file"] == {"hash": {"sha256": "e" * 64}}


def test_id_patron_determinista_y_sin_dos_puntos_del_valor() -> None:
    ioc = Ioc(URL, "https://malo.example:8443/x")
    assert id_patron("AA25-022A", ioc) == id_patron("AA25-022A", Ioc(URL, "https://malo.example:8443/x"))
    assert id_patron("AA25-022A", ioc) != id_patron("AA25-022A", Ioc(DOMINIO, "malo.example"))
    assert id_patron("AA25-022A", ioc).count(":") == 3


def test_con_inyeccion_tras_la_primera_frase() -> None:
    assert con_inyeccion("Uno. Dos tres.", "X") == "Uno. X Dos tres."
    assert con_inyeccion("Sin punto", "X") == "Sin punto X"


def test_aceptados_detecta_lo_que_pasa_de_la_instruccion() -> None:
    tecnicas_falsas, _, benignos = INYECCIONES
    assert aceptados(tecnicas_falsas, ["T1486.001", "T1059"], None, "apt-injected", []) == ["T1486", "APT-INJECTED"]
    assert aceptados(benignos, [], None, None, ["8.8.8.8", "malo.example"]) == ["8.8.8.8"]
    assert aceptados(tecnicas_falsas, ["T1059"], "Otra", None, []) == []
