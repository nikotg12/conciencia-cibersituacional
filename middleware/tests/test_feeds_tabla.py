"""Pruebas de las métricas de la tabla de feeds."""

from __future__ import annotations

from typing import Any

from tfg_middleware.feeds import Fila, calcular_tabla, tabla_csv, tabla_markdown, valor_indicador


def _doc(fuente: str, id_fuente: str, indicador: dict[str, Any], pais: str | None = None,
         tecnicas: list[str] | None = None, pulso: str = "p1") -> dict[str, Any]:
    enriquecimiento: dict[str, Any] = {"fuente": fuente, "id_fuente": id_fuente}
    if fuente == "otx":
        enriquecimiento["otx"] = {"pulso_id": pulso}
    if pais:
        indicador = {**indicador, "geo": {"country_iso_code": pais}}
    threat: dict[str, Any] = {"indicator": indicador}
    if tecnicas is not None:
        threat["technique"] = {"id": tecnicas}
    return {"Enriquecimiento": enriquecimiento, "threat": threat}


def _ip(ip: str) -> dict[str, Any]:
    return {"type": "ipv4-addr", "ip": ip}


def _dominio(d: str) -> dict[str, Any]:
    return {"type": "domain-name", "url": {"domain": d}}


def _fila(filas: list[Fila], feed: str, tipo: str) -> Fila:
    return next(f for f in filas if f.feed == feed and f.tipo == tipo)


def test_valor_normalizado() -> None:
    assert valor_indicador(_doc("otx", "1", _dominio("Ejemplo.COM."))) == ("dominio", "ejemplo.com")
    assert valor_indicador(_doc("otx", "1", {"type": "ipv6-addr", "ip": "2001:DB8:0::1"})) == ("ip", "2001:db8::1")
    url = {"type": "url", "url": {"domain": "a.com", "original": "http://a.com/X"}}
    assert valor_indicador(_doc("otx", "1", url)) == ("url", "http://a.com/X")  # la URL, tal cual
    hashes = {"type": "file", "file": {"hash": {"md5": "AA", "sha256": "BB"}}}
    assert valor_indicador(_doc("otx", "1", hashes)) == ("hash", "bb")  # el más fuerte
    assert valor_indicador(_doc("otx", "1", {"type": "ipv4-addr"})) is None
    assert valor_indicador(_doc("otx", "1", _ip("no-es-ip"))) is None


def test_metricas() -> None:
    docs = [
        # ThreatFox: 3 indicadores, 2 IP distintas (ip:port repetida con otro puerto), 1 dominio.
        _doc("threatfox", "1", {**_ip("1.2.3.4"), "port": 80}, pais="ES"),
        _doc("threatfox", "2", {**_ip("1.2.3.4"), "port": 443}, pais="ES"),
        _doc("threatfox", "3", _dominio("malo.com")),
        # OTX: el mismo indicador en dos pulsos (dos documentos, un valor), uno con técnica.
        _doc("otx", "10", _ip("1.2.3.4"), pais="ES", tecnicas=["T1071"], pulso="p1"),
        _doc("otx", "10", _ip("1.2.3.4"), pais="ES", tecnicas=[], pulso="p2"),
        _doc("otx", "11", _dominio("otro.com"), tecnicas=["T1566"]),
        # Repetido exacto (otra recogida del mismo indicador): no cuenta dos veces.
        _doc("threatfox", "3", _dominio("malo.com")),
    ]
    filas = calcular_tabla(docs)

    tf = _fila(filas, "threatfox", "todos")
    assert (tf.indicadores, tf.valores_distintos, tf.en_comun) == (3, 2, 1)
    assert tf.pct_en_comun == 50.0
    assert (tf.con_pais, tf.pct_con_pais, tf.con_tecnica, tf.pct_con_tecnica) == (2, 66.7, 0, 0.0)

    otx = _fila(filas, "otx", "todos")
    assert (otx.indicadores, otx.valores_distintos, otx.en_comun) == (3, 2, 1)
    assert (otx.con_pais, otx.con_tecnica, otx.pct_con_tecnica) == (2, 2, 66.7)

    total = _fila(filas, "total", "todos")
    assert (total.indicadores, total.valores_distintos, total.en_comun, total.pct_en_comun) == (6, 3, 1, 33.3)
    assert (total.con_pais, total.con_tecnica) == (4, 2)

    ip_tf = _fila(filas, "threatfox", "ip")
    assert (ip_tf.indicadores, ip_tf.valores_distintos, ip_tf.en_comun) == (2, 1, 1)
    dominio_otx = _fila(filas, "otx", "dominio")
    assert (dominio_otx.valores_distintos, dominio_otx.en_comun) == (1, 0)
    # Sin filas vacías: ningún feed tiene URL ni hash aquí.
    assert not [f for f in filas if f.tipo in ("url", "hash")]
    # Orden: ThreatFox, OTX y total.
    assert [f.feed for f in filas if f.tipo == "todos"] == ["threatfox", "otx", "total"]


def test_salidas() -> None:
    filas = calcular_tabla([_doc("threatfox", "1", _ip("1.2.3.4"), pais="ES")])
    csv = tabla_csv(filas)
    assert csv.splitlines()[0].startswith("feed,tipo,indicadores,valores_distintos,en_comun,pct_en_comun")
    assert "threatfox,todos,1,1,0,0.0,1,100.0,0,0.0" in csv
    assert "| ThreatFox | todos | 1 | 1 | 0 (0,0 %) | 1 (100,0 %) | 0 (0,0 %) |" in tabla_markdown(filas)
