"""Cliente HTTP: User-Agent, reintentos, Retry-After, sin redirecciones y claves tachadas."""

from __future__ import annotations

import pytest

from conftest import ServidorGuionizado
from tfg_middleware.colectores.configuracion import AGENTE_USUARIO
from tfg_middleware.colectores.errores import ErrorHttp
from tfg_middleware.colectores.http import ClienteHttp, _retry_after
from tfg_middleware.colectores.secretos import Secreto

CLAVE = "0123456789abcdef" * 3


def _cliente(esperas: list[float], **opciones: object) -> ClienteHttp:
    return ClienteHttp(permitir_http=True, tiempo_espera=5, espera_base=1.0, dormir=esperas.append,
                       azar=lambda: 0.0, **opciones)  # type: ignore[arg-type]


def test_user_agent_y_cabecera_secreta(servidor_http: ServidorGuionizado) -> None:
    servidor_http.respuestas = [(200, {"ETag": '"x"'}, b'{"ok":1}')]
    esperas: list[float] = []
    r = _cliente(esperas).post(servidor_http.url + "/api", b'{"a":1}', cabeceras_secretas={"Auth-Key": Secreto(CLAVE)})
    assert r.estado == 200 and r.cuerpo == b'{"ok":1}' and r.intentos == 1
    assert r.cabeceras["etag"] == '"x"'
    p = servidor_http.peticiones[0]
    assert p.metodo == "POST" and p.cuerpo == b'{"a":1}'
    assert p.cabeceras["User-Agent"] == AGENTE_USUARIO == "tfg-middleware/0.1 (TFG academico, recogida OSINT)"
    assert p.cabeceras["Auth-Key"] == CLAVE
    assert p.cabeceras["Content-Type"] == "application/json"
    assert esperas == []


def test_reintenta_5xx_y_corte_de_conexion(servidor_http: ServidorGuionizado) -> None:
    servidor_http.respuestas = [(503, {}, b"ocupado"), "cortar", (200, {}, b"bien")]
    esperas: list[float] = []
    r = _cliente(esperas).get(servidor_http.url + "/")
    assert r.cuerpo == b"bien" and r.intentos == 3
    assert esperas == [1.0, 2.0]  # espera exponencial (azar = 0)
    assert len(servidor_http.peticiones) == 3


def test_respeta_retry_after_con_tope(servidor_http: ServidorGuionizado) -> None:
    servidor_http.respuestas = [(429, {"Retry-After": "7"}, b""), (429, {"Retry-After": "999"}, b""), (200, {}, b"ok")]
    esperas: list[float] = []
    _cliente(esperas, espera_maxima=30.0).get(servidor_http.url + "/")
    assert esperas == [7.0, 30.0]


def test_agota_los_intentos(servidor_http: ServidorGuionizado) -> None:
    servidor_http.respuestas = [(500, {}, b"")] * 3
    esperas: list[float] = []
    with pytest.raises(ErrorHttp, match="sin éxito tras 3 intentos") as error:
        _cliente(esperas, intentos=3).get(servidor_http.url + "/")
    assert error.value.estado == 500 and len(esperas) == 2


def test_4xx_no_se_reintenta_y_no_revela_la_clave(servidor_http: ServidorGuionizado) -> None:
    # Aunque la API devolviera la clave en el cuerpo del error, el mensaje la tacha.
    servidor_http.respuestas = [(401, {}, f'{{"query_status":"unknown_auth_key","eco":"{CLAVE}"}}'.encode())]
    esperas: list[float] = []
    with pytest.raises(ErrorHttp) as error:
        _cliente(esperas).post(servidor_http.url + "/", b"{}", cabeceras_secretas={"Auth-Key": Secreto(CLAVE)})
    assert error.value.estado == 401
    assert "unknown_auth_key" in str(error.value) and CLAVE not in str(error.value)
    assert esperas == [] and len(servidor_http.peticiones) == 1


def test_no_sigue_redirecciones(servidor_http: ServidorGuionizado) -> None:
    servidor_http.respuestas = [(302, {"Location": "http://otro.example/robar"}, b"")]
    esperas: list[float] = []
    with pytest.raises(ErrorHttp, match="redirección HTTP 302 a http://otro.example/robar") as error:
        _cliente(esperas).post(servidor_http.url + "/", b"{}", cabeceras_secretas={"Auth-Key": Secreto(CLAVE)})
    assert error.value.estado == 302 and len(servidor_http.peticiones) == 1


def test_limite_de_tamano(servidor_http: ServidorGuionizado) -> None:
    servidor_http.respuestas = [(200, {}, b"x" * 101)]
    with pytest.raises(ErrorHttp, match="mayor que 100 bytes"):
        _cliente([], tamano_maximo=100).get(servidor_http.url + "/")


def test_solo_https_por_defecto() -> None:
    with pytest.raises(ErrorHttp, match="solo HTTPS"):
        ClienteHttp().get("http://threatfox-api.abuse.ch/api/v1/")
    with pytest.raises(ErrorHttp, match="solo HTTPS"):
        ClienteHttp(permitir_http=True).get("file:///etc/passwd")


def test_error_de_red_es_transitorio() -> None:
    esperas: list[float] = []
    # Puerto 9 (discard) en 127.0.0.1: conexión rechazada en el SOC.
    with pytest.raises(ErrorHttp, match="error de red"):
        _cliente(esperas, intentos=2).get("http://127.0.0.1:9/")
    assert esperas == [1.0]


def test_retry_after() -> None:
    assert _retry_after("12") == 12.0
    assert _retry_after(None) is None
    assert _retry_after("mañana") is None
    assert _retry_after("Wed, 21 Oct 2015 07:28:00 GMT") == 0.0  # fecha pasada
