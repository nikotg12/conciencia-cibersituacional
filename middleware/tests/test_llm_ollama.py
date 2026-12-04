"""Pruebas del cliente de Ollama, con un cliente HTTP falso (sin red)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from tfg_middleware.colectores.errores import ErrorHttp
from tfg_middleware.colectores.http import RespuestaHttp
from tfg_middleware.llm.ollama import ClienteOllama, ErrorOllama

ESQUEMA = {"type": "object", "properties": {"tecnicas": {"type": "array"}}, "required": ["tecnicas"]}


class HttpFalso:
    """Devuelve las respuestas preparadas en orden y guarda las peticiones."""

    def __init__(self, *respuestas: Any) -> None:
        self.respuestas = list(respuestas)
        self.peticiones: list[tuple[str, dict[str, Any] | None]] = []

    def _siguiente(self, url: str, cuerpo: dict[str, Any] | None) -> RespuestaHttp:
        self.peticiones.append((url, cuerpo))
        r = self.respuestas.pop(0)
        if isinstance(r, Exception):
            raise r
        datos = r if isinstance(r, bytes) else json.dumps(r).encode()
        return RespuestaHttp(metodo="POST", url=url, estado=200, cabeceras={}, cuerpo=datos,
                             recibida=datetime.now(UTC), intentos=1)

    def get(self, url: str) -> RespuestaHttp:
        return self._siguiente(url, None)

    def post(self, url: str, cuerpo: bytes) -> RespuestaHttp:
        return self._siguiente(url, json.loads(cuerpo))


def respuesta_chat(contenido: str, **extra: Any) -> dict[str, Any]:
    base = {"model": "qwen3.5:9b", "message": {"role": "assistant", "content": contenido}, "done": True,
            "done_reason": "stop", "total_duration": 1_500_000_000, "load_duration": 250_000_000,
            "prompt_eval_count": 100, "eval_count": 20}
    return base | extra


def cliente(*respuestas: Any, **opciones: Any) -> tuple[ClienteOllama, HttpFalso]:
    http = HttpFalso(*respuestas)
    return ClienteOllama(url_base="http://ollama:11434/", http=http, **opciones), http


def test_chat_peticion_determinista_con_esquema() -> None:
    c, http = cliente(respuesta_chat('{"tecnicas": ["T1566"]}'), num_ctx=8192)
    r = c.chat_json("sistema", "usuario", ESQUEMA)
    url, peticion = http.peticiones[0]
    assert url == "http://ollama:11434/api/chat"
    assert peticion is not None
    assert peticion["format"] == ESQUEMA
    assert peticion["stream"] is False and peticion["think"] is False
    assert peticion["options"] == {"temperature": 0, "num_ctx": 8192, "num_predict": 512}
    assert [m["role"] for m in peticion["messages"]] == ["system", "user"]
    assert r.datos == {"tecnicas": ["T1566"]}
    assert (r.segundos_total, r.segundos_carga, r.tokens_entrada, r.tokens_salida) == (1.5, 0.25, 100, 20)


@pytest.mark.parametrize(("contenido", "motivo"), [
    ("no es json", "no es JSON"),
    ('["T1566"]', "no es un objeto"),
])
def test_chat_salida_no_valida(contenido: str, motivo: str) -> None:
    c, _ = cliente(respuesta_chat(contenido))
    with pytest.raises(ErrorOllama, match=motivo):
        c.chat_json("s", "u", ESQUEMA)


def test_chat_salida_cortada() -> None:
    c, _ = cliente(respuesta_chat('{"tecnicas": [', done_reason="length"))
    with pytest.raises(ErrorOllama, match="cortada"):
        c.chat_json("s", "u", ESQUEMA)


def test_chat_contexto_agotado() -> None:
    # Ollama recorta la entrada a num_ctx sin avisar: se detecta por los tokens.
    c, _ = cliente(respuesta_chat('{"tecnicas": []}', prompt_eval_count=8180, eval_count=12), num_ctx=8192)
    with pytest.raises(ErrorOllama, match="contexto agotado"):
        c.chat_json("s", "u", ESQUEMA)


def test_error_de_ollama_en_el_cuerpo() -> None:
    c, _ = cliente({"error": "model 'x' not found"})
    with pytest.raises(ErrorOllama, match="not found"):
        c.chat_json("s", "u", ESQUEMA)


def test_error_http_controlado() -> None:
    c, _ = cliente(ErrorHttp("POST http://ollama:11434/api/chat: error de red (timed out)"))
    with pytest.raises(ErrorOllama, match="no responde.*timed out"):
        c.chat_json("s", "u", ESQUEMA)


def test_respuesta_que_no_es_json() -> None:
    c, _ = cliente(b"<html>proxy</html>")
    with pytest.raises(ErrorOllama, match="no es JSON"):
        c.version()


def test_embeddings_por_lotes_y_en_orden() -> None:
    c, http = cliente(
        {"model": "e", "embeddings": [[1.0, 0.0], [0.0, 1.0]], "total_duration": 10**9, "prompt_eval_count": 4},
        {"model": "e", "embeddings": [[0.5, 0.5]], "total_duration": 10**9, "prompt_eval_count": 2},
        lote_embeddings=2)
    r = c.embeddings(["a", "b", "c"])
    assert r.vectores == [[1.0, 0.0], [0.0, 1.0], [0.5, 0.5]]
    assert [p["input"] for _, p in http.peticiones if p] == [["a", "b"], ["c"]]
    assert all(p["truncate"] is False for _, p in http.peticiones if p)
    assert (r.segundos_total, r.tokens_entrada) == (2.0, 6)


def test_embeddings_numero_o_dimension_incorrectos() -> None:
    c, _ = cliente({"embeddings": [[1.0]]}, lote_embeddings=2)
    with pytest.raises(ErrorOllama, match="1 vectores para 2 textos"):
        c.embeddings(["a", "b"])
    c, _ = cliente({"embeddings": [[1.0], [1.0, 2.0]]}, lote_embeddings=2)
    with pytest.raises(ErrorOllama, match="dimensiones"):
        c.embeddings(["a", "b"])


def test_modelos_con_digest() -> None:
    c, http = cliente({"models": [{"name": "qwen3.5:9b", "digest": "5667"}, {"name": "qwen3-embedding:0.6b",
                                                                             "digest": "ac6d"}]})
    assert c.modelos() == {"qwen3.5:9b": "5667", "qwen3-embedding:0.6b": "ac6d"}
    assert http.peticiones[0][0] == "http://ollama:11434/api/tags"
