"""Cliente de Ollama: chat con salida JSON por esquema y embeddings.

Ollama corre en el anfitrión y el SOC llega a él por la NAT de VirtualBox (`http://10.0.2.2:11434`).
Solo se usan cuatro rutas de la API: `/api/chat`, `/api/embed`, `/api/tags` y
`/api/version`.

Qué garantiza:
- **temperatura 0**, sin razonamiento (`think: false`) y sin flujo (`stream: false`), con la salida
  restringida por un **esquema JSON** (`format`), para que dos ejecuciones den lo mismo;
- `num_ctx` fijo: si la entrada y la salida llenan el contexto, Ollama habría cortado el texto sin
  avisar, así que se trata como error;
- **tiempo límite** por petición y un reintento ante fallos de red o 5xx (cliente HTTP común);
- **errores controlados**: cualquier fallo (red, HTTP, error de Ollama, JSON inválido, salida
  cortada) llega como `ErrorOllama` con un mensaje propio; nunca contiene el texto analizado.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from tfg_middleware.colectores.errores import ErrorHttp
from tfg_middleware.colectores.http import ClienteHttp, RespuestaHttp

registro = logging.getLogger(__name__)

# Valores del laboratorio. La URL se puede cambiar con TFG_OLLAMA_URL.
URL_POR_DEFECTO = "http://10.0.2.2:11434"
MODELO_CHAT = "qwen3.5:9b"
MODELO_EMBEDDINGS = "qwen3-embedding:0.6b"
# Contexto: con fragmentos de 1 500 caracteres y 10 candidatas, la entrada no pasó de 1 720
# tokens; 4 096 deja margen para ella y para la salida (20 480 serían para avisos enteros).
NUM_CTX = 4_096
# Tope de la salida: una vez el modelo entró en bucle (T1059.014, .015…) hasta 13 016 tokens y
# 185 s. Una salida normal no pasa de unos 200; si se agota, la salida está cortada y es un error.
MAX_TOKENS_SALIDA = 512
TIEMPO_ESPERA = 300.0  # segundos por petición (la carga en frío del modelo de chat tarda ~7 s)
# Textos por petición a /api/embed. De uno en uno: en un lote, el vector de un texto cambia según
# los demás textos y entre repeticiones (hasta 0,004 por componente, 2026-11-13); solo, es idéntico.
LOTE_EMBEDDINGS = 1


class ErrorOllama(Exception):
    """La petición a Ollama falló o su respuesta no se puede usar."""


class _Http(Protocol):
    """Lo que el cliente necesita del cliente HTTP (permite sustituirlo en las pruebas)."""

    def get(self, url: str) -> RespuestaHttp: ...

    def post(self, url: str, cuerpo: bytes) -> RespuestaHttp: ...


@dataclass(frozen=True, slots=True)
class RespuestaChat:
    """Resultado de una petición de chat con salida JSON."""

    datos: dict[str, Any]  # el objeto JSON devuelto por el modelo
    contenido: str  # el texto tal cual (para registrar los rechazos)
    modelo: str
    segundos_total: float  # total_duration de Ollama
    segundos_carga: float  # load_duration: > 0 si el modelo estaba descargado (en frío)
    tokens_entrada: int  # prompt_eval_count
    tokens_salida: int  # eval_count


@dataclass(frozen=True, slots=True)
class RespuestaEmbeddings:
    """Vectores de varios textos, en el mismo orden que la entrada."""

    vectores: list[list[float]]
    modelo: str
    segundos_total: float
    segundos_carga: float
    tokens_entrada: int


def url_configurada() -> str:
    """URL de Ollama: la de TFG_OLLAMA_URL o, si falta o está vacía, la del laboratorio."""
    return os.environ.get("TFG_OLLAMA_URL", "").strip() or URL_POR_DEFECTO


@dataclass
class ClienteOllama:
    """Cliente mínimo de Ollama. `http` se puede sustituir en las pruebas."""

    url_base: str = field(default_factory=url_configurada)
    modelo_chat: str = MODELO_CHAT
    modelo_embeddings: str = MODELO_EMBEDDINGS
    num_ctx: int = NUM_CTX
    max_tokens_salida: int = MAX_TOKENS_SALIDA
    tiempo_espera: float = TIEMPO_ESPERA
    lote_embeddings: int = LOTE_EMBEDDINGS
    http: _Http | None = None

    def __post_init__(self) -> None:
        self.url_base = self.url_base.rstrip("/")
        if self.http is None:
            # HTTP sin TLS: Ollama no lo tiene y el tráfico no sale del anfitrión (NAT de VirtualBox).
            self.http = ClienteHttp(tiempo_espera=self.tiempo_espera, intentos=2, espera_base=2.0,
                                    permitir_http=True)

    # --- API pública -------------------------------------------------------------------------

    def version(self) -> str:
        """Versión del servidor de Ollama."""
        return str(self._get("/api/version").get("version", "?"))

    def modelos(self) -> dict[str, str]:
        """Modelos instalados: nombre → digest (resumen SHA256 del manifiesto, para la Tabla C.1)."""
        cuerpo = self._get("/api/tags")
        return {m["name"]: m.get("digest", "") for m in cuerpo.get("models", []) if "name" in m}

    def chat_json(self, sistema: str, usuario: str, esquema: Mapping[str, Any]) -> RespuestaChat:
        """Pide al modelo de chat un objeto JSON que cumpla `esquema` (temperatura 0)."""
        peticion = {
            "model": self.modelo_chat,
            "messages": [{"role": "system", "content": sistema}, {"role": "user", "content": usuario}],
            "format": dict(esquema),
            "stream": False,
            "think": False,
            "options": {"temperature": 0, "num_ctx": self.num_ctx, "num_predict": self.max_tokens_salida},
        }
        cuerpo = self._post("/api/chat", peticion)
        contenido = cuerpo.get("message", {}).get("content")
        if not isinstance(contenido, str):
            raise ErrorOllama("respuesta de /api/chat sin message.content")

        tokens_entrada = int(cuerpo.get("prompt_eval_count", 0))
        tokens_salida = int(cuerpo.get("eval_count", 0))
        if cuerpo.get("done_reason") == "length":
            raise ErrorOllama(f"salida cortada por longitud ({tokens_salida} tokens)")
        if tokens_entrada + tokens_salida >= self.num_ctx:
            # Ollama recorta la entrada para que quepa en num_ctx sin avisar: el resultado no vale.
            raise ErrorOllama(f"contexto agotado: {tokens_entrada} + {tokens_salida} tokens ≥ num_ctx {self.num_ctx}")
        try:
            datos = json.loads(contenido)
        except json.JSONDecodeError as error:
            raise ErrorOllama(f"la salida del modelo no es JSON ({error.msg})") from None
        if not isinstance(datos, dict):
            raise ErrorOllama(f"la salida del modelo no es un objeto JSON ({type(datos).__name__})")

        respuesta = RespuestaChat(
            datos=datos, contenido=contenido, modelo=str(cuerpo.get("model", self.modelo_chat)),
            segundos_total=_segundos(cuerpo, "total_duration"), segundos_carga=_segundos(cuerpo, "load_duration"),
            tokens_entrada=tokens_entrada, tokens_salida=tokens_salida)
        registro.info("chat %s: %d + %d tokens en %.2f s (carga %.2f s)", respuesta.modelo, tokens_entrada,
                      tokens_salida, respuesta.segundos_total, respuesta.segundos_carga)
        return respuesta

    def embeddings(self, textos: Sequence[str]) -> RespuestaEmbeddings:
        """Vectores de `textos` con el modelo de embeddings, por lotes y en el mismo orden."""
        vectores: list[list[float]] = []
        total = carga = 0.0
        tokens = 0
        modelo = self.modelo_embeddings
        for inicio in range(0, len(textos), self.lote_embeddings):
            lote = list(textos[inicio:inicio + self.lote_embeddings])
            # truncate=false: si un texto no cabe en el contexto del modelo, error en vez de recorte.
            cuerpo = self._post("/api/embed", {"model": self.modelo_embeddings, "input": lote, "truncate": False})
            recibidos = cuerpo.get("embeddings")
            if not isinstance(recibidos, list) or len(recibidos) != len(lote):
                n = len(recibidos) if isinstance(recibidos, list) else 0
                raise ErrorOllama(f"/api/embed devolvió {n} vectores para {len(lote)} textos")
            vectores.extend([float(x) for x in v] for v in recibidos)
            total += _segundos(cuerpo, "total_duration")
            carga += _segundos(cuerpo, "load_duration")
            tokens += int(cuerpo.get("prompt_eval_count", 0))
            modelo = str(cuerpo.get("model", modelo))
        if len({len(v) for v in vectores}) > 1:
            raise ErrorOllama("vectores de dimensiones distintas")
        registro.info("embeddings %s: %d textos, %d tokens en %.2f s (carga %.2f s)",
                      modelo, len(vectores), tokens, total, carga)
        return RespuestaEmbeddings(vectores=vectores, modelo=modelo, segundos_total=total,
                                   segundos_carga=carga, tokens_entrada=tokens)

    def descargar(self, modelo: str) -> None:
        """Saca `modelo` de la memoria de la GPU (para medir la latencia en frío)."""
        self._post("/api/generate", {"model": modelo, "keep_alive": 0})

    # --- Interno -----------------------------------------------------------------------------

    def _get(self, ruta: str) -> dict[str, Any]:
        assert self.http is not None
        try:
            respuesta = self.http.get(self.url_base + ruta)
        except ErrorHttp as error:
            raise ErrorOllama(f"Ollama no responde: {error}") from None
        return _cuerpo(respuesta, ruta)

    def _post(self, ruta: str, peticion: Mapping[str, Any]) -> dict[str, Any]:
        assert self.http is not None
        datos = json.dumps(peticion, ensure_ascii=False).encode("utf-8")
        try:
            respuesta = self.http.post(self.url_base + ruta, datos)
        except ErrorHttp as error:
            # El mensaje lleva el método, la URL, el código y el comienzo del cuerpo de error de
            # Ollama (p. ej., «model … not found»), nunca la petición con el texto analizado.
            raise ErrorOllama(f"Ollama no responde: {error}") from None
        return _cuerpo(respuesta, ruta)


def _cuerpo(respuesta: RespuestaHttp, ruta: str) -> dict[str, Any]:
    """Cuerpo JSON de una respuesta de Ollama; `ErrorOllama` si no es un objeto o trae `error`."""
    try:
        cuerpo = json.loads(respuesta.cuerpo)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ErrorOllama(f"respuesta de {ruta} que no es JSON ({len(respuesta.cuerpo)} bytes)") from None
    if not isinstance(cuerpo, dict):
        raise ErrorOllama(f"respuesta de {ruta} que no es un objeto JSON")
    if "error" in cuerpo:
        raise ErrorOllama(f"{ruta}: {cuerpo['error']}")
    return cuerpo


def _segundos(cuerpo: Mapping[str, Any], campo: str) -> float:
    """Duración de Ollama (nanosegundos) en segundos; 0 si falta."""
    try:
        return int(cuerpo.get(campo, 0)) / 1e9
    except (TypeError, ValueError):
        return 0.0
