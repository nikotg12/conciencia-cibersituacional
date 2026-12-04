"""Cliente HTTP común de los colectores (solo biblioteca estándar).

Qué garantiza:
- `User-Agent` fijo del middleware en todas las peticiones;
- **reintentos** con espera exponencial y algo de azar ante fallos transitorios (red, tiempo
  agotado, HTTP 429 y 5xx), respetando `Retry-After`; los demás 4xx no se reintentan;
- **sin redirecciones**: una respuesta 3xx es un error. Así una cabecera con clave (`Auth-Key`)
  nunca viaja a otro servidor; `urllib`, al seguir una redirección, copiaría las cabeceras;
- solo HTTPS (salvo que se permita HTTP para las pruebas con un servidor local);
- límite de tamaño de la respuesta, para no agotar la memoria con una respuesta anómala;
- registro de cada intento (método, URL, código, bytes, duración) **sin cabeceras**: las claves
  van en `cabeceras_secretas` y se tachan en cualquier texto que acabe en un mensaje de error;
- si un servicio exige la clave **en la propia URL** (exportaciones de ThreatFox), se pasa
  en `secretos_en_url`: la URL se registra, se devuelve (`RespuestaHttp.url`) y aparece en los
  errores siempre tachada (`***`).
"""

from __future__ import annotations

import http.client
import logging
import random
import socket
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

from tfg_middleware.colectores.configuracion import AGENTE_USUARIO
from tfg_middleware.colectores.errores import ErrorHttp
from tfg_middleware.colectores.secretos import Secreto

registro = logging.getLogger(__name__)

# Códigos que indican un fallo transitorio del servidor o un límite de uso: se reintentan.
CODIGOS_REINTENTABLES = frozenset({408, 429, 500, 502, 503, 504})

# Cabeceras de la respuesta que se conservan (para los metadatos del dato bruto).
_CABECERAS_CONSERVADAS = ("content-type", "content-length", "date", "etag", "last-modified", "retry-after")


@dataclass(frozen=True, slots=True)
class RespuestaHttp:
    """Respuesta completa (código 2xx) de una petición."""

    metodo: str
    url: str
    estado: int
    cabeceras: Mapping[str, str]
    cuerpo: bytes
    recibida: datetime  # UTC, al terminar de leer el cuerpo
    intentos: int


class _SinRedirecciones(urllib.request.HTTPRedirectHandler):
    """Hace que urllib trate cualquier 3xx como error en lugar de seguirlo."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


@dataclass
class ClienteHttp:
    """Cliente con reintentos. Los parámetros de espera se pueden reducir en las pruebas."""

    agente: str = AGENTE_USUARIO
    tiempo_espera: float = 60.0  # segundos por intento (conexión y lectura)
    intentos: int = 4  # total, incluido el primero
    espera_base: float = 5.0  # segundos antes del 2.º intento; se duplica en cada fallo
    espera_maxima: float = 120.0  # tope de cada espera (también para Retry-After)
    tamano_maximo: int = 64 * 1024 * 1024
    permitir_http: bool = False
    dormir: Callable[[float], None] = field(default=time.sleep, repr=False)
    azar: Callable[[], float] = field(default=random.random, repr=False)

    def __post_init__(self) -> None:
        if self.intentos < 1:
            raise ValueError("intentos debe ser ≥ 1")
        self._abridor = urllib.request.build_opener(_SinRedirecciones())

    # --- API pública -------------------------------------------------------------------------

    def get(self, url: str, *, cabeceras: Mapping[str, str] | None = None,
            cabeceras_secretas: Mapping[str, Secreto] | None = None,
            secretos_en_url: Sequence[Secreto] = ()) -> RespuestaHttp:
        return self.peticion("GET", url, cabeceras=cabeceras, cabeceras_secretas=cabeceras_secretas,
                             secretos_en_url=secretos_en_url)

    def post(self, url: str, cuerpo: bytes, *, tipo: str = "application/json",
             cabeceras: Mapping[str, str] | None = None,
             cabeceras_secretas: Mapping[str, Secreto] | None = None) -> RespuestaHttp:
        todas = {"Content-Type": tipo, **(cabeceras or {})}
        return self.peticion("POST", url, cuerpo=cuerpo, cabeceras=todas, cabeceras_secretas=cabeceras_secretas)

    def peticion(self, metodo: str, url: str, *, cuerpo: bytes | None = None,
                 cabeceras: Mapping[str, str] | None = None,
                 cabeceras_secretas: Mapping[str, Secreto] | None = None,
                 secretos_en_url: Sequence[Secreto] = ()) -> RespuestaHttp:
        """Hace la petición con reintentos y devuelve la respuesta 2xx, o lanza `ErrorHttp`."""
        secretos = [s.revelar() for s in (*(cabeceras_secretas or {}).values(), *secretos_en_url)]
        visible = _tachar(url, secretos)  # la única forma de la URL que se registra o se devuelve
        self._comprobar_url(url, visible)
        ultimo_error: ErrorHttp | None = None

        for intento in range(1, self.intentos + 1):
            try:
                return self._un_intento(metodo, url, visible, cuerpo, cabeceras, cabeceras_secretas, intento)
            except _FalloTransitorio as fallo:
                ultimo_error = ErrorHttp(_tachar(fallo.mensaje, secretos), estado=fallo.estado)
                if intento == self.intentos:
                    break
                espera = self._espera(intento, fallo.retry_after)
                registro.warning("%s %s: %s; reintento %d/%d dentro de %.1f s", metodo, visible,
                                 ultimo_error, intento + 1, self.intentos, espera)
                self.dormir(espera)
            except _FalloDefinitivo as fallo:
                raise ErrorHttp(_tachar(fallo.mensaje, secretos), estado=fallo.estado) from None

        assert ultimo_error is not None
        raise ErrorHttp(f"{metodo} {visible}: sin éxito tras {self.intentos} intentos; último: {ultimo_error}",
                        estado=ultimo_error.estado)

    # --- Interno -----------------------------------------------------------------------------

    def _comprobar_url(self, url: str, visible: str) -> None:
        esquema = urlsplit(url).scheme.lower()
        if esquema == "https" or (esquema == "http" and self.permitir_http):
            return
        raise ErrorHttp(f"Esquema no permitido en {visible!r}: solo HTTPS")

    def _espera(self, intento: int, retry_after: float | None) -> float:
        if retry_after is not None:
            return min(max(retry_after, 0.0), self.espera_maxima)
        base = self.espera_base * (2 ** (intento - 1))
        return min(base * (1 + 0.25 * self.azar()), self.espera_maxima)

    def _un_intento(self, metodo: str, url: str, visible: str, cuerpo: bytes | None,
                    cabeceras: Mapping[str, str] | None,
                    cabeceras_secretas: Mapping[str, Secreto] | None, intento: int) -> RespuestaHttp:
        # `url` solo se usa para la petición; en registros y mensajes va `visible` (tachada).
        peticion = urllib.request.Request(url, data=cuerpo, method=metodo)
        peticion.add_header("User-Agent", self.agente)
        peticion.add_header("Accept-Encoding", "identity")  # el bruto se guarda tal cual llega
        for nombre, valor in (cabeceras or {}).items():
            peticion.add_header(nombre, valor)
        for nombre, secreto in (cabeceras_secretas or {}).items():
            peticion.add_header(nombre, secreto.revelar())

        inicio = time.monotonic()
        try:
            with self._abridor.open(peticion, timeout=self.tiempo_espera) as respuesta:
                datos = respuesta.read(self.tamano_maximo + 1)
                estado = respuesta.status
                cabeceras_resp = respuesta.headers
        except urllib.error.HTTPError as error:
            duracion = time.monotonic() - inicio
            extracto = _extracto(error)
            registro.info("%s %s → HTTP %d en %.2f s (intento %d)", metodo, visible, error.code, duracion, intento)
            mensaje = f"{metodo} {visible}: HTTP {error.code} {error.reason}" + (f" — {extracto}" if extracto else "")
            if error.code in CODIGOS_REINTENTABLES:
                raise _FalloTransitorio(mensaje, error.code, _retry_after(error.headers.get("Retry-After"))) from None
            if 300 <= error.code < 400:
                destino = error.headers.get("Location", "?")
                raise _FalloDefinitivo(f"{metodo} {visible}: redirección HTTP {error.code} a {destino} (no se sigue)",
                                       error.code) from None
            raise _FalloDefinitivo(mensaje, error.code) from None
        except (urllib.error.URLError, TimeoutError, socket.timeout, ConnectionError,
                http.client.HTTPException) as error:  # p. ej., IncompleteRead: conexión cortada
            motivo = getattr(error, "reason", error)
            raise _FalloTransitorio(f"{metodo} {visible}: error de red ({motivo})", None, None) from None

        duracion = time.monotonic() - inicio
        if len(datos) > self.tamano_maximo:
            raise _FalloDefinitivo(f"{metodo} {visible}: respuesta mayor que {self.tamano_maximo} bytes", estado)
        registro.info("%s %s → HTTP %d, %d bytes en %.2f s (intento %d)",
                      metodo, visible, estado, len(datos), duracion, intento)
        conservadas = {n: v for n in _CABECERAS_CONSERVADAS if (v := cabeceras_resp.get(n)) is not None}
        return RespuestaHttp(metodo=metodo, url=visible, estado=estado, cabeceras=conservadas, cuerpo=datos,
                             recibida=datetime.now(UTC), intentos=intento)


class _FalloTransitorio(Exception):
    def __init__(self, mensaje: str, estado: int | None, retry_after: float | None) -> None:
        super().__init__(mensaje)
        self.mensaje, self.estado, self.retry_after = mensaje, estado, retry_after


class _FalloDefinitivo(Exception):
    def __init__(self, mensaje: str, estado: int | None) -> None:
        super().__init__(mensaje)
        self.mensaje, self.estado = mensaje, estado


def _retry_after(valor: str | None) -> float | None:
    """Segundos de `Retry-After` (número o fecha HTTP); None si falta o no se entiende."""
    if not valor:
        return None
    valor = valor.strip()
    if valor.isdigit():
        return float(valor)
    try:
        fecha = parsedate_to_datetime(valor)
    except (TypeError, ValueError):
        return None
    if fecha.tzinfo is None:
        fecha = fecha.replace(tzinfo=UTC)
    return max((fecha - datetime.now(UTC)).total_seconds(), 0.0)


def _extracto(error: urllib.error.HTTPError, limite: int = 200) -> str:
    """Comienzo del cuerpo de una respuesta de error, en una línea (p. ej., `unknown_auth_key`)."""
    try:
        datos = error.read(limite)
    except Exception:  # noqa: BLE001 — el extracto es opcional
        return ""
    return " ".join(datos.decode("utf-8", errors="replace").split())


def _tachar(texto: str, secretos: list[str]) -> str:
    """Sustituye cualquier aparición literal de un secreto por ***."""
    for s in secretos:
        if s:
            texto = texto.replace(s, "***")
    return texto
