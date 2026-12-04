"""Utilidades comunes de las pruebas."""

from __future__ import annotations

import copy
import json
import socket
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from tfg_middleware.catalogo import Catalogo, construir_catalogo

RUTA_STIX_MINIMO = Path(__file__).parent / "datos" / "stix_minimo.json"


@pytest.fixture(scope="session")
def _paquete_original() -> dict[str, Any]:
    return json.loads(RUTA_STIX_MINIMO.read_text(encoding="utf-8"))


@pytest.fixture
def paquete(_paquete_original: dict[str, Any]) -> dict[str, Any]:
    """Copia del STIX mínimo que cada prueba puede modificar sin afectar a las demás."""
    return copy.deepcopy(_paquete_original)


@pytest.fixture(scope="session")
def catalogo_minimo(_paquete_original: dict[str, Any]) -> Catalogo:
    """Catálogo construido con el STIX mínimo (inmutable: se puede compartir)."""
    return construir_catalogo(copy.deepcopy(_paquete_original))


@dataclass
class PeticionRecibida:
    metodo: str
    ruta: str
    cabeceras: dict[str, str]
    cuerpo: bytes


@dataclass
class ServidorGuionizado:
    """Servidor HTTP local (127.0.0.1) que responde una lista de respuestas fijadas por la prueba.

    Cada respuesta es (código, cabeceras, cuerpo) o «cortar», que cierra la conexión sin responder.
    Las peticiones recibidas quedan en `peticiones` para comprobar cabeceras y cuerpo.
    """

    url: str
    respuestas: list[tuple[int, dict[str, str], bytes] | str] = field(default_factory=list)
    peticiones: list[PeticionRecibida] = field(default_factory=list)


@pytest.fixture
def servidor_http() -> Iterator[ServidorGuionizado]:
    estado: ServidorGuionizado

    class Manejador(BaseHTTPRequestHandler):
        def _atender(self) -> None:
            longitud = int(self.headers.get("Content-Length") or 0)
            cuerpo = self.rfile.read(longitud) if longitud else b""
            estado.peticiones.append(
                PeticionRecibida(self.command, self.path, {k: v for k, v in self.headers.items()}, cuerpo)
            )
            respuesta = estado.respuestas.pop(0) if estado.respuestas else (500, {}, b"sin guion")
            if respuesta == "cortar":
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
                return
            codigo, cabeceras, datos = respuesta  # type: ignore[misc]
            self.send_response(codigo)
            for nombre, valor in cabeceras.items():
                self.send_header(nombre, valor)
            self.send_header("Content-Length", str(len(datos)))
            self.end_headers()
            self.wfile.write(datos)

        do_GET = do_POST = _atender

        def log_message(self, *args: object) -> None:  # silencio en la salida de pytest
            pass

    servidor = ThreadingHTTPServer(("127.0.0.1", 0), Manejador)
    estado = ServidorGuionizado(url=f"http://127.0.0.1:{servidor.server_address[1]}")
    hilo = threading.Thread(target=servidor.serve_forever, daemon=True)
    hilo.start()
    try:
        yield estado
    finally:
        servidor.shutdown()
        servidor.server_close()


def objeto(paquete: dict[str, Any], id_externo: str) -> dict[str, Any]:
    """Devuelve el objeto del paquete con ese identificador de MITRE (T…, TA…)."""
    for o in paquete["objects"]:
        for r in o.get("external_references", []):
            if r.get("source_name") == "mitre-attack" and r.get("external_id") == id_externo:
                return o
    raise KeyError(id_externo)
