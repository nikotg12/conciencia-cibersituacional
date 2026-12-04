"""Cliente mínimo de Elasticsearch para la carga: `_bulk` y `_count`.

Solo biblioteca estándar. TLS con la CA propia del laboratorio y autenticación básica
con el usuario `tfg_middleware`, cuya contraseña llega envuelta en `Secreto` y nunca se registra.
"""

from __future__ import annotations

import base64
import json
import logging
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tfg_middleware.carga.identificadores import ErrorCarga
from tfg_middleware.colectores.secretos import Secreto

registro = logging.getLogger(__name__)

URL_ELASTIC = "https://127.0.0.1:9200"
CA_ELASTIC = Path("/opt/tfg/elastic/certs/ca.crt")


@dataclass
class ResultadoLote:
    """Recuento de una o varias peticiones `_bulk`."""

    creados: int = 0
    actualizados: int = 0
    errores: int = 0
    # Con la acción `create`, documentos cuyo `_id` ya existía (no se reescriben).
    duplicados: int = 0
    # Primeros errores (id y tipo), para el registro; no se guardan todos.
    ejemplos_error: list[str] = field(default_factory=list)

    def sumar(self, otro: ResultadoLote) -> None:
        self.creados += otro.creados
        self.actualizados += otro.actualizados
        self.errores += otro.errores
        self.duplicados += otro.duplicados
        self.ejemplos_error.extend(otro.ejemplos_error[: max(0, 5 - len(self.ejemplos_error))])


class ClienteElastic:
    def __init__(self, usuario: str, clave: Secreto, url: str = URL_ELASTIC, ca: Path = CA_ELASTIC,
                 tiempo_limite: float = 120.0) -> None:
        self._url = url.rstrip("/")
        try:
            self._contexto = ssl.create_default_context(cafile=str(ca))
        except (OSError, ssl.SSLError) as error:
            raise ErrorCarga(f"No se puede leer la CA de Elasticsearch ({ca}): {error}") from None
        credencial = base64.b64encode(f"{usuario}:{clave.revelar()}".encode("utf-8")).decode("ascii")
        self._autorizacion = Secreto(f"Basic {credencial}")
        self._tiempo_limite = tiempo_limite

    def _peticion(self, metodo: str, ruta: str, cuerpo: bytes | None = None,
                  tipo: str = "application/json") -> dict[str, Any]:
        cabeceras = {"Authorization": self._autorizacion.revelar(), "Accept": "application/json"}
        if cuerpo is not None:
            cabeceras["Content-Type"] = tipo
        peticion = urllib.request.Request(self._url + ruta, data=cuerpo, method=metodo, headers=cabeceras)
        try:
            with urllib.request.urlopen(peticion, context=self._contexto, timeout=self._tiempo_limite) as respuesta:
                return json.load(respuesta)
        except urllib.error.HTTPError as error:
            # El cuerpo de error de Elasticsearch no contiene la credencial; se recorta igualmente.
            detalle = error.read(400).decode("utf-8", "replace")
            raise ErrorCarga(f"HTTP {error.code} en {metodo} {ruta}: {detalle}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise ErrorCarga(f"Sin respuesta de Elasticsearch en {metodo} {ruta}: {error}") from None
        except json.JSONDecodeError:
            raise ErrorCarga(f"Respuesta no JSON en {metodo} {ruta}") from None

    def indexar(self, indice: str, documentos: list[tuple[str, dict[str, Any]]],
                esperar: bool = False, accion: str = "index") -> ResultadoLote:
        """Escribe los documentos con `index` y su `_id` (crea o reescribe).

        Con `esperar`, la petición vuelve cuando los documentos ya son visibles en las búsquedas
        (`refresh=wait_for`), para que el `_count` final sea exacto. Con `accion="create"`
        (alertas, 6.3), un `_id` que ya existe no se reescribe y se cuenta en `duplicados`.
        """
        resultado = ResultadoLote()
        if not documentos:
            return resultado
        lineas: list[str] = []
        for identificador, documento in documentos:
            lineas.append(json.dumps({accion: {"_index": indice, "_id": identificador}}))
            lineas.append(json.dumps(documento, ensure_ascii=False, separators=(",", ":")))
        cuerpo = ("\n".join(lineas) + "\n").encode("utf-8")
        ruta = "/_bulk?refresh=wait_for" if esperar else "/_bulk"
        respuesta = self._peticion("POST", ruta, cuerpo, tipo="application/x-ndjson")
        for elemento in respuesta.get("items", []):
            accion = elemento.get("index") or elemento.get("create") or {}
            if accion.get("status") == 409 and "error" in accion:
                resultado.duplicados += 1
            elif "error" in accion:
                resultado.errores += 1
                if len(resultado.ejemplos_error) < 5:
                    error = accion["error"]
                    resultado.ejemplos_error.append(
                        f"{accion.get('_id')}: {error.get('type')}: {str(error.get('reason'))[:200]}")
            elif accion.get("result") == "created":
                resultado.creados += 1
            else:
                resultado.actualizados += 1
        if len(respuesta.get("items", [])) != len(documentos):
            raise ErrorCarga(f"_bulk devolvió {len(respuesta.get('items', []))} resultados para {len(documentos)} documentos")
        return resultado

    def buscar(self, indice: str, cuerpo: dict[str, Any]) -> dict[str, Any]:
        """`POST <indice>/_search` (lectura de alertas y máximo de `event.created`)."""
        datos = json.dumps(cuerpo).encode("utf-8")
        return self._peticion("POST", f"/{urllib.parse.quote(indice, safe='*,')}/_search", datos)

    def contar(self, indice: str) -> int:
        respuesta = self._peticion("GET", f"/{urllib.parse.quote(indice)}/_count")
        return int(respuesta["count"])
