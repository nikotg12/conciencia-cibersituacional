"""Almacén de los datos OSINT: brutos, metadatos y JSONL, con manifiesto SHA256.

Estructura (raíz por defecto `/opt/tfg/middleware/datos/osint`, la única carpeta en la que
escribe el middleware):

    <raíz>/MANIFIESTO.sha256                 una línea por fichero, formato de `sha256sum`
    <raíz>/<fuente>/AAAA/MM/DD/<nombre>      ficheros de cada recogida (fecha UTC)

Reglas:
- **Nunca se sobrescribe**: si el fichero ya existe, es un error (los nombres llevan la hora UTC
  con microsegundos, así que no debería ocurrir).
- **Escritura atómica**: se escribe un temporal en la misma carpeta, se vuelca a disco y se
  enlaza con su nombre definitivo; nunca queda un fichero a medias con el nombre bueno.
- **Manifiesto de solo añadir**: tras escribir cada fichero se añade su SHA256 al manifiesto,
  con un cerrojo (`flock`) por si dos colectores escriben a la vez. `sha256sum -c` lo comprueba
  desde la raíz, y `verificar()` además detecta ficheros que no están en el manifiesto.
- Permisos 0640 (directorios 0750), sea cual sea la `umask` de quien lo ejecute.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import logging
import os
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Any

from tfg_middleware.colectores.errores import ErrorColector

registro = logging.getLogger(__name__)

NOMBRE_MANIFIESTO = "MANIFIESTO.sha256"
_NOMBRE_CERROJO = ".manifiesto.lock"
_MODO_FICHERO = 0o640
_MODO_DIRECTORIO = 0o750


@dataclass(frozen=True, slots=True)
class FicheroGuardado:
    ruta: Path
    ruta_relativa: str  # respecto a la raíz del almacén, con «/»
    sha256: str
    bytes: int


def json_canonico(objeto: Any) -> str:
    """JSON en una línea, con claves ordenadas y UTF-8 sin escapar: el mismo dato da los mismos bytes."""
    return json.dumps(objeto, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


class Almacen:
    def __init__(self, raiz: Path) -> None:
        self.raiz = raiz

    # --- Rutas -------------------------------------------------------------------------------

    @staticmethod
    def carpeta_del_dia(fuente: str, instante: datetime) -> str:
        """Ruta relativa `<fuente>/AAAA/MM/DD` para un instante UTC."""
        if instante.utcoffset() != timedelta(0):  # None (sin zona) también se rechaza
            raise ValueError("El instante debe ser UTC")
        return f"{fuente}/{instante:%Y/%m/%d}"

    @staticmethod
    def sello(instante: datetime) -> str:
        """Marca para nombres de fichero: `20261109T170829.123456Z`."""
        return instante.strftime("%Y%m%dT%H%M%S.%fZ")

    def _ruta_absoluta(self, ruta_relativa: str) -> Path:
        relativa = PurePosixPath(ruta_relativa)
        if relativa.is_absolute() or ".." in relativa.parts or not relativa.parts:
            raise ErrorColector(f"Ruta relativa no válida en el almacén: {ruta_relativa!r}")
        if relativa.name in (NOMBRE_MANIFIESTO, _NOMBRE_CERROJO):
            raise ErrorColector(f"Nombre reservado en el almacén: {relativa.name}")
        return self.raiz.joinpath(*relativa.parts)

    # --- Escritura ---------------------------------------------------------------------------

    def guardar_bytes(self, ruta_relativa: str, datos: bytes) -> FicheroGuardado:
        """Escribe `datos` en un fichero nuevo y lo añade al manifiesto."""
        ruta = self._ruta_absoluta(ruta_relativa)
        if not self.raiz.is_dir():
            raise ErrorColector(f"No existe la raíz del almacén {self.raiz}")
        self._crear_carpetas(ruta.parent)
        sha256 = hashlib.sha256(datos).hexdigest()

        descriptor, temporal = tempfile.mkstemp(dir=ruta.parent, prefix=".tmp-", suffix=".parcial")
        try:
            with os.fdopen(descriptor, "wb") as fichero:
                fichero.write(datos)
                fichero.flush()
                os.fsync(fichero.fileno())
            os.chmod(temporal, _MODO_FICHERO)
            try:
                os.link(temporal, ruta)  # falla si ya existe: nunca se sobrescribe
            except FileExistsError:
                raise ErrorColector(f"Ya existe {ruta}: el almacén no sobrescribe ficheros") from None
        except OSError as error:
            raise ErrorColector(f"No se puede escribir {ruta}: {error}") from error
        finally:
            try:
                os.unlink(temporal)
            except FileNotFoundError:
                pass
        self._sincronizar_carpeta(ruta.parent)

        relativa = PurePosixPath(ruta_relativa).as_posix()
        self._anadir_al_manifiesto(sha256, relativa)
        registro.info("Guardado %s (%d bytes, SHA256 %s)", relativa, len(datos), sha256)
        return FicheroGuardado(ruta=ruta, ruta_relativa=relativa, sha256=sha256, bytes=len(datos))

    def guardar_json(self, ruta_relativa: str, objeto: Any) -> FicheroGuardado:
        """JSON legible (sangrado) con salto de línea final; para metadatos."""
        texto = json.dumps(objeto, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n"
        return self.guardar_bytes(ruta_relativa, texto.encode("utf-8"))

    def guardar_jsonl(self, ruta_relativa: str, documentos: Iterable[Mapping[str, Any]]) -> FicheroGuardado:
        """Un documento por línea, en JSON canónico (puede estar vacío si no hay documentos)."""
        texto = "".join(json_canonico(d) + "\n" for d in documentos)
        return self.guardar_bytes(ruta_relativa, texto.encode("utf-8"))

    def _crear_carpetas(self, carpeta: Path) -> None:
        faltan: list[Path] = []
        actual = carpeta
        while not actual.exists() and actual != self.raiz:
            faltan.append(actual)
            actual = actual.parent
        for nueva in reversed(faltan):
            try:
                nueva.mkdir()
            except FileExistsError:
                continue  # la creó otro proceso a la vez
            os.chmod(nueva, _MODO_DIRECTORIO)

    @staticmethod
    def _sincronizar_carpeta(carpeta: Path) -> None:
        descriptor = os.open(carpeta, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _anadir_al_manifiesto(self, sha256: str, relativa: str) -> None:
        if any(c in relativa for c in "\n\\"):
            raise ErrorColector(f"Nombre no admitido en el manifiesto: {relativa!r}")
        cerrojo = self.raiz / _NOMBRE_CERROJO
        manifiesto = self.raiz / NOMBRE_MANIFIESTO
        with open(cerrojo, "a", encoding="utf-8") as c:
            fcntl.flock(c.fileno(), fcntl.LOCK_EX)
            try:
                nuevo = not manifiesto.exists()
                with open(manifiesto, "a", encoding="utf-8") as m:
                    m.write(f"{sha256}  {relativa}\n")
                    m.flush()
                    os.fsync(m.fileno())
                if nuevo:
                    os.chmod(manifiesto, _MODO_FICHERO)
                    os.chmod(cerrojo, _MODO_FICHERO)
            finally:
                fcntl.flock(c.fileno(), fcntl.LOCK_UN)

    # --- Verificación ------------------------------------------------------------------------

    def verificar(self) -> list[str]:
        """Comprueba el manifiesto contra el disco. Devuelve los problemas (lista vacía = correcto)."""
        problemas: list[str] = []
        manifiesto = self.raiz / NOMBRE_MANIFIESTO
        listados: dict[str, str] = {}
        if manifiesto.exists():
            for numero, linea in enumerate(manifiesto.read_text(encoding="utf-8").splitlines(), 1):
                sha256, separador, relativa = linea.partition("  ")
                if not separador or len(sha256) != 64:
                    problemas.append(f"línea {numero} del manifiesto mal formada")
                    continue
                if relativa in listados:
                    problemas.append(f"{relativa}: repetido en el manifiesto (línea {numero})")
                listados[relativa] = sha256
        for relativa, sha256 in listados.items():
            ruta = self.raiz.joinpath(*PurePosixPath(relativa).parts)
            if not ruta.is_file():
                problemas.append(f"{relativa}: falta en el disco")
            elif _sha256_fichero(ruta) != sha256:
                problemas.append(f"{relativa}: SHA256 distinto del manifiesto")
        for ruta in sorted(self.raiz.rglob("*")):
            if not ruta.is_file() or (ruta.parent == self.raiz and ruta.name in (NOMBRE_MANIFIESTO, _NOMBRE_CERROJO)):
                continue
            relativa = ruta.relative_to(self.raiz).as_posix()
            if relativa not in listados:
                problemas.append(f"{relativa}: no está en el manifiesto")
        return problemas


def _sha256_fichero(ruta: Path) -> str:
    resumen = hashlib.sha256()
    with ruta.open("rb") as fichero:
        for bloque in iter(lambda: fichero.read(1024 * 1024), b""):
            resumen.update(bloque)
    return resumen.hexdigest()
