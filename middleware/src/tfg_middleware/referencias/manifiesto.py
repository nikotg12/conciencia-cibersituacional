"""Manifiesto de las referencias congeladas (`MANIFIESTO.sha256`, creado al congelarlas).

El SHA256 del propio manifiesto está fijado aquí y en `scripts/obtener_referencias.sh`. Antes de
usar una referencia se comprueba el manifiesto y luego el fichero contra su línea: si alguien
cambia un fichero o el manifiesto, el middleware se detiene en lugar de usar datos distintos de
los de la memoria.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from tfg_middleware.colectores.configuracion import directorio_referencias

SHA256_MANIFIESTO = "3404b4af3fa82cf33766c67c1ef9fcd241892c3b3b3a7876723f0cb776d13f53"
NOMBRE_MANIFIESTO = "MANIFIESTO.sha256"


class ErrorReferencia(Exception):
    """Una referencia congelada falta, está mal formada o no coincide con el manifiesto."""


def _sha256(ruta: Path) -> str:
    resumen = hashlib.sha256()
    try:
        with ruta.open("rb") as fichero:
            for bloque in iter(lambda: fichero.read(1024 * 1024), b""):
                resumen.update(bloque)
    except OSError as error:
        raise ErrorReferencia(f"No se puede leer {ruta}: {error.strerror}") from None
    return resumen.hexdigest()


def leer_manifiesto(directorio: Path | None = None, *, sha256_esperado: str | None = SHA256_MANIFIESTO) -> dict[str, str]:
    """Lee el manifiesto (fichero → SHA256) tras comprobar su propio SHA256."""
    ruta = (directorio or directorio_referencias()) / NOMBRE_MANIFIESTO
    calculado = _sha256(ruta)
    if sha256_esperado is not None and calculado != sha256_esperado:
        raise ErrorReferencia(f"{ruta}: SHA256 {calculado}, se esperaba {sha256_esperado}")
    entradas: dict[str, str] = {}
    for numero, linea in enumerate(ruta.read_text(encoding="utf-8").splitlines(), 1):
        sha256, separador, nombre = linea.partition("  ")
        if not separador or len(sha256) != 64 or not nombre or nombre in entradas:
            raise ErrorReferencia(f"{ruta}, línea {numero}: mal formada o repetida")
        entradas[nombre] = sha256
    return entradas


def verificar_fichero(nombre: str, directorio: Path | None = None, *,
                      sha256_manifiesto: str | None = SHA256_MANIFIESTO) -> Path:
    """Comprueba `nombre` contra el manifiesto y devuelve su ruta."""
    base = directorio or directorio_referencias()
    entradas = leer_manifiesto(base, sha256_esperado=sha256_manifiesto)
    if nombre not in entradas:
        raise ErrorReferencia(f"{nombre} no está en el manifiesto de {base}")
    ruta = base / nombre
    calculado = _sha256(ruta)
    if calculado != entradas[nombre]:
        raise ErrorReferencia(f"{ruta}: SHA256 {calculado}, el manifiesto dice {entradas[nombre]}")
    return ruta
