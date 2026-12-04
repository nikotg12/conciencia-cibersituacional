"""Lectura de las claves de API desde `<secretos>/<fuente>_clave`.

Normas:
- las claves solo están en esos ficheros (`root:tfg-middleware 0440`), nunca en la línea de
  órdenes, en variables de entorno ni en el registro;
- cada fuente tiene un formato fijo, que se comprueba antes de usar la clave;
- la clave se envuelve en `Secreto`, cuya representación está tachada, para que un `print`,
  un `%r` en el registro o una traza de excepción no la muestren por descuido.
"""

from __future__ import annotations

import re
from pathlib import Path

from tfg_middleware.colectores.configuracion import directorio_secretos
from tfg_middleware.colectores.errores import ErrorSecreto

# Formato de la clave de cada fuente (el mismo que comprueba scripts/guardar_clave.sh).
FORMATOS: dict[str, re.Pattern[str]] = {
    "threatfox": re.compile(r"[0-9a-f]{48}"),
    "otx": re.compile(r"[0-9a-f]{64}"),
    # Contraseña del usuario de Elasticsearch tfg_middleware, con las reglas de
    # tfg-usuarios.sh (12-64 caracteres, letras, números y . + -, sin empezar por símbolo).
    "tfg_middleware": re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]{11,63}"),
    # Contraseña del usuario de solo lectura del indexador de Wazuh (mismas reglas).
    "tfg_middleware_ro": re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]{11,63}"),
}

# Una clave nunca debería ocupar más; si el fichero es mayor, no se lee entero.
_TAMANO_MAXIMO = 4096


class Secreto:
    """Valor secreto que no se muestra al representarlo ni al convertirlo en texto."""

    __slots__ = ("_valor",)

    def __init__(self, valor: str) -> None:
        self._valor = valor

    def revelar(self) -> str:
        """Devuelve el valor. Usar solo para ponerlo en la cabecera HTTP que lo necesita."""
        return self._valor

    def __repr__(self) -> str:
        return "Secreto('***')"

    __str__ = __repr__

    def __eq__(self, otro: object) -> bool:  # útil en pruebas; no revela nada
        return isinstance(otro, Secreto) and otro._valor == self._valor

    def __hash__(self) -> int:
        return hash(self._valor)


def leer_clave(fuente: str, directorio: Path | None = None) -> Secreto:
    """Lee y valida la clave de `fuente` (`threatfox` u `otx`).

    Se admite un único salto de línea final (por si el fichero se editara a mano); cualquier
    otra diferencia con el formato es un error. Los mensajes de error no incluyen el contenido.
    """
    if fuente not in FORMATOS:
        raise ErrorSecreto(f"Fuente sin formato de clave conocido: {fuente!r}")
    ruta = (directorio or directorio_secretos()) / f"{fuente}_clave"
    try:
        with ruta.open("rb") as fichero:
            contenido = fichero.read(_TAMANO_MAXIMO + 1)
    except OSError as error:
        # strerror y la ruta bastan; no se añade nada del fichero.
        raise ErrorSecreto(f"No se puede leer la clave de {fuente} ({ruta}): {error.strerror}") from None

    if len(contenido) > _TAMANO_MAXIMO:
        raise ErrorSecreto(f"La clave de {fuente} ({ruta}) es demasiado grande")
    try:
        texto = contenido.decode("ascii")
    except UnicodeDecodeError:
        raise ErrorSecreto(f"La clave de {fuente} ({ruta}) no es ASCII") from None
    if texto.endswith("\r\n"):
        texto = texto[:-2]
    elif texto.endswith("\n"):
        texto = texto[:-1]

    if not FORMATOS[fuente].fullmatch(texto):
        # Solo la longitud, que no revela el valor y ayuda a diagnosticar (p. ej., una «n» suelta).
        raise ErrorSecreto(
            f"La clave de {fuente} ({ruta}) no tiene el formato esperado (longitud {len(texto)})"
        )
    return Secreto(texto)
