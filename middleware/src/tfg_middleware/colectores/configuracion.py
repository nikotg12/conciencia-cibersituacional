"""Configuración común de los colectores: rutas, `User-Agent` y lectura del entorno.

Las rutas se pueden cambiar con variables de entorno (plantilla en `middleware/.env.example`);
si una variable falta o está vacía, se usa el valor por defecto del SOC. El código no lee
ficheros `.env`: en el SOC las variables las fijará la unidad de systemd
(`EnvironmentFile=`), y en las pruebas se pasan por argumento.
"""

from __future__ import annotations

import os
from pathlib import Path

# User-Agent común de todos los colectores: genérico, ASCII y sin datos personales.
AGENTE_USUARIO = "tfg-middleware/0.1 (TFG academico, recogida OSINT)"

_POR_DEFECTO = {
    "TFG_SECRETOS": "/opt/tfg/middleware/secretos",
    "TFG_DATOS_OSINT": "/opt/tfg/middleware/datos/osint",
    "TFG_REFERENCIAS": "/opt/tfg/middleware/datos/referencias",
    # Entrada de CISA: ficheros descargados a mano; root:tfg-middleware, solo lectura.
    "TFG_ENTRADA_CISA": "/opt/tfg/middleware/datos/entrada/cisa",
}


def ruta_configurada(variable: str) -> Path:
    """Ruta de la variable de entorno `variable`, o la del SOC si falta o está vacía."""
    if variable not in _POR_DEFECTO:
        raise KeyError(f"Variable de configuración desconocida: {variable}")
    valor = os.environ.get(variable, "").strip()
    return Path(valor or _POR_DEFECTO[variable])


def directorio_secretos() -> Path:
    return ruta_configurada("TFG_SECRETOS")


def directorio_datos_osint() -> Path:
    return ruta_configurada("TFG_DATOS_OSINT")


def directorio_referencias() -> Path:
    return ruta_configurada("TFG_REFERENCIAS")


def directorio_entrada_cisa() -> Path:
    return ruta_configurada("TFG_ENTRADA_CISA")
