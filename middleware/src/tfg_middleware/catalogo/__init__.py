"""Catálogo MITRE ATT&CK Enterprise (STIX 2.1 oficial), referencia única de técnicas y tácticas.

Uso típico:

    from tfg_middleware.catalogo import RUTA_ATTACK, SHA256_ATTACK, VERSION_ATTACK, cargar_catalogo
    catalogo = cargar_catalogo(RUTA_ATTACK, sha256_esperado=SHA256_ATTACK, version_esperada=VERSION_ATTACK)
    catalogo.buscar("T1685.005")
"""

from tfg_middleware.catalogo.carga import (
    RUTA_ATTACK,
    SHA256_ATTACK,
    VERSION_ATTACK,
    cargar_catalogo,
    construir_catalogo,
)
from tfg_middleware.catalogo.errores import ErrorCatalogo
from tfg_middleware.catalogo.modelo import Catalogo, Tactica, Tecnica
from tfg_middleware.catalogo.traduccion import (
    Estado,
    ResultadoTraduccion,
    Traduccion,
    tecnica_padre,
    traducir,
    traducir_identificadores,
)

__all__ = [
    "RUTA_ATTACK",
    "SHA256_ATTACK",
    "VERSION_ATTACK",
    "Catalogo",
    "ErrorCatalogo",
    "Estado",
    "ResultadoTraduccion",
    "Tactica",
    "Tecnica",
    "Traduccion",
    "cargar_catalogo",
    "construir_catalogo",
    "tecnica_padre",
    "traducir",
    "traducir_identificadores",
]
