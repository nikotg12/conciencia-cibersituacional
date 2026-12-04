"""Referencias congeladas (`datos/referencias/`): manifiesto y geolocalización por país.

Uso típico:

    from tfg_middleware.referencias import cargar_dbip
    geo = cargar_dbip()            # comprueba el manifiesto 3404b4af… y el SHA256 del CSV
    geo.pais("1.0.0.1")            # 'AU'
"""

from tfg_middleware.referencias.dbip import (
    ATRIBUCION_DBIP,
    FICHERO_DBIP,
    Geolocalizador,
    cargar_dbip,
    construir_geolocalizador,
)
from tfg_middleware.referencias.uso_especial import FICHEROS_IANA, UsoEspecial, bloques_de_csv, cargar_uso_especial
from tfg_middleware.referencias.manifiesto import (
    SHA256_MANIFIESTO,
    ErrorReferencia,
    leer_manifiesto,
    verificar_fichero,
)

__all__ = [
    "ATRIBUCION_DBIP",
    "FICHERO_DBIP",
    "FICHEROS_IANA",
    "SHA256_MANIFIESTO",
    "ErrorReferencia",
    "Geolocalizador",
    "UsoEspecial",
    "bloques_de_csv",
    "cargar_dbip",
    "cargar_uso_especial",
    "construir_geolocalizador",
    "leer_manifiesto",
    "verificar_fichero",
]
