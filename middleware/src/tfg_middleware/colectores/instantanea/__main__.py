"""Toma la instantánea retrospectiva de ThreatFox y OTX.

Uso en el SOC, como el usuario del middleware:

    cd /opt/tfg/middleware
    sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m \
        tfg_middleware.colectores.instantanea --dias-atras 30

Las dos claves se leen de `<TFG_SECRETOS>/threatfox_clave` y `otx_clave`; nunca se pasan por
argumento. El catálogo ATT&CK 19.2 se carga con su SHA256. La salida va a
`<TFG_DATOS_OSINT>/instantanea_<AAAAMMDDTHHMMSSZ>/` (o bajo `--destino`, que debe existir).
Códigos de salida: 0 bien, 1 error (en algún feed o antes de empezar).
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

from tfg_middleware.catalogo import RUTA_ATTACK, SHA256_ATTACK, VERSION_ATTACK, ErrorCatalogo, cargar_catalogo
from tfg_middleware.colectores.almacen import Almacen
from tfg_middleware.colectores.configuracion import directorio_datos_osint
from tfg_middleware.colectores.errores import ErrorColector
from tfg_middleware.colectores.http import ClienteHttp
from tfg_middleware.colectores.instantanea.recogida import tomar
from tfg_middleware.colectores.instantanea.ventana import DIAS_MAXIMO, DIAS_MINIMO
from tfg_middleware.colectores.secretos import leer_clave
from tfg_middleware.referencias.dbip import cargar_dbip
from tfg_middleware.referencias.manifiesto import ErrorReferencia
from tfg_middleware.referencias.uso_especial import cargar_uso_especial

registro = logging.getLogger("tfg_middleware.colectores.instantanea")


def _dias(texto: str) -> int:
    try:
        valor = int(texto)
    except ValueError:
        raise argparse.ArgumentTypeError(f"no es un entero: {texto!r}") from None
    if not DIAS_MINIMO <= valor <= DIAS_MAXIMO:
        raise argparse.ArgumentTypeError(f"debe estar entre {DIAS_MINIMO} y {DIAS_MAXIMO}")
    return valor


def _argumentos(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="python -m tfg_middleware.colectores.instantanea",
                                description=(__doc__ or "").splitlines()[0])
    p.add_argument("--dias-atras", type=_dias, default=30,
                   help=f"ventana [ahora − N días, ahora] ({DIAS_MINIMO}-{DIAS_MAXIMO}, por defecto 30)")
    p.add_argument("--destino", type=Path, default=None, help="raíz del almacén (por defecto TFG_DATOS_OSINT)")
    p.add_argument("--catalogo", type=Path, default=RUTA_ATTACK, help="STIX de ATT&CK 19.2 (se comprueba el SHA256)")
    p.add_argument("--sin-geo", action="store_true", help="no geolocalizar (no carga DB-IP ni los registros de IANA)")
    p.add_argument("--detalle", action="store_true", help="registro DEBUG")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _argumentos(argv)
    logging.basicConfig(level=logging.DEBUG if args.detalle else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    os.umask(0o027)  # ficheros 0640 y carpetas 0750 aunque sudo deje otra umask
    try:
        clave_tf = leer_clave("threatfox")
        clave_otx = leer_clave("otx")
        catalogo = cargar_catalogo(args.catalogo, sha256_esperado=SHA256_ATTACK, version_esperada=VERSION_ATTACK)
        geo = None if args.sin_geo else cargar_dbip()
        uso_especial = None if args.sin_geo else cargar_uso_especial()
        almacen = Almacen(args.destino or directorio_datos_osint())
        resultado = tomar(cliente=ClienteHttp(), clave_threatfox=clave_tf, clave_otx=clave_otx, almacen=almacen,
                          dias=args.dias_atras, catalogo=catalogo, geo=geo, uso_especial=uso_especial)
    except (ErrorColector, ErrorReferencia, ErrorCatalogo) as error:
        registro.error("%s", error)
        return 1
    registro.info("Metadatos: %s", resultado.meta.ruta)
    return 1 if resultado.errores else 0


if __name__ == "__main__":
    sys.exit(main())
