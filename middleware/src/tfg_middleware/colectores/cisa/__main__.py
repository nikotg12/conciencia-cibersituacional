"""Avisos AA de CISA: generar el CSV de entrada, procesar los avisos o mirar el RSS.

Uso en el SOC, como el usuario del middleware (`PY` = `sudo -u tfg-middleware env
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m tfg_middleware.colectores.cisa`,
desde /opt/tfg/middleware):

    PY csv --carpeta <entrada>/<sello>        escribe avisos.csv por la salida estándar
    PY procesar --carpeta <entrada>/<sello>   texto limpio y referencias en el almacén
    PY rss                                    registra los AA nuevos del RSS

`scripts/subir_cisa.sh` sube la carpeta del anfitrión y llama a `csv`. Códigos de salida: 0 bien,
1 error.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

from tfg_middleware.catalogo import RUTA_ATTACK, SHA256_ATTACK, VERSION_ATTACK, ErrorCatalogo, cargar_catalogo
from tfg_middleware.colectores.almacen import Almacen
from tfg_middleware.colectores.cisa.entrada import avisos_conocidos, generar_csv
from tfg_middleware.colectores.cisa.procesado import procesar
from tfg_middleware.colectores.cisa.rss import detectar
from tfg_middleware.colectores.configuracion import directorio_datos_osint, directorio_entrada_cisa
from tfg_middleware.colectores.errores import ErrorColector
from tfg_middleware.colectores.http import ClienteHttp

registro = logging.getLogger("tfg_middleware.colectores.cisa")


def _argumentos(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="python -m tfg_middleware.colectores.cisa",
                                description=(__doc__ or "").splitlines()[0])
    p.add_argument("--detalle", action="store_true", help="registro DEBUG")
    ordenes = p.add_subparsers(dest="orden", required=True)
    o = ordenes.add_parser("csv", help="genera avisos.csv a partir de los ficheros subidos")
    o.add_argument("--carpeta", type=Path, required=True)
    o = ordenes.add_parser("procesar", help="procesa una carpeta de entrada con su avisos.csv")
    o.add_argument("--carpeta", type=Path, required=True)
    o.add_argument("--destino", type=Path, default=None, help="raíz del almacén (por defecto TFG_DATOS_OSINT)")
    o.add_argument("--catalogo", type=Path, default=RUTA_ATTACK)
    o = ordenes.add_parser("rss", help="registra los AA nuevos del RSS")
    o.add_argument("--destino", type=Path, default=None)
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _argumentos(argv)
    # El registro va a la salida de errores: la de `csv` es el propio CSV.
    logging.basicConfig(level=logging.DEBUG if args.detalle else logging.INFO, stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    os.umask(0o027)
    try:
        if args.orden == "csv":
            texto, avisos = generar_csv(args.carpeta)
            for aviso in avisos:
                registro.warning("%s", aviso)
            sys.stdout.write(texto)
        elif args.orden == "procesar":
            catalogo = cargar_catalogo(args.catalogo, sha256_esperado=SHA256_ATTACK, version_esperada=VERSION_ATTACK)
            resultado = procesar(carpeta=args.carpeta, almacen=Almacen(args.destino or directorio_datos_osint()),
                                 catalogo=catalogo)
            registro.info("Metadatos: %s", resultado.meta.ruta)
        else:
            resultado_rss = detectar(cliente=ClienteHttp(), almacen=Almacen(args.destino or directorio_datos_osint()),
                                     conocidos=avisos_conocidos(directorio_entrada_cisa()))
            registro.info("Registro: %s", resultado_rss.avisos.ruta)
    except (ErrorColector, ErrorCatalogo, OSError) as error:
        registro.error("%s", error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
