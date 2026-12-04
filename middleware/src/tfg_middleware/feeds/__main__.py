"""Calcula la tabla de feeds sobre la instantánea de 30 días.

Uso en el SOC, como el usuario del middleware:

    cd /opt/tfg/middleware
    sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m \
        tfg_middleware.feeds --salida /tmp/tfg-feeds

Lee los `*indicadores.jsonl` de `--carpeta` (por defecto, la instantánea
`instantanea_20261109T192318Z`, que es la referencia de las cifras y no se repite) y escribe
`tabla-feeds.csv` y `tabla-feeds.md` en `--salida`, que debe existir. No usa Elasticsearch.
Códigos de salida: 0 bien, 1 error.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from tfg_middleware.carga.identificadores import ErrorCarga
from tfg_middleware.colectores.configuracion import directorio_datos_osint
from tfg_middleware.feeds.tabla import calcular_tabla, tabla_csv, tabla_markdown

registro = logging.getLogger("tfg_middleware.feeds")

INSTANTANEA = "instantanea_20261109T192318Z"


def _documentos(carpeta: Path) -> Iterator[dict[str, Any]]:
    for fichero in sorted(carpeta.rglob("*indicadores.jsonl")):
        registro.info("Leyendo %s", fichero)
        with fichero.open(encoding="utf-8") as f:
            for numero, linea in enumerate(f, start=1):
                if linea.strip():
                    try:
                        yield json.loads(linea)
                    except json.JSONDecodeError as error:
                        raise ErrorCarga(f"{fichero}:{numero}: {error}") from None


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m tfg_middleware.feeds", description=(__doc__ or "").splitlines()[0])
    p.add_argument("--carpeta", type=Path, default=None,
                   help=f"carpeta con los JSONL (por defecto <TFG_DATOS_OSINT>/{INSTANTANEA})")
    p.add_argument("--salida", type=Path, required=True, help="carpeta donde escribir tabla-feeds.csv y .md")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    carpeta = args.carpeta or directorio_datos_osint() / INSTANTANEA
    try:
        if not carpeta.is_dir():
            raise ErrorCarga(f"No existe la carpeta {carpeta}")
        filas = calcular_tabla(_documentos(carpeta))
        if not filas:
            raise ErrorCarga(f"No hay indicadores en {carpeta}")
        (args.salida / "tabla-feeds.csv").write_text(tabla_csv(filas), encoding="utf-8")
        (args.salida / "tabla-feeds.md").write_text(tabla_markdown(filas), encoding="utf-8")
    except (ErrorCarga, OSError, KeyError) as error:
        registro.error("%s", error)
        return 1
    registro.info("Tabla de %d filas en %s", len(filas), args.salida)
    return 0


if __name__ == "__main__":
    sys.exit(main())
