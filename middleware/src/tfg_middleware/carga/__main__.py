"""Carga en Elasticsearch los indicadores y descartes de los colectores.

Uso en el SOC, como el usuario del middleware:

    cd /opt/tfg/middleware
    sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m \
        tfg_middleware.carga

Recorre `<TFG_DATOS_OSINT>` (o `--datos`): cada `*indicadores.jsonl` va a `tfg-indicadores` y
cada `*descartes.jsonl` a `tfg-descartes`, con el `_id` determinista de `identificadores`
(repetir la carga reescribe los mismos documentos). Los ficheros se cargan en orden de
recogida (`@timestamp` de su primera línea), así que, si un indicador aparece en varias
recogidas, queda la más reciente. La contraseña de `tfg_middleware` se lee de
`<TFG_SECRETOS>/tfg_middleware_clave`. Códigos de salida: 0 bien, 1 error.

Con `--ultimas-horas N` solo se cargan los ficheros recogidos en las últimas N horas
(es lo que hace `tfg-middleware-carga.timer` cada hora, para no releer la instantánea).
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from tfg_middleware.carga.elastic import CA_ELASTIC, URL_ELASTIC, ClienteElastic, ResultadoLote
from tfg_middleware.carga.identificadores import ErrorCarga, id_descarte, id_indicador
from tfg_middleware.colectores.configuracion import directorio_datos_osint
from tfg_middleware.colectores.errores import ErrorSecreto
from tfg_middleware.colectores.secretos import leer_clave

registro = logging.getLogger("tfg_middleware.carga")

USUARIO = "tfg_middleware"
# (patrón de fichero, índice, función del _id)
DESTINOS: list[tuple[str, str, Callable[[dict[str, Any]], str]]] = [
    ("*indicadores.jsonl", "tfg-indicadores", id_indicador),
    ("*descartes.jsonl", "tfg-descartes", id_descarte),
]


def _primera_marca(fichero: Path) -> str | None:
    """`@timestamp` de la primera línea (None si el fichero está vacío)."""
    with fichero.open(encoding="utf-8") as f:
        for linea in f:
            if linea.strip():
                return str(json.loads(linea).get("@timestamp", ""))
    return None


def _hora(marca: str, fichero: Path) -> datetime:
    """`@timestamp` ISO 8601 como hora con zona (falla si no lo es)."""
    try:
        hora = datetime.fromisoformat(marca)
    except ValueError:
        raise ErrorCarga(f"{fichero}: @timestamp no es ISO 8601: {marca!r}") from None
    if hora.tzinfo is None:
        raise ErrorCarga(f"{fichero}: @timestamp sin zona horaria: {marca!r}")
    return hora


def ficheros_en_orden(datos: Path, patron: str, desde: datetime | None = None) -> list[Path]:
    """Ficheros no vacíos que casan con `patron`, en orden de recogida.

    Con `desde`, solo los recogidos a partir de esa hora (`@timestamp` de la primera
    línea): la carga de cada hora no vuelve a leer la instantánea ni las recogidas antiguas.
    """
    con_marca = []
    for fichero in datos.rglob(patron):
        marca = _primera_marca(fichero)
        if marca is None:
            continue
        if desde is not None and _hora(marca, fichero) < desde:
            continue
        con_marca.append((marca, str(fichero), fichero))
    return [f for _, _, f in sorted(con_marca)]


def _documentos(fichero: Path, calcular_id: Callable[[dict[str, Any]], str]) -> Iterator[tuple[str, dict[str, Any]]]:
    with fichero.open(encoding="utf-8") as f:
        for numero, linea in enumerate(f, start=1):
            if not linea.strip():
                continue
            try:
                documento = json.loads(linea)
                yield calcular_id(documento), documento
            except (json.JSONDecodeError, ErrorCarga) as error:
                raise ErrorCarga(f"{fichero}:{numero}: {error}") from None


def cargar_fichero(cliente: ClienteElastic, fichero: Path, indice: str,
                   calcular_id: Callable[[dict[str, Any]], str], lote: int) -> tuple[int, ResultadoLote]:
    """Carga un fichero por lotes; devuelve las líneas leídas y el recuento de Elasticsearch."""
    total = ResultadoLote()
    leidas = 0
    pendientes: list[tuple[str, dict[str, Any]]] = []
    for par in _documentos(fichero, calcular_id):
        pendientes.append(par)
        leidas += 1
        if len(pendientes) >= lote:
            total.sumar(cliente.indexar(indice, pendientes))
            pendientes = []
    # El último lote espera a que todo sea visible (el _count del final debe ser exacto).
    total.sumar(cliente.indexar(indice, pendientes, esperar=True))
    return leidas, total


def _argumentos(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="python -m tfg_middleware.carga", description=(__doc__ or "").splitlines()[0])
    p.add_argument("--datos", type=Path, default=None, help="raíz de los JSONL (por defecto TFG_DATOS_OSINT)")
    p.add_argument("--url", default=URL_ELASTIC, help=f"Elasticsearch (por defecto {URL_ELASTIC})")
    p.add_argument("--ca", type=Path, default=CA_ELASTIC, help=f"CA del laboratorio (por defecto {CA_ELASTIC})")
    p.add_argument("--lote", type=int, default=1000, help="documentos por petición _bulk (por defecto 1000)")
    p.add_argument("--ultimas-horas", type=int, default=None,
                   help="solo los ficheros recogidos en las últimas N horas (por defecto, todos)")
    p.add_argument("--detalle", action="store_true", help="registro DEBUG")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _argumentos(argv)
    logging.basicConfig(level=logging.DEBUG if args.detalle else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    datos = args.datos or directorio_datos_osint()
    desde = None
    if args.ultimas_horas is not None:
        if args.ultimas_horas <= 0:
            registro.error("--ultimas-horas debe ser positivo: %d", args.ultimas_horas)
            return 1
        desde = datetime.now(UTC) - timedelta(hours=args.ultimas_horas)
        registro.info("Solo ficheros recogidos desde %s", desde.strftime("%Y-%m-%dT%H:%M:%SZ"))
    errores = 0
    try:
        cliente = ClienteElastic(USUARIO, leer_clave(USUARIO), url=args.url, ca=args.ca)
        for patron, indice, calcular_id in DESTINOS:
            resumen = ResultadoLote()
            leidas_indice = 0
            for fichero in ficheros_en_orden(datos, patron, desde):
                leidas, resultado = cargar_fichero(cliente, fichero, indice, calcular_id, args.lote)
                registro.info("%s → %s: %d líneas, %d creados, %d reescritos, %d errores",
                              fichero.relative_to(datos), indice, leidas,
                              resultado.creados, resultado.actualizados, resultado.errores)
                for ejemplo in resultado.ejemplos_error:
                    registro.error("  %s", ejemplo)
                leidas_indice += leidas
                resumen.sumar(resultado)
            errores += resumen.errores
            registro.info("%s: %d líneas, %d creados, %d reescritos, %d errores; %d documentos en el índice",
                          indice, leidas_indice, resumen.creados, resumen.actualizados, resumen.errores,
                          cliente.contar(indice))
    except (ErrorCarga, ErrorSecreto) as error:
        registro.error("%s", error)
        return 1
    return 1 if errores else 0


if __name__ == "__main__":
    sys.exit(main())
