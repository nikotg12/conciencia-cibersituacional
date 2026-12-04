"""Latencia de las correlaciones de una ventana (se usa en los escenarios de prueba).

Uso en el SOC, como el usuario del middleware (solo lee):

    cd /opt/tfg/middleware
    sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m \
        tfg_middleware.latencia --desde 2026-11-13T10:00:00Z [--hasta …] [--csv fichero.csv]

Toma los documentos de `tfg-correlaciones` con `@timestamp` (hora del evento) en la ventana, lee
sus alertas de `tfg-alertas` por `_id` y escribe, por pareja, la hora del evento y los segundos de
cada tramo (evento → Wazuh → índice → correlación), con un resumen al final. Códigos de salida:
0 bien, 1 error.
"""

from __future__ import annotations

import argparse
import csv
import logging
import sys
from pathlib import Path
from typing import Any

from tfg_middleware.alertas.normalizacion import hora_iso
from tfg_middleware.carga.elastic import ClienteElastic
from tfg_middleware.carga.identificadores import ErrorCarga
from tfg_middleware.colectores.errores import ErrorSecreto
from tfg_middleware.colectores.secretos import leer_clave
from tfg_middleware.latencia.logica import TRAMOS, resumen, tramos

registro = logging.getLogger("tfg_middleware.latencia")

INDICE_ALERTAS = "tfg-alertas"
INDICE_CORRELACIONES = "tfg-correlaciones"
MAXIMO = 1_000  # parejas por ventana (un escenario da unas pocas)


def leer(cliente: ClienteElastic, desde: str, hasta: str | None) -> list[dict[str, Any]]:
    """Filas (alerta, indicador, valor, país y tramos) de las correlaciones de la ventana."""
    rango: dict[str, str] = {"gte": desde}
    if hasta:
        rango["lt"] = hasta
    respuesta = cliente.buscar(INDICE_CORRELACIONES, {
        "size": MAXIMO, "sort": [{"@timestamp": "asc"}],
        "query": {"range": {"@timestamp": rango}}})
    correlaciones = [a["_source"] for a in respuesta.get("hits", {}).get("hits", [])]
    if len(correlaciones) >= MAXIMO:
        raise ErrorCarga(f"más de {MAXIMO} correlaciones en la ventana: acotar con --hasta")
    ids = sorted({c.get("Enriquecimiento", {}).get("alerta_id") for c in correlaciones} - {None})
    alertas: dict[str, dict[str, Any]] = {}
    if ids:
        aciertos = cliente.buscar(INDICE_ALERTAS, {"size": len(ids), "query": {"ids": {"values": ids}}})
        alertas = {a["_id"]: a["_source"] for a in aciertos.get("hits", {}).get("hits", [])}
    filas: list[dict[str, Any]] = []
    for correlacion in correlaciones:
        enriquecimiento = correlacion.get("Enriquecimiento", {})
        id_alerta = enriquecimiento.get("alerta_id")
        alerta = alertas.get(id_alerta)
        if alerta is None:
            registro.warning("Alerta %s de la correlación %s no encontrada", id_alerta,
                             correlacion.get("event", {}).get("id"))
            continue
        amenaza = correlacion.get("threat", {}).get("enrichments", {})
        filas.append({
            "alerta": id_alerta,
            "indicador": enriquecimiento.get("indicador_id"),
            "valor": amenaza.get("matched", {}).get("atomic"),
            "pais": amenaza.get("indicator", {}).get("geo", {}).get("country_iso_code"),
            "evento": alerta.get("@timestamp"),
            **tramos(alerta, correlacion),
        })
    return filas


def _formato(valor: float | None) -> str:
    return "—" if valor is None else f"{valor:.3f}"


def _argumentos(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="python -m tfg_middleware.latencia",
                                description=(__doc__ or "").splitlines()[0])
    p.add_argument("--desde", required=True, help="hora ISO 8601 de inicio (hora del evento)")
    p.add_argument("--hasta", default=None, help="hora ISO 8601 de fin, excluida (por defecto, sin límite)")
    p.add_argument("--csv", type=Path, default=None, help="fichero CSV con una fila por pareja")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _argumentos(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    desde, hasta = hora_iso(args.desde), hora_iso(args.hasta) if args.hasta else None
    if desde is None or (args.hasta and hasta is None):
        registro.error("--desde/--hasta no son horas ISO 8601")
        return 1
    try:
        cliente = ClienteElastic("tfg_middleware", leer_clave("tfg_middleware"))
        filas = leer(cliente, desde, hasta)
    except (ErrorCarga, ErrorSecreto) as error:
        registro.error("%s", error)
        return 1

    nombres = [n for n, _, _ in TRAMOS]
    print("\t".join(["evento", "valor", "pais", *[f"{n}_s" for n in nombres]]))
    for fila in filas:
        print("\t".join([str(fila["evento"]), str(fila["valor"]), str(fila["pais"]),
                         *[_formato(fila[n]) for n in nombres]]))
    print(f"\n{len(filas)} parejas")
    for nombre, datos in resumen(filas).items():
        if datos["n"]:
            print(f"{nombre}: n={datos['n']} min={datos['min']:.3f} s "
                  f"mediana={datos['mediana']:.3f} s max={datos['max']:.3f} s")
        else:
            print(f"{nombre}: sin medidas")
    if args.csv:
        with args.csv.open("w", newline="", encoding="utf-8") as fichero:
            escritor = csv.DictWriter(fichero, fieldnames=["alerta", "indicador", "valor", "pais", "evento", *nombres])
            escritor.writeheader()
            escritor.writerows(filas)
        registro.info("CSV escrito en %s", args.csv)
    return 0


if __name__ == "__main__":
    sys.exit(main())
