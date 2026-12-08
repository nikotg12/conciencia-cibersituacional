"""Un ciclo de correlación por IoC: alertas de 24 h contra indicadores de 30 días.

Uso en el SOC, como el usuario del middleware:

    cd /opt/tfg/middleware
    sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m \
        tfg_middleware.correlacion [--desde 2026-11-03T00:00:00Z]

Ventana: alertas de `tfg-alertas` con `@timestamp` en las últimas 24 h (o desde `--desde`, para
repetir la correlación sobre el histórico) y algún observable. Indicadores vigentes: última
observación posterior al inicio de la ventana menos 30 días. Las parejas se escriben en
`tfg-correlaciones` con `create` y `_id` determinista: repetir el ciclo no duplica y conserva la
hora de la primera detección (`event.created`). Lectura y escritura con `tfg_middleware`.
`tfg-middleware-ciclo.timer` lo ejecuta cada 60 s, después de las alertas. Códigos de salida: 0 bien, 1 error.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections import Counter, defaultdict
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from tfg_middleware.alertas.normalizacion import hora_iso
from tfg_middleware.carga.elastic import ClienteElastic, ResultadoLote
from tfg_middleware.carga.identificadores import ErrorCarga
from tfg_middleware.colectores.errores import ErrorSecreto
from tfg_middleware.colectores.secretos import leer_clave
from tfg_middleware.correlacion.logica import (
    CAMPOS,
    INDICE_INDICADORES,
    coincidencia,
    consulta_indicadores,
    documento,
    id_correlacion,
    observables,
    valores_indicador,
)

registro = logging.getLogger("tfg_middleware.correlacion")

INDICE_ALERTAS = "tfg-alertas"
INDICE = "tfg-correlaciones"
VENTANA_ALERTAS = timedelta(hours=24)
VIGENCIA = timedelta(days=30)
PAGINA = 500
VALORES_POR_CONSULTA = 500   # valores de alertas por consulta de indicadores
MAXIMO_INDICADORES = 10_000  # aciertos por consulta (límite de `size` sin paginar)


def _iso(momento: datetime) -> str:
    return momento.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def alertas_con_observables(cliente: ClienteElastic, desde: str) -> Iterator[tuple[str, dict[str, Any]]]:
    """(`_id`, documento) de las alertas con `@timestamp >= desde` y algún observable."""
    cuerpo: dict[str, Any] = {
        "size": PAGINA,
        "sort": [{"@timestamp": "asc"}, {"event.id": "asc"}],
        "query": {"bool": {
            "filter": [{"range": {"@timestamp": {"gte": desde}}}],
            "should": [{"exists": {"field": campo}} for campo, _ in CAMPOS.values()],
            "minimum_should_match": 1,
        }},
        "track_total_hits": False,
    }
    while True:
        aciertos = cliente.buscar(INDICE_ALERTAS, cuerpo).get("hits", {}).get("hits", [])
        if not aciertos:
            return
        for acierto in aciertos:
            yield acierto["_id"], acierto["_source"]
        cuerpo["search_after"] = aciertos[-1]["sort"]


def indicadores(cliente: ClienteElastic, valores: dict[str, set[str]], corte: str) -> dict[str, dict[str, Any]]:
    """Indicadores vigentes que contienen algún valor, por `_id` (consultas por trozos)."""
    encontrados: dict[str, dict[str, Any]] = {}
    for tipo, conjunto in valores.items():
        lista = sorted(conjunto)
        for i in range(0, len(lista), VALORES_POR_CONSULTA):
            trozo = {tipo: set(lista[i:i + VALORES_POR_CONSULTA])}
            respuesta = cliente.buscar(INDICE_INDICADORES, consulta_indicadores(trozo, corte, MAXIMO_INDICADORES))
            total = respuesta.get("hits", {}).get("total", {}).get("value", 0)
            if total > MAXIMO_INDICADORES:
                raise ErrorCarga(f"{total} indicadores para un trozo de {tipo}: más que el máximo sin paginar")
            for acierto in respuesta.get("hits", {}).get("hits", []):
                encontrados[acierto["_id"]] = acierto["_source"]
    return encontrados


def ciclo(cliente: ClienteElastic, desde: str | None, ahora: datetime | None = None) -> int:
    """Lee, correlaciona y escribe; devuelve el número de errores."""
    momento = ahora or datetime.now(UTC)
    inicio = desde or _iso(momento - VENTANA_ALERTAS)
    corte = _iso(datetime.fromisoformat(inicio.replace("Z", "+00:00")) - VIGENCIA)
    registro.info("Alertas desde %s; indicadores vigentes desde %s", inicio, corte)

    alertas: dict[str, dict[str, Any]] = {}
    por_valor: dict[tuple[str, str], list[str]] = defaultdict(list)  # (tipo, valor) → alertas
    for id_alerta, alerta in alertas_con_observables(cliente, inicio):
        alertas[id_alerta] = alerta
        for tipo, conjunto in observables(alerta).items():
            for valor in conjunto:
                por_valor[(tipo, valor)].append(id_alerta)
    valores: dict[str, set[str]] = defaultdict(set)
    for tipo, valor in por_valor:
        valores[tipo].add(valor)
    registro.info("%d alertas con observables; valores distintos: %s", len(alertas),
                  {t: len(v) for t, v in sorted(valores.items())})

    vigentes = indicadores(cliente, valores, corte) if valores else {}
    registro.info("%d indicadores vigentes con algún valor común", len(vigentes))

    # Parejas: para cada indicador, las alertas que comparten alguno de sus valores.
    documentos: list[tuple[str, dict[str, Any]]] = []
    por_tipo = Counter[str]()
    por_feed = Counter[str]()
    marca = _iso(momento)
    for id_indicador, indicador in vigentes.items():
        candidatas = {a for t in CAMPOS for v in valores_indicador(indicador, t) for a in por_valor.get((t, v), [])}
        for id_alerta in sorted(candidatas):
            encontrada = coincidencia(alertas[id_alerta], indicador)
            if encontrada is None:  # p. ej. dominio de un indicador de tipo url
                continue
            documentos.append((id_correlacion(id_alerta, id_indicador),
                               documento(id_alerta, alertas[id_alerta], id_indicador, indicador, encontrada, marca)))
            por_tipo[encontrada.tipo] += 1
            por_feed[str(indicador.get("threat", {}).get("feed", {}).get("name"))] += 1

    resultado = ResultadoLote()
    for i in range(0, len(documentos), PAGINA):
        resultado.sumar(cliente.indexar(INDICE, documentos[i:i + PAGINA], esperar=True, accion="create"))
    for ejemplo in resultado.ejemplos_error:
        registro.error("  %s", ejemplo)
    registro.info("%d parejas (%s; %s): %d nuevas, %d ya existían, %d errores", len(documentos),
                  dict(sorted(por_tipo.items())), dict(sorted(por_feed.items())),
                  resultado.creados, resultado.duplicados, resultado.errores)
    registro.info("%s: %d documentos", INDICE, cliente.contar(INDICE))
    return resultado.errores


def _argumentos(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="python -m tfg_middleware.correlacion",
                                description=(__doc__ or "").splitlines()[0])
    p.add_argument("--desde", default=None, help="hora ISO 8601 de inicio de la ventana (por defecto, hace 24 h)")
    p.add_argument("--detalle", action="store_true", help="registro DEBUG")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _argumentos(argv)
    logging.basicConfig(level=logging.DEBUG if args.detalle else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    desde = None
    if args.desde:
        desde = hora_iso(args.desde)
        if desde is None:
            registro.error("--desde no es una hora ISO 8601: %r", args.desde)
            return 1
    try:
        cliente = ClienteElastic("tfg_middleware", leer_clave("tfg_middleware"))
        return 1 if ciclo(cliente, desde) else 0
    except (ErrorCarga, ErrorSecreto) as error:
        registro.error("%s", error)
        return 1


if __name__ == "__main__":
    sys.exit(main())
