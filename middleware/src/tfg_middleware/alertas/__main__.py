"""Un ciclo de lectura incremental de alertas de Wazuh hacia `tfg-alertas`.

Uso en el SOC, como el usuario del middleware:

    cd /opt/tfg/middleware
    sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m \
        tfg_middleware.alertas [--desde 2026-11-10T00:00:00Z]

Marca de lectura: la hora de Wazuh (`event.created`) de la última alerta ya copiada en
`tfg-alertas`, menos 2 minutos de solape (por si alguna alerta se indexó tarde). Si el índice
está vacío, se empieza en `DESDE_INICIAL` (después de `base-limpia-v1`, sin las alertas de SCA
antiguas). Lo releído en el solape no se duplica: el `_id` es determinista y se escribe con
`create`. Lectura con `tfg_middleware_ro` (solo lectura del indexador de Wazuh); escritura con
`tfg_middleware`. `tfg-middleware-ciclo.timer` lo ejecuta cada 60 s. Códigos de salida: 0 bien, 1 error.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections import Counter
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from tfg_middleware.alertas.normalizacion import ErrorNormalizacion, hora_iso, normalizar
from tfg_middleware.carga.elastic import CA_ELASTIC, URL_ELASTIC, ClienteElastic, ResultadoLote
from tfg_middleware.carga.identificadores import ErrorCarga
from tfg_middleware.catalogo import RUTA_ATTACK, SHA256_ATTACK, VERSION_ATTACK, Catalogo, ErrorCatalogo, cargar_catalogo
from tfg_middleware.colectores.errores import ErrorSecreto
from tfg_middleware.colectores.secretos import leer_clave

registro = logging.getLogger("tfg_middleware.alertas")

URL_WAZUH = "https://wazuh.indexer:9201"  # 127.0.0.1 en /etc/hosts del SOC (nombre del certificado)
CA_WAZUH = Path("/opt/tfg/middleware/certs/wazuh-root-ca.pem")
PATRON_WAZUH = "wazuh-alerts-4.x-*"
INDICE = "tfg-alertas"
DESDE_INICIAL = "2026-11-03T18:41:40.000000Z"
SOLAPE = timedelta(minutes=2)
PAGINA = 500
# No se leen del indexador: `full_log` y el mensaje completo de Windows repiten la línea de órdenes.
EXCLUIDOS = ["full_log", "data.win.system.message"]


def marca_de_lectura(destino: ClienteElastic) -> str:
    """Hora desde la que leer: última `event.created` de `tfg-alertas` menos el solape."""
    respuesta = destino.buscar(INDICE, {"size": 0, "aggs": {"ultima": {"max": {"field": "event.created"}}}})
    valor = respuesta.get("aggregations", {}).get("ultima", {}).get("value_as_string")
    if not valor:
        return DESDE_INICIAL
    ultima = datetime.fromisoformat(str(hora_iso(valor)).replace("Z", "+00:00"))
    return (ultima - SOLAPE).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def paginas(origen: ClienteElastic, desde: str) -> Iterator[list[dict[str, Any]]]:
    """Alertas con `timestamp >= desde`, en orden, por páginas (`search_after`, sin scroll)."""
    cuerpo: dict[str, Any] = {
        "size": PAGINA,
        "sort": [{"timestamp": "asc"}, {"id": "asc"}],
        "query": {"range": {"timestamp": {"gte": desde}}},
        "_source": {"excludes": EXCLUIDOS},
        "track_total_hits": False,
    }
    while True:
        aciertos = origen.buscar(PATRON_WAZUH, cuerpo).get("hits", {}).get("hits", [])
        if not aciertos:
            return
        yield [a["_source"] for a in aciertos]
        cuerpo["search_after"] = aciertos[-1]["sort"]


def ciclo(origen: ClienteElastic, destino: ClienteElastic, catalogo: Catalogo, desde: str | None) -> int:
    """Lee, normaliza y escribe; devuelve el número de errores."""
    inicio = desde or marca_de_lectura(destino)
    registro.info("Leyendo alertas de Wazuh desde %s", inicio)
    leidas = Counter[str]()
    observables = Counter[str]()
    metodos = Counter[str]()
    escritura = {f: ResultadoLote() for f in ("wazuh", "suricata")}
    errores = 0
    for pagina in paginas(origen, inicio):
        lotes: dict[str, list[tuple[str, dict[str, Any]]]] = {"wazuh": [], "suricata": []}
        for alerta in pagina:
            try:
                normalizada = normalizar(alerta, catalogo)
            except ErrorNormalizacion as error:
                errores += 1
                registro.error("Alerta descartada: %s", error)
                continue
            leidas[normalizada.fuente] += 1
            metodos[normalizada.documento["Enriquecimiento"]["metodo"]] += 1
            observables.update(normalizada.observables or ("sin_observables",))
            lotes[normalizada.fuente].append((normalizada.id_documento, normalizada.documento))
        for fuente, documentos in lotes.items():
            resultado = destino.indexar(INDICE, documentos, esperar=True, accion="create")
            for ejemplo in resultado.ejemplos_error:
                registro.error("  %s", ejemplo)
            escritura[fuente].sumar(resultado)
        if any(r.errores for r in escritura.values()):
            # La marca es la última alerta escrita: no se sigue para no saltarse las que fallaron.
            break
    errores += sum(r.errores for r in escritura.values())
    for fuente, resultado in escritura.items():
        registro.info("%s: %d leídas, %d escritas, %d ya existían (solape o retransmisión), %d errores",
                      fuente, leidas[fuente], resultado.creados, resultado.duplicados, resultado.errores)
    registro.info("Técnica: %s", dict(sorted(metodos.items())))
    registro.info("Observables: %s", dict(sorted(observables.items())))
    registro.info("%s: %d documentos", INDICE, destino.contar(INDICE))
    return errores


def _argumentos(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="python -m tfg_middleware.alertas", description=(__doc__ or "").splitlines()[0])
    p.add_argument("--desde", default=None, help="hora ISO 8601 desde la que leer (por defecto, la marca)")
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
        catalogo = cargar_catalogo(RUTA_ATTACK, sha256_esperado=SHA256_ATTACK, version_esperada=VERSION_ATTACK)
        origen = ClienteElastic("tfg_middleware_ro", leer_clave("tfg_middleware_ro"), url=URL_WAZUH, ca=CA_WAZUH)
        destino = ClienteElastic("tfg_middleware", leer_clave("tfg_middleware"), url=URL_ELASTIC, ca=CA_ELASTIC)
        return 1 if ciclo(origen, destino, catalogo, desde) else 0
    except (ErrorCarga, ErrorSecreto, ErrorCatalogo) as error:
        registro.error("%s", error)
        return 1


if __name__ == "__main__":
    sys.exit(main())
