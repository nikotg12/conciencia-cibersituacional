"""Lógica de la latencia evento → alerta → índice → correlación, sin red.

Cuatro marcas, todas en UTC:
- `evento`: `@timestamp` de la alerta en `tfg-alertas` (hora del paquete en Suricata o `utcTime` de Sysmon).
- `wazuh`: `event.created` de la alerta (hora en que el gestor de Wazuh generó la alerta).
- `indice`: `event.ingested` de la alerta (hora en que el middleware la escribió en `tfg-alertas`).
- `correlacion`: `event.created` del documento de `tfg-correlaciones` (primera detección de la pareja).
"""

from __future__ import annotations

import statistics
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

# Tramos que se miden, en orden: (nombre, marca inicial, marca final).
TRAMOS: tuple[tuple[str, str, str], ...] = (
    ("evento_wazuh", "evento", "wazuh"),
    ("wazuh_indice", "wazuh", "indice"),
    ("indice_correlacion", "indice", "correlacion"),
    ("total", "evento", "correlacion"),
)


def _momento(valor: Any) -> datetime | None:
    """ISO 8601 (con `Z` o desfase) → `datetime` con zona; `None` si falta o no se entiende."""
    if not isinstance(valor, str) or not valor:
        return None
    try:
        momento = datetime.fromisoformat(valor.replace("Z", "+00:00"))
    except ValueError:
        return None
    return momento if momento.tzinfo is not None else None


def marcas(alerta: Mapping[str, Any], correlacion: Mapping[str, Any]) -> dict[str, datetime | None]:
    """Las cuatro marcas de una pareja (alerta de `tfg-alertas`, documento de `tfg-correlaciones`)."""
    evento_alerta = alerta.get("event", {})
    return {
        "evento": _momento(alerta.get("@timestamp")),
        "wazuh": _momento(evento_alerta.get("created")),
        "indice": _momento(evento_alerta.get("ingested")),
        "correlacion": _momento(correlacion.get("event", {}).get("created")),
    }


def tramos(alerta: Mapping[str, Any], correlacion: Mapping[str, Any]) -> dict[str, float | None]:
    """Segundos de cada tramo; `None` si falta alguna de sus dos marcas."""
    m = marcas(alerta, correlacion)
    resultado: dict[str, float | None] = {}
    for nombre, inicio, fin in TRAMOS:
        a, b = m[inicio], m[fin]
        resultado[nombre] = (b - a).total_seconds() if a is not None and b is not None else None
    return resultado


def resumen(filas: Iterable[Mapping[str, float | None]]) -> dict[str, dict[str, float | int]]:
    """Por tramo: número de medidas, mínimo, mediana y máximo (en segundos)."""
    lista = list(filas)
    salida: dict[str, dict[str, float | int]] = {}
    for nombre, _, _ in TRAMOS:
        valores = [f[nombre] for f in lista if f.get(nombre) is not None]
        numeros = [float(v) for v in valores if v is not None]
        if not numeros:
            salida[nombre] = {"n": 0}
            continue
        salida[nombre] = {"n": len(numeros), "min": min(numeros),
                          "mediana": statistics.median(numeros), "max": max(numeros)}
    return salida
