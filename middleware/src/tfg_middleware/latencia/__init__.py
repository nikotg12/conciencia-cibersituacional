"""Latencia evento → alerta de Wazuh → `tfg-alertas` → `tfg-correlaciones`.

- `logica`: marcas, tramos y resumen (sin red).
- `python -m tfg_middleware.latencia --desde …`: tabla de las parejas de una ventana (solo lectura).
"""

from tfg_middleware.latencia.logica import TRAMOS, marcas, resumen, tramos

__all__ = ["TRAMOS", "marcas", "resumen", "tramos"]
