"""Correlación por IoC entre `tfg-alertas` y `tfg-indicadores`.

- `logica`: observables, consulta de indicadores vigentes, coincidencia y documento (sin red).
- `python -m tfg_middleware.correlacion`: un ciclo (el temporizador lo repite cada 60 s).
"""

from tfg_middleware.correlacion.logica import Coincidencia, coincidencia, documento, observables

__all__ = ["Coincidencia", "coincidencia", "documento", "observables"]
