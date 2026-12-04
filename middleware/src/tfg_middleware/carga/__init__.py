"""Carga de los JSONL de los colectores en Elasticsearch.

- `identificadores`: `_id` determinista de cada indicador y descarte (repetir la carga no duplica).
- `elastic`: cliente mínimo de la API `_bulk` y `_count` (solo biblioteca estándar).
- `python -m tfg_middleware.carga`: recorre `datos/osint/` y carga `tfg-indicadores` y `tfg-descartes`.
"""

from tfg_middleware.carga.identificadores import ErrorCarga, id_descarte, id_indicador

__all__ = ["ErrorCarga", "id_descarte", "id_indicador"]
