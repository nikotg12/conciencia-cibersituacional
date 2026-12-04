"""Alertas de Wazuh y Suricata, leídas de forma incremental y normalizadas.

- `normalizacion`: alerta del indexador de Wazuh → documento de `tfg-alertas` (ECS 9.5).
- `python -m tfg_middleware.alertas`: un ciclo de lectura (el temporizador lo repite cada 60 s).
"""

from tfg_middleware.alertas.normalizacion import AlertaNormalizada, ErrorNormalizacion, normalizar

__all__ = ["AlertaNormalizada", "ErrorNormalizacion", "normalizar"]
