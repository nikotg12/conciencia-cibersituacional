"""Confianza de los indicadores: escala None/Low/Med/High de STIX 2.1 (apéndice A).

Comprobado el 2026-11-09 en la especificación oficial (STIX Version 2.1, OASIS Standard,
2021-06-10, <https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html>; SHA256 del HTML
descargado `612b6150…`):

- apartado 3.2, propiedad `confidence`: entero de 0 a 100 («MUST be a number in the range of
  0-100»); si falta, la confianza «is unspecified»; las correspondencias del apéndice A «MUST be
  used when presenting the confidence value in one of those scales»;
- apéndice A, tabla None/Low/Med/High:

      Not Specified  →  propiedad ausente (N/A)
      None           →  0        (valor representativo 0)
      Low            →  1–29     (15)
      Med            →  30–69    (50)
      High           →  70–100   (85)

ECS (`threat.indicator.confidence`) usa la misma escala con las etiquetas `Not Specified`,
`None`, `Low`, `Medium` y `High`. ThreatFox da `confidence_level` de 0 a 100, la confianza de
quien publica el indicador: se toma como valor STIX y se traduce con la tabla. OTX no declara
confianza: `Not Specified`.
"""

from __future__ import annotations

from typing import Final

NO_ESPECIFICADA: Final = "Not Specified"
NINGUNA: Final = "None"
BAJA: Final = "Low"
MEDIA: Final = "Medium"
ALTA: Final = "High"

ETIQUETAS: Final = (NO_ESPECIFICADA, NINGUNA, BAJA, MEDIA, ALTA)

# Límite superior (incluido) de cada tramo del apéndice A.
_TRAMOS: Final = ((0, NINGUNA), (29, BAJA), (69, MEDIA), (100, ALTA))

# Valor representativo de cada etiqueta (columna «STIX Confidence Value» del apéndice A).
VALOR_REPRESENTATIVO: Final = {NINGUNA: 0, BAJA: 15, MEDIA: 50, ALTA: 85}


def etiqueta_stix(valor: object) -> str:
    """Etiqueta ECS/STIX para un valor de confianza 0–100.

    `None` (ausente) da `Not Specified`. Un valor que no sea entero en 0–100 (texto, decimal
    con parte fraccionaria, booleano, fuera de rango) es un error de la fuente: `ValueError`.
    Se admiten decimales exactos (75.0) porque algunos JSON no distinguen.
    """
    if valor is None:
        return NO_ESPECIFICADA
    if isinstance(valor, bool) or not isinstance(valor, (int, float)):
        raise ValueError(f"Confianza no numérica: {valor!r}")
    if isinstance(valor, float):
        if not valor.is_integer():
            raise ValueError(f"Confianza no entera: {valor!r}")
        valor = int(valor)
    if not 0 <= valor <= 100:
        raise ValueError(f"Confianza fuera del rango 0-100: {valor!r}")
    for limite, etiqueta in _TRAMOS:
        if valor <= limite:
            return etiqueta
    raise AssertionError("inalcanzable")  # pragma: no cover
