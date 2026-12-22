"""Escala de confianza de STIX 2.1 (apéndice A), comprobada en sus límites."""

from __future__ import annotations

import pytest

from tfg_middleware.colectores.confianza import VALOR_REPRESENTATIVO, etiqueta_stix


@pytest.mark.parametrize(
    ("valor", "etiqueta"),
    [
        (None, "Not Specified"),
        (0, "None"),
        (1, "Low"),
        (29, "Low"),
        (30, "Medium"),
        (69, "Medium"),
        (70, "High"),
        (100, "High"),
        (75.0, "High"),
        # Valores que aparecen en ThreatFox (respuesta de la API): 50, 65 → Medium; 75–100 → High.
        (50, "Medium"),
        (65, "Medium"),
        (85, "High"),
    ],
)
def test_tramos_del_apendice_a(valor: object, etiqueta: str) -> None:
    assert etiqueta_stix(valor) == etiqueta


@pytest.mark.parametrize("valor", [-1, 101, 50.5, "75", True, False, [75]])
def test_valores_no_validos(valor: object) -> None:
    with pytest.raises(ValueError):
        etiqueta_stix(valor)


def test_valor_representativo_cae_en_su_tramo() -> None:
    for etiqueta, valor in VALOR_REPRESENTATIVO.items():
        assert etiqueta_stix(valor) == etiqueta
