"""Comprobaciones con el STIX oficial 19.2 (solo en el SOC, donde está el fichero).

Cifras de referencia, obtenidas al explorar el catálogo:
858 attack-pattern (697 vigentes: 222 técnicas y 475 subtécnicas; 149 revocadas; 12 obsoletas),
15 tácticas, 477 subtechnique-of y 149 revoked-by entre técnicas (157 contando grupos y software).
Si el fichero no está (p. ej., en otro equipo), las pruebas se saltan.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tfg_middleware.catalogo import RUTA_ATTACK, SHA256_ATTACK, VERSION_ATTACK, Catalogo, cargar_catalogo

RUTA = Path(os.environ.get("TFG_STIX_ATTACK", str(RUTA_ATTACK)))

pytestmark = pytest.mark.skipif(not os.access(RUTA, os.R_OK), reason=f"STIX real no disponible en {RUTA}")


@pytest.fixture(scope="module")
def catalogo() -> Catalogo:
    return cargar_catalogo(RUTA, sha256_esperado=SHA256_ATTACK, version_esperada=VERSION_ATTACK)


def test_recuentos_19_2(catalogo: Catalogo) -> None:
    tecnicas = list(catalogo.tecnicas.values())
    vigentes = [t for t in tecnicas if t.vigente]
    assert len(tecnicas) == 858
    assert len(catalogo.tacticas) == 15
    assert len(vigentes) == 697
    assert sum(not t.es_subtecnica for t in vigentes) == 222
    assert sum(t.es_subtecnica for t in vigentes) == 475
    assert sum(t.revocada for t in tecnicas) == 149
    assert sum(t.obsoleta for t in tecnicas) == 12
    assert sum(t.padre is not None for t in tecnicas) == 477
    assert sum(t.revocada_por is not None for t in tecnicas) == 149


def test_tacticas_nuevas_de_la_v19(catalogo: Catalogo) -> None:
    assert catalogo.tacticas["defense-impairment"].id_externo == "TA0112"
    assert catalogo.tacticas["stealth"].id_externo == "TA0005"
    assert "defense-evasion" not in catalogo.tacticas


def test_casos_del_2_4(catalogo: Catalogo) -> None:
    # T1562.001 → T1685 (reglas 92008 y 506); T1070.001 → T1685.005; T1070 sigue vigente.
    assert catalogo.buscar("T1562.001").revocada_por == "T1685"  # type: ignore[union-attr]
    assert catalogo.buscar("T1070.001").revocada_por == "T1685.005"  # type: ignore[union-attr]
    t1685_005 = catalogo.buscar("T1685.005")
    assert t1685_005 is not None and t1685_005.vigente and t1685_005.padre == "T1685"
    assert catalogo.buscar("T1685").tacticas == ("defense-impairment",)  # type: ignore[union-attr]
    t1070 = catalogo.buscar("T1070")
    assert t1070 is not None and t1070.vigente and t1070.tacticas == ("stealth",)


def test_toda_vigente_tiene_tactica_y_descripcion(catalogo: Catalogo) -> None:
    for t in catalogo.vigentes():
        assert t.tacticas, t.id_externo
        assert t.descripcion and t.nombre, t.id_externo


def test_hay_cadenas_de_revocacion(catalogo: Catalogo) -> None:
    # Tres técnicas revocadas apuntan a otra también revocada: la traducción debe seguir cadenas.
    cadenas = [
        t for t in catalogo.tecnicas.values()
        if t.revocada_por and catalogo.tecnicas[t.revocada_por].revocada
    ]
    assert len(cadenas) == 3
