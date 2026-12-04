"""Pruebas de la traducción de identificadores al catálogo v19 (STIX mínimo)."""

from __future__ import annotations

import logging
from typing import Any

import pytest

from conftest import objeto
from tfg_middleware.catalogo import (
    Catalogo,
    Estado,
    construir_catalogo,
    tecnica_padre,
    traducir,
    traducir_identificadores,
)


def test_vigente_se_queda_igual(catalogo_minimo: Catalogo) -> None:
    t = traducir(catalogo_minimo, "T1059")
    assert (t.estado, t.tecnica, t.cadena, t.tacticas, t.motivo) == (
        Estado.VIGENTE, "T1059", ("T1059",), ("execution",), None,
    )
    assert t.traducida


def test_conserva_el_original_tal_como_llega(catalogo_minimo: Catalogo) -> None:
    t = traducir(catalogo_minimo, " t1059.001 ")
    assert (t.tecnica_original, t.tecnica) == ("t1059.001", "T1059.001")


def test_revocada_toma_las_tacticas_del_destino(catalogo_minimo: Catalogo) -> None:
    # T1562.001 trae «defense-evasion» en el STIX; las tácticas salen de T1685.
    t = traducir(catalogo_minimo, "T1562.001")
    assert (t.estado, t.tecnica, t.cadena) == (Estado.REVOCADA, "T1685", ("T1562.001", "T1685"))
    assert t.tacticas == ("stealth", "defense-impairment")


def test_subtecnica_revocada_hacia_otra_padre(catalogo_minimo: Catalogo) -> None:
    t = traducir(catalogo_minimo, "T1070.001")
    assert (t.tecnica, t.tacticas) == ("T1685.005", ("defense-impairment",))


def test_sigue_cadenas(catalogo_minimo: Catalogo) -> None:
    t = traducir(catalogo_minimo, "T9001")
    assert (t.estado, t.tecnica, t.cadena) == (Estado.REVOCADA, "T1685", ("T9001", "T9002", "T1685"))


@pytest.mark.parametrize(
    ("identificador", "estado", "motivo", "cadena"),
    [
        ("T9003", Estado.REVOCADA, "revocada sin revoked-by", ("T9003",)),
        ("T1064", Estado.OBSOLETA, "obsoleta sin sustituta", ("T1064",)),
        ("T0001", Estado.INEXISTENTE, "no existe en el catálogo", ("T0001",)),
        ("T0001.001", Estado.INEXISTENTE, "no existe en el catálogo", ("T0001.001",)),
        ("T12", Estado.MAL_FORMADO, "identificador mal formado", ("T12",)),
        ("1059", Estado.MAL_FORMADO, "identificador mal formado", ("1059",)),
        ("", Estado.MAL_FORMADO, "identificador mal formado", ("",)),
        ("TA0002", Estado.MAL_FORMADO, "identificador mal formado", ("TA0002",)),
        ("S0154", Estado.MAL_FORMADO, "identificador mal formado", ("S0154",)),
        ("$(threat.software.id)", Estado.MAL_FORMADO, "sustitución de campo de Wazuh, no es un identificador",
         ("$(threat.software.id)",)),
    ],
)
def test_sin_traduccion(
    catalogo_minimo: Catalogo, identificador: str, estado: Estado, motivo: str, cadena: tuple[str, ...]
) -> None:
    t = traducir(catalogo_minimo, identificador)
    assert (t.estado, t.tecnica, t.motivo, t.cadena, t.tacticas) == (estado, None, motivo, cadena, ())
    assert not t.traducida


def _revocar(paquete: dict[str, Any], origen: str, destino: str) -> None:
    """Cambia el destino del revoked-by de `origen`."""
    id_origen = objeto(paquete, origen)["id"]
    for o in paquete["objects"]:
        if o.get("relationship_type") == "revoked-by" and o["source_ref"] == id_origen:
            o["target_ref"] = objeto(paquete, destino)["id"]


def test_detecta_ciclos(paquete: dict[str, Any]) -> None:
    _revocar(paquete, "T9002", "T9001")  # T9001 → T9002 → T9001
    catalogo = construir_catalogo(paquete)
    t = traducir(catalogo, "T9001")
    assert (t.tecnica, t.motivo, t.cadena) == (None, "ciclo de revoked-by", ("T9001", "T9002", "T9001"))


def test_detecta_autociclo(paquete: dict[str, Any]) -> None:
    _revocar(paquete, "T9002", "T9002")
    t = traducir(construir_catalogo(paquete), "T9002")
    assert (t.tecnica, t.motivo, t.cadena) == (None, "ciclo de revoked-by", ("T9002", "T9002"))


def test_revocada_hacia_obsoleta(paquete: dict[str, Any]) -> None:
    _revocar(paquete, "T1562.001", "T1064")
    t = traducir(construir_catalogo(paquete), "T1562.001")
    assert (t.estado, t.tecnica, t.motivo) == (Estado.REVOCADA, None, "revoked-by hacia una técnica obsoleta")


def test_lista_quita_y_registra_las_que_no_traducen(
    catalogo_minimo: Catalogo, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="tfg_middleware.catalogo.traduccion"):
        r = traducir_identificadores(
            catalogo_minimo, ["T1562.001", "T1685", "T1064", "T1059", "t1059"], contexto="regla 92008"
        )
    # T1562.001 y T1685 llevan a la misma técnica; T1059 y t1059 también: se conserva la primera.
    assert r.tecnicas == ("T1685", "T1059")
    assert [t.tecnica_original for t in r.traducidas] == ["T1562.001", "T1059"]
    assert [t.tecnica_original for t in r.sin_traduccion] == ["T1064"]
    assert "Técnica sin traducción en regla 92008: T1064 (obsoleta, obsoleta sin sustituta)" in caplog.text


def test_lista_vacia(catalogo_minimo: Catalogo) -> None:
    r = traducir_identificadores(catalogo_minimo, [])
    assert (r.traducidas, r.sin_traduccion, r.tecnicas) == ((), (), ())


@pytest.mark.parametrize(
    ("tecnica", "padre"),
    [
        ("T1685.005", "T1685"),
        ("t1685.005", "T1685"),
        ("T1685", "T1685"),
        ("T1059.001", "T1059"),
        # T1070.001 perdió su subtechnique-of (relación revocada): no sube a T1070.
        ("T1070.001", "T1070.001"),
        ("T0001.001", "T0001.001"),
    ],
)
def test_tecnica_padre_por_subtechnique_of(catalogo_minimo: Catalogo, tecnica: str, padre: str) -> None:
    assert tecnica_padre(catalogo_minimo, tecnica) == padre


def test_t1070_y_t1685_005_no_coinciden_ni_por_padre(catalogo_minimo: Catalogo) -> None:
    # Caso real: Wazuh da T1070 y el informe OSINT, T1685.005.
    wazuh = traducir(catalogo_minimo, "T1070").tecnica
    osint = traducir(catalogo_minimo, "T1685.005").tecnica
    assert wazuh is not None and osint is not None
    assert tecnica_padre(catalogo_minimo, wazuh) != tecnica_padre(catalogo_minimo, osint)
