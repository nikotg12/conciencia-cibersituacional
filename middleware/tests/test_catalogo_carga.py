"""Pruebas de la carga del catálogo con el STIX mínimo hecho a mano (tests/datos/stix_minimo.json)."""

from __future__ import annotations

import dataclasses
import hashlib
import logging
from pathlib import Path
from typing import Any

import pytest

from conftest import RUTA_STIX_MINIMO, objeto
from tfg_middleware.catalogo import Catalogo, ErrorCatalogo, cargar_catalogo, construir_catalogo

SHA256_MINIMO = hashlib.sha256(RUTA_STIX_MINIMO.read_bytes()).hexdigest()


@pytest.fixture
def catalogo() -> Catalogo:
    return cargar_catalogo(RUTA_STIX_MINIMO, sha256_esperado=SHA256_MINIMO, version_esperada="19.2")


# --- Carga correcta -----------------------------------------------------------------------


def test_version_y_resumen(catalogo: Catalogo) -> None:
    assert catalogo.version == "19.2"
    assert catalogo.version_especificacion == "3.3.0"
    assert catalogo.sha256 == SHA256_MINIMO


def test_tacticas_en_el_orden_de_la_matriz(catalogo: Catalogo) -> None:
    assert list(catalogo.tacticas) == ["execution", "stealth", "defense-impairment"]
    assert [t.orden for t in catalogo.tacticas.values()] == [0, 1, 2]
    impairment = catalogo.tacticas["defense-impairment"]
    assert (impairment.id_externo, impairment.nombre) == ("TA0112", "Defense Impairment")
    assert catalogo.tactica_por_id("ta0005") == catalogo.tacticas["stealth"]
    assert catalogo.tactica_por_id("TA0999") is None


def test_recuentos(catalogo: Catalogo) -> None:
    assert len(catalogo.tecnicas) == 11
    assert sorted(t.id_externo for t in catalogo.vigentes()) == [
        "T1059", "T1059.001", "T1070", "T1685", "T1685.005",
    ]
    assert sum(t.revocada for t in catalogo.tecnicas.values()) == 5
    assert sum(t.obsoleta for t in catalogo.tecnicas.values()) == 1


def test_campos_de_una_tecnica(catalogo: Catalogo) -> None:
    t = catalogo.buscar("T1059")
    assert t is not None
    assert t.stix_id == "attack-pattern--00000000-0000-4000-8000-000000001059"
    assert t.nombre == "Command and Scripting Interpreter"
    assert t.descripcion == "Técnica vigente de prueba."
    assert t.tacticas == ("execution",)
    assert t.plataformas == ("Windows", "Linux")
    assert t.version == "2.6"
    assert t.url == "https://attack.mitre.org/techniques/T1059"
    assert (t.es_subtecnica, t.revocada, t.obsoleta, t.vigente) == (False, False, False, True)
    assert (t.padre, t.revocada_por) == (None, None)


def test_tacticas_ordenadas_y_solo_de_mitre_attack(catalogo: Catalogo) -> None:
    # En el STIX están como [defense-impairment, stealth, «otra-cadena»]: se ordenan por la
    # matriz y se descarta la fase de otra kill chain.
    t = catalogo.buscar("T1685")
    assert t is not None and t.tacticas == ("stealth", "defense-impairment")


def test_identificador_externo_solo_de_mitre_attack(catalogo: Catalogo) -> None:
    # T1685 tiene también una referencia de «otra-fuente», que no cuenta.
    assert catalogo.buscar("X-1") is None
    assert catalogo.buscar("T1685") is not None


def test_busqueda_tolerante_a_mayusculas_y_espacios(catalogo: Catalogo) -> None:
    assert catalogo.buscar(" t1685.005 ") is catalogo.buscar("T1685.005")
    assert catalogo.buscar("T0000") is None


def test_padre_por_subtechnique_of(catalogo: Catalogo) -> None:
    assert catalogo.buscar("T1059.001").padre == "T1059"  # type: ignore[union-attr]
    assert catalogo.buscar("T1685.005").padre == "T1685"  # type: ignore[union-attr]
    assert [t.id_externo for t in catalogo.subtecnicas_de("t1685")] == ["T1685.005"]


def test_relacion_revocada_se_ignora(catalogo: Catalogo) -> None:
    # La relación T1070.001 subtechnique-of T1070 está revocada: T1070 se queda sin subtécnicas.
    assert catalogo.buscar("T1070.001").padre is None  # type: ignore[union-attr]
    assert catalogo.subtecnicas_de("T1070") == ()


def test_revoked_by_directo(catalogo: Catalogo) -> None:
    assert catalogo.buscar("T1562.001").revocada_por == "T1685"  # type: ignore[union-attr]
    assert catalogo.buscar("T1070.001").revocada_por == "T1685.005"  # type: ignore[union-attr]
    # Cadena: solo se guarda el destino directo; seguirla es cosa de la traducción.
    assert catalogo.buscar("T9001").revocada_por == "T9002"  # type: ignore[union-attr]
    assert catalogo.buscar("T9002").revocada_por == "T1685"  # type: ignore[union-attr]


def test_revocada_sin_destino_se_carga_y_avisa(
    paquete: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="tfg_middleware.catalogo.carga"):
        catalogo = construir_catalogo(paquete)
    t = catalogo.buscar("T9003")
    assert t is not None and t.revocada and t.revocada_por is None and t.tacticas == ()
    assert "T9003" in caplog.text


def test_tactica_desconocida_en_revocada_solo_avisa(
    paquete: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    # T1562.001 trae «defense-evasion», que no existe en la matriz de la v19.
    with caplog.at_level(logging.WARNING, logger="tfg_middleware.catalogo.carga"):
        catalogo = construir_catalogo(paquete)
    assert catalogo.buscar("T1562.001").tacticas == ()  # type: ignore[union-attr]
    assert "T1562.001 (no vigente): tácticas desconocidas ['defense-evasion']" in caplog.text


def test_objetos_ajenos_se_ignoran(catalogo: Catalogo) -> None:
    # Grupos, «uses» y revoked-by entre grupos no entran en el catálogo de técnicas.
    assert all(t.stix_id.startswith("attack-pattern--") for t in catalogo.tecnicas.values())


def test_catalogo_inmutable(catalogo: Catalogo) -> None:
    with pytest.raises(TypeError):
        catalogo.tecnicas["T0000"] = catalogo.tecnicas["T1059"]  # type: ignore[index]
    with pytest.raises(dataclasses.FrozenInstanceError):
        catalogo.tecnicas["T1059"].nombre = "otro"  # type: ignore[misc]


def test_resumen_en_el_registro(paquete: dict[str, Any], caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="tfg_middleware.catalogo.carga"):
        construir_catalogo(paquete)
    assert "Catálogo ATT&CK 19.2: 3 tácticas; 11 técnicas (5 vigentes" in caplog.text


# --- Fichero y versión --------------------------------------------------------------------


def test_sha256_incorrecto(tmp_path: Path) -> None:
    with pytest.raises(ErrorCatalogo, match="SHA256"):
        cargar_catalogo(RUTA_STIX_MINIMO, sha256_esperado="0" * 64)


def test_sha256_en_mayusculas_se_acepta() -> None:
    assert cargar_catalogo(RUTA_STIX_MINIMO, sha256_esperado=SHA256_MINIMO.upper()).version == "19.2"


def test_fichero_inexistente(tmp_path: Path) -> None:
    with pytest.raises(ErrorCatalogo, match="No se puede leer"):
        cargar_catalogo(tmp_path / "no-existe.json")


def test_json_invalido(tmp_path: Path) -> None:
    ruta = tmp_path / "roto.json"
    ruta.write_text("{ no es json", encoding="utf-8")
    with pytest.raises(ErrorCatalogo, match="JSON"):
        cargar_catalogo(ruta)


def test_version_distinta(paquete: dict[str, Any]) -> None:
    with pytest.raises(ErrorCatalogo, match="se esperaba 19.2"):
        paquete["objects"][2]["x_mitre_version"] = "20.0"
        construir_catalogo(paquete, version_esperada="19.2")


# --- Incoherencias que deben detener la carga ---------------------------------------------


def _por_id(paquete: dict[str, Any], stix_id: str) -> dict[str, Any]:
    return next(o for o in paquete["objects"] if o.get("id") == stix_id)


_REL_T1685_005 = "relationship--00000000-0000-4000-8000-000000000502"  # T1685.005 subtechnique-of T1685


def _relacion(paquete: dict[str, Any], tipo: str, origen: str, destino: str) -> None:
    paquete["objects"].append({
        "type": "relationship", "id": f"relationship--prueba-{len(paquete['objects'])}",
        "relationship_type": tipo,
        "source_ref": objeto(paquete, origen)["id"], "target_ref": objeto(paquete, destino)["id"],
    })


@pytest.mark.parametrize(
    ("modificar", "mensaje"),
    [
        (lambda p: p.update(type="otro"), "bundle"),
        (lambda p: p.update(objects={}), "objects"),
        (lambda p: p["objects"].pop(2), "x-mitre-collection"),
        (lambda p: p["objects"].pop(3), "x-mitre-matrix"),
        (lambda p: p["objects"][3]["tactic_refs"].pop(), "matriz"),
        (lambda p: objeto(p, "TA0005").update(revoked=True), "revocada u obsoleta"),
        (lambda p: objeto(p, "TA0005").update(x_mitre_shortname="execution"), "repetido"),
        (lambda p: objeto(p, "T1064")["external_references"][0].update(external_id="T1059"), "repetidos"),
        (lambda p: objeto(p, "T1064")["external_references"][0].update(external_id="T64"), "mal formado"),
        (lambda p: objeto(p, "T1064").update(external_references=[]), "único identificador"),
        (lambda p: objeto(p, "T1059")["kill_chain_phases"][0].update(phase_name="defense-evasion"), "desconocidas"),
        (lambda p: objeto(p, "T1059").update(kill_chain_phases=[]), "ninguna táctica"),
        (lambda p: objeto(p, "T1070").update(x_mitre_is_subtechnique=True), "no encaja"),
        (lambda p: _relacion(p, "revoked-by", "T1059", "T1685"), "no revocada"),
        (lambda p: _relacion(p, "revoked-by", "T1562.001", "T1059"), "más de un revoked-by"),
        (lambda p: _relacion(p, "subtechnique-of", "T1685.005", "T1059"), "más de una técnica padre"),
        (lambda p: _relacion(p, "subtechnique-of", "T1059", "T1685"), "incoherente"),
        (lambda p: _relacion(p, "subtechnique-of", "T1685.005", "T1059.001"), "incoherente"),
        (lambda p: _por_id(p, _REL_T1685_005).update(target_ref="attack-pattern--no-existe"), "inexistente"),
        (lambda p: _por_id(p, _REL_T1685_005).update(revoked=True), "sin subtechnique-of"),
    ],
)
def test_incoherencias(paquete: dict[str, Any], modificar: Any, mensaje: str) -> None:
    modificar(paquete)
    with pytest.raises(ErrorCatalogo, match=mensaje):
        construir_catalogo(paquete)
