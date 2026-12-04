"""Pruebas del `_id` determinista de la carga."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from tfg_middleware.carga import ErrorCarga, id_descarte, id_indicador


def _threatfox(id_fuente: Any = "2022332", recogida: str = "instantanea_20261109T192318Z") -> dict[str, Any]:
    return {"@timestamp": "2026-11-09T19:23:19.754Z",
            "Enriquecimiento": {"fuente": "threatfox", "id_fuente": id_fuente, "recogida": {"id": recogida}},
            "threat": {"indicator": {"type": "domain-name", "url": {"domain": "cuygl10401.workers.dev"}}}}


def _otx(id_fuente: str = "4515940373", pulso: str = "6aed89b36eddd48d6b209367") -> dict[str, Any]:
    return {"Enriquecimiento": {"fuente": "otx", "id_fuente": id_fuente, "otx": {"pulso_id": pulso}}}


def test_threatfox_legible_y_estable() -> None:
    assert id_indicador(_threatfox()) == "threatfox:2022332"
    assert id_indicador(_threatfox()) == id_indicador(copy.deepcopy(_threatfox()))


def test_misma_clave_en_recogidas_distintas() -> None:
    # La instantánea y get_iocs dan el mismo IoC con metadatos distintos: mismo _id.
    instantanea = _threatfox()
    get_iocs = _threatfox(id_fuente=2022332, recogida="threatfox-get_iocs-20261109T193126.732278Z")
    get_iocs["@timestamp"] = "2026-11-09T19:31:26.732Z"
    assert id_indicador(instantanea) == id_indicador(get_iocs)


def test_otx_incluye_el_pulso() -> None:
    # El id de OTX se repite entre pulsos: deben ser documentos distintos.
    a = id_indicador(_otx(pulso="6aed89b36eddd48d6b209367"))
    b = id_indicador(_otx(pulso="6aeb62d591162af275e93f90"))
    assert a == "otx:6aed89b36eddd48d6b209367:4515940373"
    assert a != b


def test_fuentes_distintas_no_chocan() -> None:
    assert id_indicador(_threatfox(id_fuente="1")) != id_indicador(_otx(id_fuente="1"))


@pytest.mark.parametrize("doc", [
    {},
    {"Enriquecimiento": {"fuente": "threatfox"}},
    {"Enriquecimiento": {"fuente": "threatfox", "id_fuente": ""}},
    {"Enriquecimiento": {"fuente": "threatfox", "id_fuente": True}},
    {"Enriquecimiento": {"fuente": "threatfox", "id_fuente": "a:b"}},
    {"Enriquecimiento": {"fuente": "otx", "id_fuente": "1"}},  # OTX sin pulso
])
def test_indicador_sin_clave_valida(doc: dict[str, Any]) -> None:
    with pytest.raises(ErrorCarga):
        id_indicador(doc)


def test_descartes() -> None:
    otx = {"Enriquecimiento": {"fuente": "otx", "id_fuente": "4553092426", "motivo_descarte": "id_duplicado",
                               "otx": {"pulso_id": "6ae45373ec45a11f4f945be7"}}}
    assert id_descarte(otx) == "otx:6ae45373ec45a11f4f945be7:4553092426:id_duplicado"
    # Dos descartes idénticos (el mismo id repetido tres veces en un pulso) dan un solo documento.
    assert id_descarte(otx) == id_descarte(copy.deepcopy(otx))
    # CISA: sin id_fuente, con el aviso y el motivo fuera de Enriquecimiento.
    cisa = {"Enriquecimiento": {"fuente": "cisa"}, "aviso": "AA25-093A", "motivo_descarte": "sin_tabla_attack"}
    assert id_descarte(cisa) == "cisa:AA25-093A:sin_tabla_attack"
    # Mismo indicador con motivos distintos: dos descartes.
    tf = {"Enriquecimiento": {"fuente": "threatfox", "id_fuente": "2012532", "motivo_descarte": "valor_no_valido"}}
    otro = copy.deepcopy(tf)
    otro["Enriquecimiento"]["motivo_descarte"] = "fecha_no_valida"
    assert id_descarte(tf) != id_descarte(otro)


def test_descarte_sin_motivo() -> None:
    with pytest.raises(ErrorCarga, match="motivo_descarte"):
        id_descarte({"Enriquecimiento": {"fuente": "threatfox", "id_fuente": "1"}})
