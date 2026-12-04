"""Pruebas de las métricas de la evaluación: P, R y F1 micro, técnicas padre y comparación de IoC."""

from __future__ import annotations

import pytest

from tfg_middleware.catalogo.modelo import Catalogo, Tecnica
from tfg_middleware.evaluacion.metricas import Recuento, clave_ioc, comparar, micro, tecnicas_padre


def tecnica(id_externo: str) -> Tecnica:
    padre = id_externo.split(".")[0] if "." in id_externo else None
    return Tecnica(stix_id=f"attack-pattern--{id_externo}", id_externo=id_externo, nombre=id_externo,
                   descripcion="", es_subtecnica=padre is not None, tacticas=(), plataformas=(), revocada=False,
                   obsoleta=False, version="1.0", url=None, padre=padre)


def test_precision_exhaustividad_f1() -> None:
    r = comparar({"T1059", "T1566", "T1003"}, {"T1059", "T1566", "T1190", "T1078"})
    assert (r.vp, r.fp, r.fn) == (2, 1, 2)
    assert r.precision == pytest.approx(2 / 3)
    assert r.exhaustividad == pytest.approx(0.5)
    assert r.f1 == pytest.approx(2 * (2 / 3) * 0.5 / (2 / 3 + 0.5))


def test_micro_suma_antes_de_dividir() -> None:
    # Aviso A: 1/1 acierto; aviso B: 0 de 3. Micro: P = 1/1+... se calcula sobre los totales.
    total = micro([Recuento(1, 0, 0), Recuento(0, 3, 3)])
    assert (total.vp, total.fp, total.fn) == (1, 3, 3)
    assert total.precision == pytest.approx(0.25) and total.exhaustividad == pytest.approx(0.25)


def test_sin_predicciones_ni_referencia() -> None:
    assert Recuento(0, 0, 0).f1 == 0.0


def test_tecnicas_padre_quita_las_que_no_son_enterprise() -> None:
    catalogo = Catalogo(version="19.2", version_especificacion=None, sha256=None, tacticas={},
                        tecnicas={t.id_externo: t for t in (tecnica("T1059"), tecnica("T1059.001"), tecnica("T1566"))})
    padres, fuera = tecnicas_padre(["T1059.001", "T1059", "T1566", "T1627", "T0801"], catalogo)
    assert padres == {"T1059", "T1566"}
    assert fuera == ["T1627", "T0801"]


@pytest.mark.parametrize(("a", "b"), [
    ("hxxps://Malo[.]example/a/", "malo.example/a"),
    ("http://98.98.54.209/a.sh", "98.98.54.209/a.sh"),
    ("D41D8CD98F00B204E9800998ECF8427E", "d41d8cd98f00b204e9800998ecf8427e"),
    ("evil.example.com", "EVIL.example.com"),
])
def test_clave_ioc_iguala_formas_del_mismo_valor(a: str, b: str) -> None:
    assert clave_ioc(a) == clave_ioc(b)
