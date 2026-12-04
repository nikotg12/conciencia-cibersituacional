"""Pruebas del RAG: fragmentos, textos de las técnicas, candidatas y fichero del índice."""

from __future__ import annotations

from pathlib import Path

import pytest

from tfg_middleware.catalogo.modelo import Catalogo, Tecnica
from tfg_middleware.rag.logica import (ErrorRag, IndiceRag, crear_indice, fragmentar, limpiar_descripcion,
                                       tecnicas_del_indice, texto_tecnica)


def tecnica(id_externo: str, nombre: str, *, padre: str | None = None, revocada: bool = False,
            descripcion: str = "Descripción.") -> Tecnica:
    return Tecnica(stix_id=f"attack-pattern--{id_externo}", id_externo=id_externo, nombre=nombre,
                   descripcion=descripcion, es_subtecnica=padre is not None, tacticas=("execution",),
                   plataformas=("Windows",), revocada=revocada, obsoleta=False, version="1.0", url=None,
                   padre=padre)


@pytest.fixture
def catalogo() -> Catalogo:
    tecnicas = [tecnica("T1059", "Command and Scripting Interpreter"),
                tecnica("T1059.001", "PowerShell", padre="T1059"),
                tecnica("T1566", "Phishing"),
                tecnica("T1003", "OS Credential Dumping"),
                tecnica("T1086", "PowerShell (antigua)", revocada=True)]
    return Catalogo(version="19.2", version_especificacion="3.3.0", sha256="abc", tacticas={},
                    tecnicas={t.id_externo: t for t in tecnicas})


# --- Fragmentos -------------------------------------------------------------------------------

def test_fragmentos_juntan_parrafos_sin_pasar_del_tamano() -> None:
    texto = "\n\n".join(["a" * 40, "b" * 40, "c" * 40, "d" * 40])
    fragmentos = fragmentar(texto, 100)
    assert fragmentos == ["a" * 40 + "\n\n" + "b" * 40, "c" * 40 + "\n\n" + "d" * 40]


def test_parrafo_largo_se_corta_por_espacios_sin_perder_palabras() -> None:
    palabras = [f"palabra{i}" for i in range(300)]
    texto = "Corto.\n\n" + " ".join(palabras)
    fragmentos = fragmentar(texto, 200)
    assert all(len(f) <= 200 for f in fragmentos)
    assert " ".join(fragmentos).split() == ["Corto.", *palabras]


def test_parrafo_largo_prefiere_saltos_de_linea() -> None:
    lineas = [f"{i:03d} " + "x" * 50 for i in range(10)]
    fragmentos = fragmentar("\n".join(lineas), 120)
    assert all(f.startswith(("000", "002", "004", "006", "008")) for f in fragmentos)
    assert len(fragmentos) == 5


def test_texto_vacio_sin_fragmentos() -> None:
    assert fragmentar("  \n\n \n") == []


# --- Textos de las técnicas -------------------------------------------------------------------

def test_descripcion_sin_citas_enlaces_ni_etiquetas() -> None:
    bruto = ("Adversaries may abuse [PowerShell](https://attack.mitre.org/techniques/T1059/001) "
             "commands.(Citation: TechNet PowerShell)\n\nUse <code>-enc</code> to hide them.")
    assert limpiar_descripcion(bruto) == "Adversaries may abuse PowerShell commands. Use -enc to hide them."


def test_texto_de_subtecnica_lleva_el_nombre_del_padre(catalogo: Catalogo) -> None:
    sub = catalogo.tecnicas["T1059.001"]
    assert texto_tecnica(sub, catalogo) == "Command and Scripting Interpreter: PowerShell. Descripción."


def test_indice_solo_con_vigentes(catalogo: Catalogo) -> None:
    assert [t.id_externo for t in tecnicas_del_indice(catalogo)] == ["T1003", "T1059", "T1059.001", "T1566"]


# --- Candidatas -------------------------------------------------------------------------------

def indice_de_prueba(catalogo: Catalogo) -> IndiceRag:
    # Orden de tecnicas_del_indice: T1003, T1059, T1059.001, T1566.
    vectores = [[0.0, 0.0, 1.0], [0.6, 0.8, 0.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0]]
    return crear_indice(catalogo, vectores, "emb", "sha")


def test_candidatas_por_coseno_y_subtecnica_cuenta_para_el_padre(catalogo: Catalogo) -> None:
    candidatas = indice_de_prueba(catalogo).candidatas([2.0, 0.0, 0.0], n=10)
    # T1059.001 (coseno 1) da la similitud de T1059, que aparece una sola vez.
    assert [(c.tecnica, c.entrada, round(c.similitud, 3)) for c in candidatas] == [
        ("T1059", "T1059.001", 1.0), ("T1003", "T1003", 0.0), ("T1566", "T1566", 0.0)]
    assert candidatas[0].nombre == "Command and Scripting Interpreter"


def test_candidatas_limitadas_a_n(catalogo: Catalogo) -> None:
    candidatas = indice_de_prueba(catalogo).candidatas([0.0, 1.0, 0.1], n=2)
    assert [c.tecnica for c in candidatas] == ["T1566", "T1059"]


def test_dimension_distinta(catalogo: Catalogo) -> None:
    with pytest.raises(ErrorRag, match="dimensión"):
        indice_de_prueba(catalogo).candidatas([1.0, 0.0])


def test_numero_de_vectores_incorrecto(catalogo: Catalogo) -> None:
    with pytest.raises(ErrorRag, match="3 vectores para 4"):
        crear_indice(catalogo, [[1.0]] * 3, "emb", "sha")


# --- Fichero ----------------------------------------------------------------------------------

def test_guardar_y_cargar(catalogo: Catalogo, tmp_path: Path) -> None:
    ruta = tmp_path / "rag" / "indice.json"
    original = indice_de_prueba(catalogo)
    original.guardar(ruta)
    leido = IndiceRag.cargar(ruta, catalogo, "emb")
    assert leido.entradas == original.entradas and leido.padres == original.padres
    assert [c.tecnica for c in leido.candidatas([1.0, 0.0, 0.0])] == ["T1059", "T1003", "T1566"]


def test_cargar_rechaza_otro_catalogo_u_otro_modelo(catalogo: Catalogo, tmp_path: Path) -> None:
    ruta = tmp_path / "indice.json"
    indice_de_prueba(catalogo).guardar(ruta)
    with pytest.raises(ErrorRag, match="modelo"):
        IndiceRag.cargar(ruta, catalogo, "otro")
    otro = Catalogo(version="19.2", version_especificacion=None, sha256="distinto", tacticas={},
                    tecnicas=catalogo.tecnicas)
    with pytest.raises(ErrorRag, match="otro catálogo"):
        IndiceRag.cargar(ruta, otro, "emb")
