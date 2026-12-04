"""Pruebas de la lectura de mitre.db y del recuento de subtécnicas perdidas hacia otro padre.

Catálogo mínimo (tests/datos/stix_minimo.json): T1059 > T1059.001; T1070 vigente; T1070.001
revocada → T1685.005 (subtécnica de T1685); T1562.001 revocada → T1685; T9001 → T9002 → T1685;
T1064 obsoleta.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from types import MappingProxyType

import pytest

from tfg_middleware.catalogo import Catalogo
from tfg_middleware.equivalencias.fuentes import BaseSubtecnicas, ErrorFuente, IdentificadoresFuente, leer_base_wazuh
from tfg_middleware.equivalencias.subtecnicas import (
    Alcance,
    Tipo,
    base_por_prefijo,
    calcular_perdidas,
    csv_como_bytes,
    resumir,
)

# --- mitre.db -----------------------------------------------------------------------------

# (stix_id, id de MITRE, revoked_by, deprecated, subtechnique_of)
TECNICAS = [
    ("ap--1070", "T1070", None, 0, None),
    ("ap--1070-001", "T1070.001", None, 0, "ap--1070"),
    ("ap--1070-002", "T1070.002", None, 0, "ap--1070"),
    ("ap--1070-003", "T1070.003", "ap--1070", 0, "ap--1070"),  # revocada en la base: no cuenta
    ("ap--1070-004", "T1070.004", None, 1, "ap--1070"),  # obsoleta en la base: no cuenta
    ("ap--1053", "T1053", None, 0, None),
    ("ap--1053-001", "T1053.001", "ap--1053", 0, None),  # revocada sin padre (como en la v13.1)
]


def _crear_db(ruta: Path, tecnicas: list[tuple[str, str | None, str | None, int, str | None]]) -> Path:
    con = sqlite3.connect(ruta)
    con.execute(
        "CREATE TABLE technique (id VARCHAR PRIMARY KEY, name VARCHAR, revoked_by VARCHAR,"
        " deprecated BOOLEAN, subtechnique_of VARCHAR)"
    )
    con.execute(
        "CREATE TABLE reference (id VARCHAR, source VARCHAR, external_id VARCHAR, url VARCHAR, type VARCHAR,"
        " PRIMARY KEY (id, source, url))"
    )
    for stix_id, externo, revocada_por, obsoleta, padre in tecnicas:
        con.execute("INSERT INTO technique VALUES (?, ?, ?, ?, ?)", (stix_id, "x", revocada_por, obsoleta, padre))
        if externo is not None:
            con.execute(
                "INSERT INTO reference VALUES (?, 'mitre-attack', ?, ?, 'technique')",
                (stix_id, externo, f"https://attack.mitre.org/{stix_id}"),
            )
        # Referencias ajenas que no deben contar.
        con.execute("INSERT INTO reference VALUES (?, 'Otra 2020', NULL, ?, 'technique')", (stix_id, f"u/{stix_id}"))
    con.commit()
    con.close()
    return ruta


def test_leer_base_wazuh(tmp_path: Path) -> None:
    base = leer_base_wazuh(_crear_db(tmp_path / "mitre.db", TECNICAS))
    assert dict(base.subtecnicas) == {"T1070": ("T1070.001", "T1070.002")}
    # No crea ficheros a su lado (diario, wal) aunque el directorio sea escribible.
    assert sorted(p.name for p in tmp_path.iterdir()) == ["mitre.db"]


@pytest.mark.parametrize(
    ("cambio", "mensaje"),
    [
        (("ap--x", None, None, 0, None), "único identificador"),
        (("ap--x", "T12", None, 0, None), "único identificador"),
        (("ap--x", "T1070", None, 0, None), "repetidos"),
        (("ap--x", "T1071.001", None, 0, "ap--no-existe"), "no existe"),
        (("ap--x", "T1071.001", None, 0, "ap--1070"), "figura como subtécnica"),
        (("ap--x", "T1070.009", None, 0, "ap--1070-001"), "figura como subtécnica"),
    ],
)
def test_leer_base_wazuh_errores(tmp_path: Path, cambio: tuple, mensaje: str) -> None:  # type: ignore[type-arg]
    ruta = _crear_db(tmp_path / "mitre.db", TECNICAS + [cambio])
    with pytest.raises(ErrorFuente, match=mensaje):
        leer_base_wazuh(ruta)


def test_leer_base_wazuh_fichero_inexistente_o_no_sqlite(tmp_path: Path) -> None:
    with pytest.raises(ErrorFuente, match="No existe"):
        leer_base_wazuh(tmp_path / "no-existe.db")
    (tmp_path / "texto.db").write_text("no es SQLite", encoding="utf-8")
    with pytest.raises(ErrorFuente, match="no se puede leer"):
        leer_base_wazuh(tmp_path / "texto.db")


# --- Recuento -----------------------------------------------------------------------------


def _base(subtecnicas: dict[str, tuple[str, ...]]) -> BaseSubtecnicas:
    return BaseSubtecnicas("prueba", MappingProxyType(subtecnicas))


def _wazuh(ids: dict[str, tuple[str, ...]]) -> IdentificadoresFuente:
    return IdentificadoresFuente("wazuh", MappingProxyType(ids), 10, len(ids), 1)


def test_caso_t1070_del_2_4(catalogo_minimo: Catalogo) -> None:
    # T1070 sigue vigente, pero T1070.001 es ahora T1685.005 (padre T1685); T1070.002 no existe.
    base = _base({"T1070": ("T1070.001", "T1070.002")})
    perdidas = calcular_perdidas(catalogo_minimo, base, _wazuh({"T1070": ("63104", "63105")}))
    resumen = [(p.alcance, p.identificador, p.subtecnica, p.tipo, p.traduccion.tecnica, p.padre_v19) for p in perdidas]
    assert resumen == [
        (Alcance.DIRECTA, "T1070", "T1070.001", Tipo.OTRO_PADRE, "T1685.005", "T1685"),
        (Alcance.DIRECTA, "T1070", "T1070.002", Tipo.SIN_TRADUCCION, None, None),
    ]
    assert perdidas[0].padre_referencia == "T1070" and perdidas[0].reglas == ("63104", "63105")


def test_mismo_padre_no_cuenta(catalogo_minimo: Catalogo) -> None:
    # T1685.005 sigue bajo T1685; T1059.001 sigue bajo T1059.
    base = _base({"T1685": ("T1685.005",), "T1059": ("T1059.001",)})
    assert calcular_perdidas(catalogo_minimo, base, _wazuh({"T1685": ("1",), "T1059": ("2",)})) == []


def test_tecnica_revocada_compara_con_el_padre_de_su_destino(catalogo_minimo: Catalogo) -> None:
    # T9001 → T9002 → T1685 (cadena). Sus «subtécnicas» de prueba: T1070.001 → T1685.005 (padre
    # T1685: no cuenta), T1562.001 → T1685 (el propio destino: no cuenta) y T1059.001 (cuenta).
    base = _base({"T9001": ("T1059.001", "T1070.001", "T1562.001")})
    perdidas = calcular_perdidas(catalogo_minimo, base, _wazuh({"T9001": ("7",)}))
    assert [(p.subtecnica, p.tecnica_v19, p.padre_referencia, p.padre_v19) for p in perdidas] == [
        ("T1059.001", "T1685", "T1685", "T1059")
    ]


def test_indirecta_solo_si_la_subtecnica_de_wazuh_se_queda(catalogo_minimo: Catalogo) -> None:
    base = _base({"T1059": ("T1059.001", "T1562.001"), "T1070": ("T1070.001", "T1070.002")})
    # T1059.001 se queda bajo T1059 y su «hermana» T1562.001 se va a T1685: indirecta.
    # T1070.001 se va ella misma a T1685: no se cuentan sus hermanas.
    perdidas = calcular_perdidas(catalogo_minimo, base, _wazuh({"T1059.001": ("92027",), "T1070.001": ("6302",)}))
    assert [(p.alcance, p.identificador, p.subtecnica, p.tipo) for p in perdidas] == [
        (Alcance.INDIRECTA, "T1059.001", "T1562.001", Tipo.OTRO_PADRE)
    ]


def test_se_omiten_identificadores_sin_traduccion(catalogo_minimo: Catalogo, caplog: pytest.LogCaptureFixture) -> None:
    base = _base({"T1064": ("T1064.001",), "T0001": ("T0001.001",)})
    ids = {"$(threat.software.id)": ("99701",), "T1064": ("1",), "T0001": ("2",), "T0001.001": ("3",)}
    assert calcular_perdidas(catalogo_minimo, base, _wazuh(ids)) == []
    assert "T1064" in caplog.text and "T0001" in caplog.text


def test_resumen_y_csv(catalogo_minimo: Catalogo) -> None:
    base = _base({"T1070": ("T1070.001", "T1070.002"), "T1059": ("T1059.001", "T1562.001")})
    wazuh = _wazuh({"T1070": ("506", "63104"),"T1059": ("506", "92027"), "T1059.001": ("92027",)})
    perdidas = calcular_perdidas(catalogo_minimo, base, wazuh)
    resumen = resumir(perdidas)
    assert resumen["directa_otro_padre"] == {
        "identificadores_wazuh": ["T1059", "T1070"],
        "num_identificadores_wazuh": 2,
        "num_subtecnicas": 2,
        "num_reglas": 3,  # 63104, 506 y 92027 (506 está en las dos)
    }
    assert resumen["directa_sin_traduccion"]["num_subtecnicas"] == 1
    assert resumen["indirecta_otro_padre"]["identificadores_wazuh"] == ["T1059.001"]
    texto = csv_como_bytes(perdidas).decode("utf-8")
    assert texto.splitlines()[0].startswith("alcance,identificador_wazuh,tecnica_v19,padre_referencia")
    assert "directa,T1070,T1070,T1070,T1070.001,otro_padre,revocada,T1685.005,T1685,T1070.001>T1685.005,,2,506 63104" in texto
    assert "\r" not in texto
    # Determinista: el mismo resultado con los identificadores en otro orden.
    otra = _wazuh(dict(reversed(list(wazuh.reglas_por_identificador.items()))))
    assert csv_como_bytes(calcular_perdidas(catalogo_minimo, base, otra)) == csv_como_bytes(perdidas)


def test_base_por_prefijo(catalogo_minimo: Catalogo) -> None:
    assert dict(base_por_prefijo(catalogo_minimo).subtecnicas) == {
        "T1059": ("T1059.001",),
        "T1070": ("T1070.001",),
        "T1562": ("T1562.001",),
        "T1685": ("T1685.005",),
    }
