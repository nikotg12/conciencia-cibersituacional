"""Comprobación de las cifras de las equivalencias y de las subtécnicas sobre las fuentes reales congeladas.

Fuentes (solo en el SOC, `/opt/tfg/middleware/datos/fuentes/`, fuera del repositorio):
- reglas de Wazuh 4.14.9 (`ruleset-rules/` y `etc-rules/`, sin `0215-policy_rules.xml`);
- `mitre.db` de Wazuh 4.14.9 (base ATT&CK v13.1);
- firmas ET Open del 2026-11-02 (`suricata.rules`).

`MANIFIESTO.sha256` las fija: si cambia una sola, fallan estas pruebas. `TFG_FUENTES` permite
otra ruta. Si las fuentes o el STIX no están (p. ej., en otro equipo), las pruebas se saltan.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

import pytest

from tfg_middleware.catalogo import RUTA_ATTACK, SHA256_ATTACK, VERSION_ATTACK, Catalogo, Estado, cargar_catalogo
from tfg_middleware.equivalencias.fuentes import IdentificadoresFuente, extraer_et, extraer_wazuh
from tfg_middleware.equivalencias.tabla import Fila, construir_filas, csv_como_bytes

FUENTES = Path(os.environ.get("TFG_FUENTES", "/opt/tfg/middleware/datos/fuentes"))
STIX = Path(os.environ.get("TFG_STIX_ATTACK", str(RUTA_ATTACK)))
TABLA_REPO = Path(__file__).resolve().parents[1] / "tablas" / "equivalencias_attack_19.2.csv"

# SHA256 del manifiesto de las fuentes: 172 ficheros (con mitre.db).
# El anterior (171 ficheros, sin mitre.db) era 882072728eaa…, guardado como MANIFIESTO-4.2.sha256.
SHA256_MANIFIESTO = "b6a784d0774738d989bf6c2ca04eeee56afc713d8a31be05b8a4b2116f1a2a24"
# SHA256 de la tabla de equivalencias del 4.2 (middleware/tablas/equivalencias_attack_19.2.csv).
SHA256_TABLA = "60e0dc2dad494859df83058eca51377b981bbdfafa750a6347caa8a8a3ba293f"

pytestmark = pytest.mark.skipif(
    not (os.access(FUENTES / "MANIFIESTO.sha256", os.R_OK) and os.access(STIX, os.R_OK)),
    reason=f"fuentes reales no disponibles en {FUENTES} o STIX no disponible en {STIX}",
)

# Revocados de las reglas de Wazuh: identificador → (técnica v19, reglas).
REVOCADOS_WAZUH = {
    "T1070.001": ("T1685.005", ("6302", "18118")),
    "T1562": ("T1685", ("65053", "65058", "65059", "92007", "99525", "99546", "99565", "99584")),
    "T1562.001": (
        "T1685",
        ("504", "505", "506", "52510", "81609", "90509", "91522", "91525",
         "92008", "92009", "92010", "92011", "92012", "92013", "92014", "92015"),
    ),
    "T1562.004": ("T1686", ("4339", "4340", "4342", "4509", "64024", "64027", "81611", "92043", "92044")),
    "T1562.007": ("T1686.001", ("65054", "65055", "99028")),
    "T1562.008": ("T1685.002", ("65056", "65057", "99030")),
    "T1574.002": ("T1574.001", ("92019", "92219")),
}


@pytest.fixture(scope="module")
def catalogo() -> Catalogo:
    return cargar_catalogo(STIX, sha256_esperado=SHA256_ATTACK, version_esperada=VERSION_ATTACK)


@pytest.fixture(scope="module")
def wazuh() -> IdentificadoresFuente:
    base = FUENTES / "wazuh-4.14.9"
    return extraer_wazuh([base / "ruleset-rules", base / "etc-rules"], excluir=["0215-policy_rules.xml"])


@pytest.fixture(scope="module")
def et() -> IdentificadoresFuente:
    return extraer_et(FUENTES / "et-open-2026-11-02" / "suricata.rules")


@pytest.fixture(scope="module")
def filas(catalogo: Catalogo, wazuh: IdentificadoresFuente, et: IdentificadoresFuente) -> list[Fila]:
    return construir_filas(catalogo, [wazuh, et])


def _de(filas: list[Fila], origen: str) -> dict[str, Fila]:
    return {f.identificador: f for f in filas if f.origen == origen}


# --- Integridad de las fuentes ---------------------------------------------------------------


def test_manifiesto_de_las_fuentes() -> None:
    manifiesto = FUENTES / "MANIFIESTO.sha256"
    assert hashlib.sha256(manifiesto.read_bytes()).hexdigest() == SHA256_MANIFIESTO
    lineas = manifiesto.read_text(encoding="utf-8").splitlines()
    assert len(lineas) == 172
    listados = set()
    for linea in lineas:
        resumen, ruta = re.fullmatch(r"([0-9a-f]{64})  (\./.+)", linea).groups()  # type: ignore[union-attr]
        assert hashlib.sha256((FUENTES / ruta).read_bytes()).hexdigest() == resumen, ruta
        listados.add(ruta)
    # Ningún fichero sin listar (salvo los propios manifiestos).
    presentes = {
        "./" + p.relative_to(FUENTES).as_posix()
        for p in FUENTES.rglob("*")
        if p.is_file() and not p.name.startswith("MANIFIESTO")
    }
    assert presentes == listados


# --- Wazuh 4.14.9 ------------------------------------------------------------------------------


def test_wazuh_recuentos(wazuh: IdentificadoresFuente) -> None:
    assert (wazuh.ficheros, wazuh.reglas_totales, wazuh.reglas_con_tecnica) == (168, 4514, 1058)
    ids = wazuh.reglas_por_identificador
    assert len(ids) == 169
    tecnicas = [i for i in ids if re.fullmatch(r"T\d{4}(\.\d{3})?", i)]
    assert len(tecnicas) == 168
    assert set(ids) - set(tecnicas) == {"$(threat.software.id)"}


def test_wazuh_estados(filas: list[Fila]) -> None:
    propias = _de(filas, "wazuh")
    por_estado = {e: sorted(i for i, f in propias.items() if f.estado is e) for e in Estado}
    assert len(por_estado[Estado.VIGENTE]) == 161
    assert por_estado[Estado.REVOCADA] == sorted(REVOCADOS_WAZUH)
    assert por_estado[Estado.MAL_FORMADO] == ["$(threat.software.id)"]
    assert por_estado[Estado.OBSOLETA] == por_estado[Estado.INEXISTENTE] == []


def test_wazuh_revocados_con_traduccion_y_reglas(filas: list[Fila]) -> None:
    propias = _de(filas, "wazuh")
    for identificador, (destino, reglas) in REVOCADOS_WAZUH.items():
        fila = propias[identificador]
        assert (fila.tecnica_v19, fila.reglas) == (destino, reglas), identificador
        assert fila.cadena == (identificador, destino)  # ninguno pasa por una cadena
    afectadas = {r for _, reglas in REVOCADOS_WAZUH.values() for r in reglas}
    assert len(afectadas) == 43


def test_wazuh_casos_del_2_4(filas: list[Fila]) -> None:
    propias = _de(filas, "wazuh")
    # 92008 (variante directa de T1685-19) y 506: T1562.001 → T1685, táctica defense-impairment.
    t1562_001 = propias["T1562.001"]
    assert {"92008", "506"} <= set(t1562_001.reglas)
    assert t1562_001.tecnica_v19 == "T1685" and t1562_001.tacticas_v19 == ("defense-impairment",)
    # 63104 (borrado de registros, T1685.005-1) sale como T1070, vigente en stealth.
    t1070 = propias["T1070"]
    assert "63104" in t1070.reglas
    assert (t1070.estado, t1070.tecnica_v19, t1070.tacticas_v19) == (Estado.VIGENTE, "T1070", ("stealth",))
    # 92302 (T1547.001-1) y 92040 (T1136.001-4) siguen vigentes.
    assert "92302" in propias["T1547.001"].reglas and propias["T1547.001"].estado is Estado.VIGENTE
    assert "92040" in propias["T1136.001"].reglas and propias["T1136.001"].estado is Estado.VIGENTE


def test_wazuh_sin_traduccion_solo_99701(filas: list[Fila]) -> None:
    sin = [f for f in _de(filas, "wazuh").values() if f.tecnica_v19 is None]
    assert [(f.identificador, f.reglas) for f in sin] == [("$(threat.software.id)", ("99701",))]


# --- ET Open 2026-11-02 ----------------------------------------------------------------------


def test_et_recuentos_y_estados(et: IdentificadoresFuente, filas: list[Fila]) -> None:
    assert (et.reglas_totales, et.reglas_con_tecnica) == (53359, 28100)
    propias = _de(filas, "et_open")
    assert len(propias) == 46
    assert all(f.estado is Estado.VIGENTE and f.tecnica_v19 == f.identificador for f in propias.values())


def test_et_firmas_del_2_4(filas: list[Fila]) -> None:
    propias = _de(filas, "et_open")
    for sid, tecnica in (("2069147", "T1041"), ("2042936", "T1568"), ("2065170", "T1071")):
        assert sid in propias[tecnica].reglas, (sid, tecnica)


# --- Tabla de equivalencias --------------------------------------------------------------------


def test_tabla_regenerada_igual_a_la_del_4_2(filas: list[Fila]) -> None:
    contenido = csv_como_bytes(filas)
    assert len(filas) == 215
    assert hashlib.sha256(contenido).hexdigest() == SHA256_TABLA
    if TABLA_REPO.exists():  # se despliega junto al código (scripts/desplegar.sh)
        assert TABLA_REPO.read_bytes() == contenido


# --- Subtécnicas perdidas hacia otra técnica padre ---------------------------------------------

TABLA_PERDIDAS_REPO = TABLA_REPO.with_name("perdidas_subtecnicas_attack_19.2.csv")
SHA256_TABLA_PERDIDAS = "dfbc99eb90cc1010e5c777af5beaa9daa94e5ba72dcdc9ac67dc5f1a005c5d45"


@pytest.fixture(scope="module")
def perdidas(catalogo: Catalogo, wazuh: IdentificadoresFuente) -> list:  # type: ignore[type-arg]
    from tfg_middleware.equivalencias.fuentes import leer_base_wazuh
    from tfg_middleware.equivalencias.subtecnicas import calcular_perdidas

    return calcular_perdidas(catalogo, leer_base_wazuh(FUENTES / "wazuh-4.14.9" / "mitre.db"), wazuh)


def test_base_wazuh_v13_1() -> None:
    from tfg_middleware.equivalencias.fuentes import leer_base_wazuh

    base = leer_base_wazuh(FUENTES / "wazuh-4.14.9" / "mitre.db")
    assert (len(base.subtecnicas), sum(map(len, base.subtecnicas.values()))) == (94, 411)
    assert base.subtecnicas["T1070"] == tuple(f"T1070.{n:03d}" for n in range(1, 10))


def test_perdidas_directas(perdidas: list) -> None:  # type: ignore[type-arg]
    from tfg_middleware.equivalencias.subtecnicas import Alcance, Tipo, resumir

    directas = {
        (p.identificador, p.subtecnica, p.traduccion.tecnica, p.padre_v19)
        for p in perdidas
        if p.alcance is Alcance.DIRECTA
    }
    assert directas == {
        ("T1070", "T1070.001", "T1685.005", "T1685"),
        ("T1070", "T1070.002", "T1685.006", "T1685"),
        ("T1562", "T1562.003", "T1690", "T1690"),
        ("T1562", "T1562.004", "T1686", "T1686"),
        ("T1562", "T1562.007", "T1686.001", "T1686"),
        ("T1562", "T1562.009", "T1688", "T1688"),
        ("T1562", "T1562.010", "T1689", "T1689"),
    }
    assert all(p.tipo is Tipo.OTRO_PADRE for p in perdidas)
    resumen = resumir(perdidas)
    assert resumen["directa_otro_padre"]["num_identificadores_wazuh"] == 2
    assert resumen["directa_otro_padre"]["num_reglas"] == 14  # 6 de T1070 (63104 entre ellas) y 8 de T1562
    assert resumen["indirecta_otro_padre"]["identificadores_wazuh"] == ["T1070.004", "T1070.006", "T1562.001", "T1562.008"]
    assert resumen["indirecta_otro_padre"]["num_reglas"] == 40


def test_tabla_de_perdidas(perdidas: list) -> None:  # type: ignore[type-arg]
    from tfg_middleware.equivalencias.subtecnicas import csv_como_bytes

    contenido = csv_como_bytes(perdidas)
    assert hashlib.sha256(contenido).hexdigest() == SHA256_TABLA_PERDIDAS
    if TABLA_PERDIDAS_REPO.exists():
        assert TABLA_PERDIDAS_REPO.read_bytes() == contenido
