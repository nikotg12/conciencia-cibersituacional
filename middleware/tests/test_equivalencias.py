"""Pruebas de los extractores de Wazuh y ET Open y de la tabla de equivalencias."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from tfg_middleware.catalogo import Catalogo
from tfg_middleware.equivalencias.fuentes import ErrorFuente, IdentificadoresFuente, extraer_et, extraer_wazuh
from tfg_middleware.equivalencias.tabla import construir_filas, csv_como_bytes, escribir_tabla

# Fichero de reglas con lo que se encuentra en el ruleset real: varios <group>, comentarios,
# <id> como campo de coincidencia (no es técnica), «\<» en una expresión regular (como en
# 0910-ms-exchange-proxylogon_rules.xml) y reglas con varias técnicas.
REGLAS_A = r"""<!-- Comentario con <mitre><id>T9999</id></mitre> que no cuenta -->
<group name="prueba,">
  <rule id="92008" level="12">
    <if_sid>92007</if_sid>
    <id>4688</id>
    <regex type="pcre2">Set-.+Url.+\<\w+.*\>.*?\<\/\w+\></regex>
    <mitre>
      <id>T1562.001</id>
    </mitre>
  </rule>
  <rule id="506" level="3">
    <field name="win.eventdata.currentDirectory">E:\\</field>
    <mitre>
      <id> T1562.001 </id>
      <id>T1059</id>
    </mitre>
  </rule>
</group>
<group name="otro,">
  <rule id="100" level="0">
    <id>T1059</id>
  </rule>
  <rule id="63104" level="5">
    <mitre><id>T1070</id></mitre>
    <mitre><id>T1064</id></mitre>
  </rule>
</group>
"""

REGLAS_B = """<group name="local,">
  <rule id="100100" level="3"><description>sin técnica</description></rule>
</group>
"""

REGLAS_EXCLUIDAS = """<group name="policy,">
  <rule id="17101" level="9"><mitre><id>T0001</id></mitre></rule>
</group>
"""


def _directorios(tmp_path: Path) -> list[Path]:
    a, b = tmp_path / "ruleset-rules", tmp_path / "etc-rules"
    a.mkdir()
    b.mkdir()
    (a / "0010-prueba_rules.xml").write_text(REGLAS_A, encoding="utf-8")
    (a / "0215-policy_rules.xml").write_text(REGLAS_EXCLUIDAS, encoding="utf-8")
    (a / "notas.txt").write_text("no es XML", encoding="utf-8")
    (b / "local_rules.xml").write_text(REGLAS_B, encoding="utf-8")
    return [a, b]


def test_wazuh_extrae_solo_mitre_id(tmp_path: Path) -> None:
    w = extraer_wazuh(_directorios(tmp_path), excluir=["0215-policy_rules.xml"])
    assert dict(w.reglas_por_identificador) == {
        "T1059": ("506",),
        "T1064": ("63104",),
        "T1070": ("63104",),
        "T1562.001": ("506", "92008"),  # orden numérico
    }
    assert (w.origen, w.ficheros, w.reglas_totales, w.reglas_con_tecnica) == ("wazuh", 2, 5, 3)


def test_wazuh_barras_invertidas_como_os_xml(tmp_path: Path) -> None:
    # «\<» (una barra) es un «<» escapado; «\\</field>» (dos barras) cierra la etiqueta.
    from tfg_middleware.equivalencias.fuentes import _analizar_fichero_wazuh

    (tmp_path / "r.xml").write_text(REGLAS_A, encoding="utf-8")
    raiz = _analizar_fichero_wazuh(tmp_path / "r.xml")
    textos = {e.tag: e.text for e in raiz.iter() if e.tag in ("regex", "field")}
    assert textos["regex"] == r"Set-.+Url.+\<\w+.*\>.*?\<\/\w+\>"
    assert textos["field"] == "E:\\\\"


def test_wazuh_sin_excluir_cuenta_el_fichero(tmp_path: Path) -> None:
    w = extraer_wazuh(_directorios(tmp_path))
    assert w.reglas_por_identificador["T0001"] == ("17101",)
    assert w.ficheros == 3


def test_wazuh_exclusion_inexistente_avisa(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    extraer_wazuh(_directorios(tmp_path), excluir=["0215-policy_rules.xml", "no-existe.xml"])
    assert "no-existe.xml" in caplog.text


@pytest.mark.parametrize(
    ("contenido", "mensaje"),
    [
        ('<group><rule id="92008"><mitre><id>T1</id></mitre></rule></group>', "repetida"),
        ('<group><rule level="3"/></group>', "sin identificador"),
        ('<group><rule id="7"><mitre><id> </id></mitre></rule></group>', "vacío"),
        ('<group><rule id="7"><mitre></rule></group>', "XML"),
        ('<group><rule id="7">a & b</rule></group>', "XML"),
    ],
)
def test_wazuh_errores(tmp_path: Path, contenido: str, mensaje: str) -> None:
    directorios = _directorios(tmp_path)
    (directorios[1] / "0900-roto.xml").write_text(contenido, encoding="utf-8")
    with pytest.raises(ErrorFuente, match=mensaje):
        extraer_wazuh(directorios, excluir=["0215-policy_rules.xml"])


def test_wazuh_directorio_inexistente(tmp_path: Path) -> None:
    with pytest.raises(ErrorFuente, match="No existe"):
        extraer_wazuh([tmp_path / "no-existe"])


FIRMAS = """# Comentario de cabecera
alert dns $HOME_NET any -> any any (msg:"ET INFO dominio"; dns.query; content:"agreement-rc.com"; sid:2069147; rev:1; metadata:created_at 2026_01_01, mitre_tactic_id TA0010, mitre_technique_id T1041, mitre_technique_name Exfiltration_Over_C2_Channel;)
alert tcp any any -> any any (msg:"ET SCAN NMAP"; flags:S; sid:2018489; rev:3; metadata:created_at 2014_01_01;)
alert http any any -> any any (msg:"dos metadata; con punto y coma en msg"; sid:2000001; metadata:mitre_technique_id T1190; reference:url,x; metadata: mitre_technique_id T1071.001 , signature_severity Major;)
# alert http any any -> any any (msg:"ET desactivada"; sid:2000002; metadata:mitre_technique_id T1059;)
drop udp any any -> any any (msg:"drop con técnica"; sid:2000003; metadata:mitre_technique_id T1041;)

"""


def test_et_solo_firmas_activas(tmp_path: Path) -> None:
    ruta = tmp_path / "suricata.rules"
    ruta.write_text(FIRMAS, encoding="utf-8")
    e = extraer_et(ruta)
    assert dict(e.reglas_por_identificador) == {
        "T1041": ("2000003", "2069147"),
        "T1071.001": ("2000001",),
        "T1190": ("2000001",),
    }
    assert (e.origen, e.reglas_totales, e.reglas_con_tecnica) == ("et_open", 4, 3)


@pytest.mark.parametrize(
    ("linea", "mensaje"),
    [
        ('alert tcp any any -> any any (msg:"sin sid"; rev:1;)', "único sid"),
        ('alert tcp any any -> any any (msg:"repetida"; sid:2018489;)', "repetido"),
    ],
)
def test_et_errores(tmp_path: Path, linea: str, mensaje: str) -> None:
    ruta = tmp_path / "suricata.rules"
    ruta.write_text(FIRMAS + linea + "\n", encoding="utf-8")
    with pytest.raises(ErrorFuente, match=mensaje):
        extraer_et(ruta)


def test_et_fichero_inexistente(tmp_path: Path) -> None:
    with pytest.raises(ErrorFuente, match="No se puede leer"):
        extraer_et(tmp_path / "no-existe.rules")


# --- Tabla --------------------------------------------------------------------------------


def _fuentes() -> list[IdentificadoresFuente]:
    return [
        IdentificadoresFuente("wazuh", {"T1562.001": ("506", "92008"), "T1059": ("92027",), "T1064": ("1",),
                                         "T9001": ("2",), "T0001": ("3",)}, 10, 5, 1),
        IdentificadoresFuente("et_open", {"T1041": ("2069147",), "t1059": ("4",)}, 20, 2, 1),
    ]


TABLA_ESPERADA = """origen,identificador,estado,tecnica_v19,cadena,tacticas_v19,motivo,num_reglas,reglas_afectadas
et_open,T1041,inexistente,,T1041,,no existe en el catálogo,1,2069147
et_open,t1059,vigente,T1059,,execution,,1,
wazuh,T0001,inexistente,,T0001,,no existe en el catálogo,1,3
wazuh,T1059,vigente,T1059,,execution,,1,
wazuh,T1064,obsoleta,,T1064,,obsoleta sin sustituta,1,1
wazuh,T1562.001,revocada,T1685,T1562.001>T1685,stealth;defense-impairment,,2,506 92008
wazuh,T9001,revocada,T1685,T9001>T9002>T1685,stealth;defense-impairment,,1,2
"""


def test_tabla_completa_y_determinista(catalogo_minimo: Catalogo) -> None:
    filas = construir_filas(catalogo_minimo, _fuentes())
    assert csv_como_bytes(filas).decode("utf-8") == TABLA_ESPERADA
    # Mismo resultado aunque las fuentes lleguen en otro orden.
    assert csv_como_bytes(construir_filas(catalogo_minimo, reversed(_fuentes()))) == csv_como_bytes(filas)


def test_escribir_tabla_y_resumen(catalogo_minimo: Catalogo, tmp_path: Path) -> None:
    ruta = tmp_path / "equivalencias.csv"
    sha256 = escribir_tabla(construir_filas(catalogo_minimo, _fuentes()), ruta)
    contenido = ruta.read_bytes()
    assert b"\r\n" not in contenido
    assert sha256 == hashlib.sha256(contenido).hexdigest()
    assert (tmp_path / "equivalencias.csv.sha256").read_text(encoding="utf-8") == f"{sha256}  equivalencias.csv\n"
