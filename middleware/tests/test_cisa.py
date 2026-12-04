"""Avisos AA de CISA: HTML a texto limpio, STIX, refang, CSV de entrada, procesado y RSS.

El HTML de prueba está escrito a mano con la **estructura** observada en los avisos de 2025 y 2026,
con contenido inventado: IP de documentación, dominios `.example` y
técnicas del STIX mínimo de las pruebas.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from conftest import ServidorGuionizado
from tfg_middleware.catalogo import Catalogo
from tfg_middleware.colectores.almacen import NOMBRE_MANIFIESTO, Almacen
from tfg_middleware.colectores.cisa import analizar_html, analizar_stix, identificadores_restantes, procesar
from tfg_middleware.colectores.cisa.entrada import (
    CAMPOS,
    avisos_conocidos,
    generar_csv,
    leer_csv,
    leer_descargas,
    sha256_fichero,
    verificar_ficheros,
)
from tfg_middleware.colectores.cisa.html import limpiar_identificadores
from tfg_middleware.colectores.cisa.rss import detectar, interpretar_rss
from tfg_middleware.colectores.errores import ErrorFuente
from tfg_middleware.colectores.http import ClienteHttp
from tfg_middleware.texto import normalizar, presente, refang

AHORA = datetime(2026, 11, 9, 19, 0, 0, tzinfo=UTC)
HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<link rel="canonical" href="https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-100a">
<title>Aviso de prueba | CISA</title></head>
<body><nav><a href="/">Inicio</a> Menú de navegación</nav>
<main id="main" class="c-main" role="main">
<div class="c-page-title__type">Cybersecurity Advisory</div>
<h1>#StopPrueba: Ransomware de prueba</h1>
<div class="c-page-title__topic"><div class="c-topic__label">Related topics:</div><a href="/topics/x">Tema de la cabecera</a></div>
<div class="c-page-title__meta"><div class="c-field c-field--name-field-release-date"><div class="c-field__label">Release Date</div>
<div class="c-field__content"><time datetime="2026-04-10T12:00:00Z">April 10, 2026</time></div></div>
<div class="c-field c-field--name-field-alert-code"><div class="c-field__label">Alert Code</div>
<div class="c-field__content">AA26-100A</div></div></div>
<div class="c-field c-field--name-body"><div class="c-field__content">
<h2><strong>Summary</strong></h2>
<p>Los actores usan fuerza bruta [<a href="https://attack.mitre.org/versions/v20/techniques/T1110/" title="T1110">T1110</a>]
y obtienen acceso inicial [<a href="https://attack.mitre.org/versions/v20/tactics/TA0001/">TA0001</a>].</p>
<p>Ejecutan PowerShell (<a href="https://attack.mitre.org/versions/v19/techniques/T1059/001/">T1059.001</a>) y
<a href="https://attack.mitre.org/techniques/T1486/">cifran los datos</a>.</p>
<p>Contactan con 192.0.2[.]10 y con hxxps://malo[.]example/ruta.</p>
<p><a href="/sites/default/files/2026-04/AA26-100A-stix.json">STIX JSON</a></p>
<h2>Indicators of Compromise</h2>
<table class="tablesaw"><caption>Table 1. IOCs</caption>
<thead><tr><th>Indicator</th><th>Description</th></tr></thead>
<tbody><tr><td>192.0.2[.]10</td><td>Servidor C2</td></tr>
<tr><td>%(hash)s</td><td>Cifrador</td></tr></tbody></table>
<h2>MITRE ATT&amp;CK Tactics and Techniques</h2>
<p>See Table 2 for the techniques.</p>
<table class="tablesaw"><caption>Table 2. Initial Access</caption>
<thead><tr><th>Technique Title</th><th>ID</th><th>Use</th></tr></thead>
<tbody>
<tr><td>Brute Force</td><td><a href="https://attack.mitre.org/versions/v20/techniques/T1110/">T1110</a></td><td>Usan fuerza bruta.</td></tr>
<tr><td>Valid Accounts</td><td><a href="https://attack.mitre.org/versions/v20/techniques/T1078/">T1078</a>(link is external)</td><td>Cuentas válidas.</td></tr>
<tr><td>Clear Windows Event Logs</td><td>T1070.001</td><td>Borran registros.</td></tr>
</tbody></table>
<h2>Mitigations</h2>
<p>Aplicar MFA contra T1110 y M1032; revisar [T1078, T1110].</p>
<h4>Disclaimer&nbsp;</h4><p>Texto institucional en subtítulo.</p>
<h2>Disclaimer</h2><p>Texto institucional repetido.</p>
<h2>Version History</h2>
<p><strong>April 10, 2026:</strong> Initial version.<br><strong>May 2, 2026</strong>: Updated IOCs.</p>
</div></div>
<div class="c-field c-field--name-body"><div class="c-field__content">
<p>This product is provided subject to this Notification; reviewed June 1, 2026 by staff.</p></div></div>
<h2>Appendix A: Scripts</h2><p>Contenido del apéndice con T9999 suelto.</p>
<h3>Tags</h3><p>Etiqueta</p>
<h2>Please share your thoughts</h2><form><input name="x"><button>Enviar</button></form>
<h2>Related Advisories</h2>
<div class="c-teaser"><time datetime="2026-03-01T12:00:00Z">Mar 01, 2026</time><h3>Otro aviso</h3></div>
</main><footer>Pie de página</footer></body></html>
""" % {"hash": HASH}

STIX = {
    "type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000001",
    "objects": [
        {"type": "indicator", "pattern_type": "stix", "pattern": "[ipv4-addr:value = '192.0.2.10']"},
        {"type": "indicator", "pattern_type": "stix", "pattern": f"[file:hashes.'SHA-256' = '{HASH.upper()}']"},
        {"type": "indicator", "pattern_type": "stix",
         "pattern": "[domain-name:value = 'malo.example'] OR [url:value = 'https://malo.example/ruta']"},
        {"type": "indicator", "pattern_type": "stix", "pattern": "[ipv4-addr:value = '198.51.100.99']"},
        {"type": "indicator", "pattern_type": "stix", "pattern": "[process:command_line MATCHES 'x.*']"},
        {"type": "ipv4-addr", "value": "192.0.2.10"},
        {"type": "attack-pattern", "name": "Impact / Data Encrypted for Impact [T1486] (ENT)"},
        {"type": "attack-pattern", "name": "Brute Force",
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1110"}]},
        {"type": "report", "name": "Aviso de prueba"},
    ],
}


def _html_variante(aviso: str, *, fecha: str = "April 10, 2026", sin_tabla_attack: bool = False) -> str:
    html = HTML.replace("aa26-100a", aviso.lower()).replace("AA26-100A", aviso.upper()).replace("April 10, 2026", fecha)
    if sin_tabla_attack:
        inicio = html.index('<table class="tablesaw"><caption>Table 2')
        html = html[:inicio] + html[html.index("</table>", inicio) + len("</table>"):]
    return html


# --- Refang y presencia literal --------------------------------------------------------------

@pytest.mark.parametrize(("entrada", "salida"), [
    ("104.26.2[.]223", "104.26.2.223"),
    ("malo(.)example", "malo.example"),
    ("malo{.}example y malo[dot]example", "malo.example y malo.example"),
    ("hxxps://malo[.]example/a", "https://malo.example/a"),
    ("hXXp[:]//malo[.]example", "http://malo.example"),
    ("fxp://archivo[.]example", "ftp://archivo.example"),
    ("usuario[@]correo[.]example", "usuario@correo.example"),
    ("malo\\.example", "malo.example"),
    ("lista [a] y (b) sin cambios", "lista [a] y (b) sin cambios"),
])
def test_refang(entrada: str, salida: str) -> None:
    assert refang(entrada) == salida


def test_presente_con_limites() -> None:
    texto = normalizar("Contactan con 192.0.2[.]10. También HXXPS://Malo[.]Example/ruta y nomalo.example.")
    assert presente("192.0.2.10", texto)
    assert presente("192.0.2[.]10", texto)  # la salida del LLM pasa por la misma función
    assert presente("https://malo.example/ruta", texto)
    assert presente("MALO.EXAMPLE", texto)
    assert not presente("192.0.2.1", texto)
    assert not presente("2.0.2.10", texto)
    assert not presente("lo.example", texto)
    assert not presente("", texto)


# --- HTML → texto limpio ---------------------------------------------------------------------

def test_analizar_html_estructura_y_fechas() -> None:
    a = analizar_html(HTML)
    assert a.aviso == "AA26-100A" and a.titulo == "#StopPrueba: Ransomware de prueba"
    assert a.url_canonica == "https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-100a"
    assert (a.publicado, a.revisado) == ("2026-04-10", "2026-05-02")  # la fecha de junio no es una entrada
    assert [f for f, _ in a.versiones] == ["2026-04-10", "2026-05-02"]
    assert a.versiones[0][1] == "Initial version."
    assert a.secciones == ("Summary", "Indicators of Compromise", "MITRE ATT&CK Tactics and Techniques",
                           "Mitigations", "Appendix A: Scripts")
    assert (a.tablas_attack, a.tablas_conservadas) == (1, 1)
    assert a.versiones_attack == ("v19", "v20")
    assert a.enlaces_stix == ("/sites/default/files/2026-04/AA26-100A-stix.json",)


def test_analizar_html_identificadores() -> None:
    a = analizar_html(HTML)
    assert a.ids_tabla == ("T1110", "T1078", "T1070.001")
    assert a.ids_marca == ("T1110", "T1059.001", "T1078", "T9999")
    assert a.ids_enlace == ("T1486",)  # enlace con otro texto («cifran los datos»)
    assert a.tacticas == ("TA0001",)


def test_texto_limpio_sin_identificadores_ni_tablas_attack() -> None:
    texto = analizar_html(HTML).texto
    assert identificadores_restantes(texto) == []
    assert texto.startswith("#StopPrueba: Ransomware de prueba\n")
    assert "Los actores usan fuerza bruta y obtienen acceso inicial." in " ".join(texto.split())
    assert "Ejecutan PowerShell y cifran los datos." in " ".join(texto.split())
    assert "Aplicar MFA contra y M1032; revisar." in " ".join(texto.split())  # M#### no es un identificador de técnica
    assert "192.0.2[.]10 | Servidor C2" in texto and f"{HASH} | Cifrador" in texto  # tablas de IoC: se quedan
    assert "Indicator | Description" in texto
    for fuera in ("Usan fuerza bruta.", "Technique Title", "Texto institucional", "Initial version", "Otro aviso",
                  "Enviar", "Menú de navegación", "Pie de página", "Release Date", "link is external", "Etiqueta",
                  "Related topics", "Tema de la cabecera", "Cybersecurity Advisory", "Texto institucional en subtítulo"):
        assert fuera not in texto, fuera
    assert "Contenido del apéndice con suelto." in texto  # los apéndices sí entran


@pytest.mark.parametrize(("entrada", "salida"), [
    ("ataque [T1110] y más", "ataque y más"),
    ("ataque (T1059.001), luego", "ataque, luego"),
    ("ver [T1078, T1110] y [TA0001]", "ver y"),
    ("IP 192.0.2[.]10 [T1071]", "IP 192.0.2[.]10"),
    ("T1110: fuerza bruta", ": fuerza bruta"),
    ("XT1110 y T11100 no son identificadores", "XT1110 y T11100 no son identificadores"),
])
def test_limpiar_identificadores(entrada: str, salida: str) -> None:
    assert limpiar_identificadores(entrada) == salida


def test_html_sin_main_o_sin_titulo() -> None:
    with pytest.raises(ErrorFuente, match="main"):
        analizar_html("<html><body><p>nada</p></body></html>")
    with pytest.raises(ErrorFuente, match="título"):
        analizar_html("<html><body><main><p>sin h1</p></main></body></html>")


def test_fecha_sin_version_history_usa_release_date() -> None:
    html = HTML.replace("<strong>April 10, 2026:</strong> Initial version.<br><strong>May 2, 2026</strong>: Updated IOCs.", "")
    a = analizar_html(html)
    assert (a.publicado, a.revisado) == ("2026-04-10", None)


def test_last_revised() -> None:
    html = HTML.replace('<div class="c-field__label">Release Date</div>', '<div class="c-field__label">Last Revised</div>')
    html = html.replace('datetime="2026-04-10T12:00:00Z"', 'datetime="2026-07-01T12:00:00Z"')
    a = analizar_html(html)
    assert (a.publicado, a.revisado) == ("2026-04-10", "2026-07-01")


# --- STIX ------------------------------------------------------------------------------------

def test_analizar_stix() -> None:
    s = analizar_stix(json.dumps(STIX).encode())
    assert [(i.tipo, i.valor) for i in s.indicadores] == [
        ("ipv4-addr", "192.0.2.10"), ("file:hashes.SHA-256", HASH.upper()), ("domain-name", "malo.example"),
        ("url", "https://malo.example/ruta"), ("ipv4-addr", "198.51.100.99")]
    assert s.patrones_no_admitidos == 1
    assert s.tecnicas == (("T1110", "Brute Force"), ("T1486", "Impact / Data Encrypted for Impact [T1486] (ENT)"))
    assert s.tipos_objeto["indicator"] == 5


@pytest.mark.parametrize("malo", [b"no json", b"[]", b'{"type":"bundle"}', b'{"type":"report","objects":[]}'])
def test_stix_no_valido(malo: bytes) -> None:
    with pytest.raises(ErrorFuente):
        analizar_stix(malo)


# --- CSV de entrada --------------------------------------------------------------------------

def _carpeta(tmp_path: Path, avisos: dict[str, str], stix: dict[str, bytes]) -> Path:
    carpeta = tmp_path / "entrada" / "20261109T190000Z"
    carpeta.mkdir(parents=True)
    lineas = []
    for nombre, contenido in [*((f"{a.lower()}.html", h.encode()) for a, h in avisos.items()), *stix.items()]:
        (carpeta / nombre).write_bytes(contenido)
        lineas.append(f"{nombre}\t2026-11-09T18:30:00Z\t{sha256_fichero(carpeta / nombre)}")
    (carpeta / "descargas.tsv").write_text("\n".join(lineas) + "\n", encoding="utf-8")
    return carpeta


def test_generar_y_leer_csv(tmp_path: Path) -> None:
    carpeta = _carpeta(tmp_path, {"AA26-100A": HTML, "AA25-050A": _html_variante("AA25-050A", fecha="March 3, 2025")},
                       {"AA26-100A-stix.json": json.dumps(STIX).encode(), "suelto.json": b"{}"})
    texto, avisos = generar_csv(carpeta)
    filas = leer_csv(texto)
    assert [(f.aviso, f.tipo, f.fichero) for f in filas] == [
        ("AA25-050A", "html", "aa25-050a.html"), ("AA26-100A", "html", "aa26-100a.html"),
        ("AA26-100A", "stix", "AA26-100A-stix.json")]
    assert filas[1].url == "https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-100a"
    assert filas[2].url == "https://www.cisa.gov/sites/default/files/2026-04/AA26-100A-stix.json"
    assert (filas[1].publicado, filas[1].revisado, filas[1].descargado) == ("2026-04-10", "2026-05-02", "2026-11-09T18:30:00Z")
    assert filas[0].publicado == "2025-03-03"
    assert any("AA25-050A: sin STIX" in a for a in avisos) and any("suelto.json" in a for a in avisos)
    assert texto.splitlines()[0] == ",".join(CAMPOS)


def test_generar_csv_detecta_copia_alterada(tmp_path: Path) -> None:
    carpeta = _carpeta(tmp_path, {"AA26-100A": HTML}, {})
    (carpeta / "aa26-100a.html").write_text(HTML + "<!-- cambiado -->", encoding="utf-8")
    with pytest.raises(ErrorFuente, match="en el anfitrión"):
        generar_csv(carpeta)


@pytest.mark.parametrize(("cambio", "mensaje"), [
    (("AA26-100A,html", "AA26-100,html"), "aviso no válido"),
    ((",html,", ",pdf,"), "tipo no válido"),
    (("https://www.cisa.gov/news", "https://otro.example/news"), "cisa.gov"),
    (("2026-11-09T18:30:00Z", "2026-11-09 18:30"), "descargado"),
    (("aa26-100a.html", "../aa26-100a.html"), "fichero"),
])
def test_csv_no_valido(tmp_path: Path, cambio: tuple[str, str], mensaje: str) -> None:
    texto, _ = generar_csv(_carpeta(tmp_path, {"AA26-100A": HTML}, {}))
    with pytest.raises(ErrorFuente, match=mensaje):
        leer_csv(texto.replace(*cambio, 1))


def test_csv_cabecera_y_duplicados() -> None:
    with pytest.raises(ErrorFuente, match="cabecera"):
        leer_csv("aviso,tipo\n")
    fila = "AA26-100A,stix,https://www.cisa.gov/x.json,2026-04-10,,2026-11-09T18:30:00Z,x.json," + "a" * 64
    with pytest.raises(ErrorFuente, match="sin fila html"):
        leer_csv(",".join(CAMPOS) + "\n" + fila + "\n")


def test_verificar_ficheros(tmp_path: Path) -> None:
    carpeta = _carpeta(tmp_path, {"AA26-100A": HTML}, {})
    texto, _ = generar_csv(carpeta)
    filas = leer_csv(texto)
    (carpeta / "extra.txt").write_text("x")
    assert verificar_ficheros(filas, carpeta) == ["extra.txt"]
    (carpeta / "aa26-100a.html").write_text("cambiado")
    with pytest.raises(ErrorFuente, match="SHA256"):
        verificar_ficheros(filas, carpeta)


def test_leer_descargas_no_valido() -> None:
    with pytest.raises(ErrorFuente, match="descargas.tsv"):
        leer_descargas("a.html\t2026-11-09\t" + "a" * 64)


# --- Procesado completo ----------------------------------------------------------------------

def test_procesar(tmp_path: Path, catalogo_minimo: Catalogo) -> None:
    carpeta = _carpeta(tmp_path, {
        "AA26-100A": HTML,
        "AA25-050A": _html_variante("AA25-050A", fecha="March 3, 2025", sin_tabla_attack=True),
        "AA24-016A": _html_variante("AA24-016A", fecha="January 16, 2024"),
    }, {"AA26-100A-stix.json": json.dumps(STIX).encode()})
    texto_csv, _ = generar_csv(carpeta)
    (carpeta / "avisos.csv").write_text(texto_csv, encoding="utf-8")
    almacen = Almacen(tmp_path / "osint")
    almacen.raiz.mkdir()
    r = procesar(carpeta=carpeta, almacen=almacen, catalogo=catalogo_minimo, ahora=AHORA)

    textos = [json.loads(l) for l in r.textos.ruta.read_text(encoding="utf-8").splitlines()]
    referencias = [json.loads(l) for l in r.referencias.ruta.read_text(encoding="utf-8").splitlines()]
    descartes = [json.loads(l) for l in r.descartes.ruta.read_text(encoding="utf-8").splitlines()]
    assert [t["texto"]["id"] for t in textos] == ["cisa:AA26-100A"]
    t = textos[0]
    assert t["origen"] == "cisa" and t["cisa"]["publicado"] == "2026-04-10" and t["cisa"]["ano_publicacion"] == 2026
    assert identificadores_restantes(t["texto"]["contenido"]) == []
    assert t["texto"]["tokens_estimados"] == -(-t["texto"]["caracteres"] // 4)
    assert sorted((d["aviso"], d["motivo_descarte"]) for d in descartes) == [
        ("AA24-016A", "fuera_de_periodo"), ("AA25-050A", "sin_tabla_attack")]

    ref = referencias[0]
    origenes = {f["id_origen"]: (f["origen"], f["tecnica"], f["estado"]) for f in ref["tecnicas"]["tecnicas"]}
    assert origenes["T1110"] == (["tabla", "marca"], None, "inexistente")  # no está en el STIX mínimo
    assert origenes["T1070.001"] == (["tabla"], "T1685.005", "revocada")
    assert origenes["T1059.001"] == (["marca"], "T1059.001", "vigente")
    assert origenes["T1486"] == (["enlace"], None, "inexistente")
    assert ref["tecnicas"]["referencia"] == ["T1059.001", "T1685.005"]
    assert ref["tecnicas"]["discrepancias"] == {"solo_tabla": 1, "solo_texto": 3, "total": 4}
    assert ref["tecnicas"]["tacticas_marcadas"] == ["TA0001"]
    assert ref["iocs"]["indicadores_stix"] == 5 and ref["iocs"]["ausentes"] == 1
    assert {p["valor"] for p in ref["iocs"]["presentes"]} == {"192.0.2.10", HASH.upper(), "malo.example",
                                                              "https://malo.example/ruta"}
    assert ref["stix_attack_pattern"][0] == {"id": "T1110", "nombre": "Brute Force"}

    meta = json.loads(r.meta.ruta.read_text(encoding="utf-8"))
    assert meta["resumen"]["incluidos"] == 1 and meta["resumen"]["motivos_descarte"] == {
        "fuera_de_periodo": 1, "sin_tabla_attack": 1}
    assert meta["resumen"]["iocs_presentes"] == 4 and meta["resumen"]["avisos_con_discrepancia_de_fechas"] == 0

    base = "cisa/2026/11/09/cisa-20261109T190000.000000Z"
    lineas = [l.split("  ")[1] for l in (almacen.raiz / NOMBRE_MANIFIESTO).read_text().splitlines()]
    assert lineas == [f"{base}.avisos.csv", f"{base}.AA24-016A.html", f"{base}.AA25-050A.html", f"{base}.AA26-100A.html",
                      f"{base}.AA26-100A.stix.json", f"{base}.textos.jsonl", f"{base}.referencias.jsonl",
                      f"{base}.descartes.jsonl", f"{base}.meta.json"]
    assert almacen.verificar() == []


def test_procesar_con_fichero_alterado_no_escribe(tmp_path: Path, catalogo_minimo: Catalogo) -> None:
    carpeta = _carpeta(tmp_path, {"AA26-100A": HTML}, {})
    (carpeta / "avisos.csv").write_text(generar_csv(carpeta)[0], encoding="utf-8")
    (carpeta / "aa26-100a.html").write_text("alterado", encoding="utf-8")
    almacen = Almacen(tmp_path / "osint")
    almacen.raiz.mkdir()
    with pytest.raises(ErrorFuente, match="SHA256"):
        procesar(carpeta=carpeta, almacen=almacen, catalogo=catalogo_minimo, ahora=AHORA)
    assert list(almacen.raiz.iterdir()) == []


# --- RSS -------------------------------------------------------------------------------------

RSS = b"""<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel><title>CISA</title>
<item><title>Aviso nuevo</title><link>https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-300a</link>
<description>&lt;p&gt;HTML completo que no se guarda&lt;/p&gt;</description><pubDate>Tue, 27 Oct 2026 12:00:00 EDT</pubDate></item>
<item><title>Aviso conocido</title><link>https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-100a</link>
<pubDate>Fri, 10 Apr 2026 08:00:00 EDT</pubDate></item>
<item><title>Antiguo</title><link>https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-016a</link></item>
<item><title>Otra cosa</title><link>https://www.cisa.gov/news-events/alerts/2026/10/27/algo</link></item>
</channel></rss>"""


def test_interpretar_rss() -> None:
    avisos = interpretar_rss(RSS)
    assert [a["aviso"] for a in avisos] == ["AA26-300A", "AA26-100A", "AA24-016A"]
    assert avisos[0]["publicado_rss"] == "2026-10-27T16:00:00Z"
    with pytest.raises(ErrorFuente):
        interpretar_rss(b"<rss><channel>")


def test_detectar_registra_solo_los_nuevos_sin_guardar_el_cuerpo(servidor_http: ServidorGuionizado, tmp_path: Path) -> None:
    servidor_http.respuestas = [(200, {"Content-Type": "application/rss+xml"}, RSS)]
    almacen = Almacen(tmp_path)
    r = detectar(cliente=ClienteHttp(permitir_http=True), almacen=almacen, conocidos={"AA26-100A"},
                 url=servidor_http.url + "/rss.xml", ahora=AHORA)
    assert r.nuevos == ("AA26-300A",)
    for fichero in tmp_path.rglob("*"):
        if fichero.is_file():
            assert b"HTML completo" not in fichero.read_bytes(), fichero
    meta = json.loads(r.meta.ruta.read_text(encoding="utf-8"))
    assert meta["nuevos"] == ["AA26-300A"] and meta["respuesta"]["bytes"] == len(RSS)
    assert almacen.verificar() == []


def test_avisos_conocidos(tmp_path: Path) -> None:
    carpeta = _carpeta(tmp_path, {"AA26-100A": HTML}, {})
    (carpeta / "avisos.csv").write_text(generar_csv(carpeta)[0], encoding="utf-8")
    assert avisos_conocidos(tmp_path / "entrada") == {"AA26-100A"}
    assert avisos_conocidos(tmp_path / "no-existe") == set()


def test_main_csv(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from tfg_middleware.colectores.cisa.__main__ import main

    carpeta = _carpeta(tmp_path, {"AA26-100A": HTML}, {})
    assert main(["csv", "--carpeta", str(carpeta)]) == 0
    assert capsys.readouterr().out.startswith(",".join(CAMPOS) + "\nAA26-100A,html,")


def test_csv_admite_nombres_de_stix_de_cisa(tmp_path: Path) -> None:
    """CISA usa «#», «(» y «)» en algún STIX; el nombre debe coincidir con el del enlace (URL codificada)."""
    nombre = "AA26-100A-#StopPrueba-(Ghost).stix_.json"
    html = HTML.replace("/sites/default/files/2026-04/AA26-100A-stix.json",
                        "/sites/default/files/2026-04/AA26-100A-%23StopPrueba-%28Ghost%29.stix_.json")
    carpeta = _carpeta(tmp_path, {"AA26-100A": html}, {nombre: json.dumps(STIX).encode()})
    filas = leer_csv(generar_csv(carpeta)[0])
    assert [f.fichero for f in filas] == ["aa26-100a.html", nombre]
    assert verificar_ficheros(filas, carpeta) == []


@pytest.mark.parametrize(("aviso", "fecha"), [("AA26-293A", "2026-10-20"), ("AA26-097A", "2026-04-07"),
                                             ("AA25-022A", "2025-01-22"), ("AA25-141A", "2025-05-21"),
                                             ("AA24-366A", "2024-12-31")])
def test_fecha_del_codigo(aviso: str, fecha: str) -> None:
    from tfg_middleware.colectores.cisa.html import fecha_del_codigo

    assert fecha_del_codigo(aviso) == fecha


def test_publicacion_sin_dia_usa_el_codigo_y_excluye_bloques_institucionales() -> None:
    """Como AA25-141A: «May 2025: Initial publication», solo «Last Revised» y bloques de la NSA."""
    html = HTML.replace("<strong>April 10, 2026:</strong> Initial version.<br><strong>May 2, 2026</strong>: Updated IOCs.",
                        "May 2026: Initial publication")
    html = html.replace('<div class="c-field__label">Release Date</div>', '<div class="c-field__label">Last Revised</div>')
    html = html.replace('datetime="2026-04-10T12:00:00Z"', 'datetime="2026-07-01T12:00:00Z"')
    html = html.replace("<h2>Appendix A: Scripts</h2>",
                        "<h2>Purpose</h2><p>Texto de propósito.</p><h2>Contact</h2><p>Correo de contacto.</p>"
                        "<h2>Disclaimer of endorsement</h2><p>Sin respaldo.</p><h2>Appendix A: Scripts</h2>")
    a = analizar_html(html)
    assert (a.publicado, a.origen_publicado, a.revisado) == ("2026-04-10", "codigo_aviso", "2026-07-01")
    for fuera in ("Texto de propósito", "Correo de contacto", "Sin respaldo"):
        assert fuera not in a.texto
    assert analizar_html(HTML).origen_publicado == "version_history"
