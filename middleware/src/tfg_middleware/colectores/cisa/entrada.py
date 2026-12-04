"""Entrada de CISA: los ficheros descargados a mano y su CSV.

Flujo:
1. Desde el navegador se guarda la página de cada aviso («Página web, solo HTML») como
   `aa25-022a.html` y su STIX JSON con el nombre original, en una carpeta del anfitrión.
2. `scripts/subir_cisa.sh` anota en `descargas.tsv` la hora de descarga (la del fichero, en UTC) y
   el SHA256 calculado en el anfitrión, y sube la carpeta al SOC, a
   `<TFG_ENTRADA_CISA>/<sello>/` (`root:tfg-middleware`, solo lectura para el middleware).
3. `generar_csv` escribe `avisos.csv` con sus campos a partir de los ficheros: aviso, URL,
   fechas de publicación y revisión (del propio HTML), hora de descarga y SHA256. Se
   revisa antes de procesar.
4. `leer_csv` y `verificar_ficheros` lo leen y comprueban cada SHA256 antes de usar nada.
"""

from __future__ import annotations

import csv
import hashlib
import io
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

from tfg_middleware.colectores.cisa.html import analizar_html
from tfg_middleware.colectores.errores import ErrorFuente

CAMPOS = ("aviso", "tipo", "url", "publicado", "revisado", "descargado", "fichero", "sha256")
TIPOS = ("html", "stix")
NOMBRE_CSV = "avisos.csv"
NOMBRE_DESCARGAS = "descargas.tsv"
URL_CISA = "https://www.cisa.gov"
URL_AVISO = URL_CISA + "/news-events/cybersecurity-advisories/{aviso}"

_PATRON_AVISO = re.compile(r"AA\d{2}-\d{3}[A-Z]")
_PATRON_FECHA = re.compile(r"\d{4}-\d{2}-\d{2}")
_PATRON_INSTANTE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_PATRON_SHA256 = re.compile(r"[0-9a-f]{64}")
# Nombre de fichero sin ruta. Se admiten «#», «(» y «)» porque CISA los usa en algunos STIX (p. ej.,
# `AA25-050A-#StopRansomware-Ghost-(Cring)-Ransomware.stix_.json`) y el nombre debe coincidir con
# el del enlace; nunca «/», espacios ni «..».
_PATRON_FICHERO = re.compile(r"[A-Za-z0-9][A-Za-z0-9._#()-]{0,200}")
_PATRON_HTML = re.compile(r"(aa\d{2}-\d{3}[a-z])\.html?", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class FilaEntrada:
    aviso: str
    tipo: str
    url: str
    publicado: str
    revisado: str | None
    descargado: str
    fichero: str
    sha256: str


def sha256_fichero(ruta: Path) -> str:
    return hashlib.sha256(ruta.read_bytes()).hexdigest()


def _validar(fila: dict[str, str], numero: int) -> FilaEntrada:
    def error(mensaje: str) -> ErrorFuente:
        return ErrorFuente(f"{NOMBRE_CSV}, línea {numero}: {mensaje}")

    valores = {c: (fila.get(c) or "").strip() for c in CAMPOS}
    if not _PATRON_AVISO.fullmatch(valores["aviso"]):
        raise error(f"aviso no válido: {valores['aviso']!r}")
    if valores["tipo"] not in TIPOS:
        raise error(f"tipo no válido: {valores['tipo']!r} (html o stix)")
    partes = urlsplit(valores["url"])
    if partes.scheme != "https" or partes.netloc != "www.cisa.gov":
        raise error(f"la URL no es de https://www.cisa.gov: {valores['url']!r}")
    if not _PATRON_FECHA.fullmatch(valores["publicado"]):
        raise error("publicado debe ser AAAA-MM-DD")
    if valores["revisado"] and not _PATRON_FECHA.fullmatch(valores["revisado"]):
        raise error("revisado debe ser AAAA-MM-DD o estar vacío")
    if not _PATRON_INSTANTE.fullmatch(valores["descargado"]):
        raise error("descargado debe ser AAAA-MM-DDTHH:MM:SSZ (UTC)")
    if not _PATRON_FICHERO.fullmatch(valores["fichero"]) or ".." in valores["fichero"]:
        raise error(f"nombre de fichero no admitido: {valores['fichero']!r}")
    if not _PATRON_SHA256.fullmatch(valores["sha256"]):
        raise error("sha256 debe tener 64 hexadecimales en minúsculas")
    return FilaEntrada(valores["aviso"], valores["tipo"], valores["url"], valores["publicado"],
                       valores["revisado"] or None, valores["descargado"], valores["fichero"], valores["sha256"])


def leer_csv(texto: str) -> list[FilaEntrada]:
    """Lee y valida `avisos.csv`. Un aviso tiene una fila html y, como mucho, una stix."""
    lector = csv.DictReader(io.StringIO(texto))
    if tuple(lector.fieldnames or ()) != CAMPOS:
        raise ErrorFuente(f"{NOMBRE_CSV}: la cabecera debe ser {','.join(CAMPOS)}")
    filas = [_validar(f, n) for n, f in enumerate(lector, 2)]
    vistas: set[tuple[str, str]] = set()
    ficheros: set[str] = set()
    for f in filas:
        if (f.aviso, f.tipo) in vistas:
            raise ErrorFuente(f"{NOMBRE_CSV}: {f.aviso} tiene más de una fila {f.tipo}")
        if f.fichero in ficheros:
            raise ErrorFuente(f"{NOMBRE_CSV}: el fichero {f.fichero} aparece dos veces")
        vistas.add((f.aviso, f.tipo))
        ficheros.add(f.fichero)
    sin_html = sorted({f.aviso for f in filas} - {f.aviso for f in filas if f.tipo == "html"})
    if sin_html:
        raise ErrorFuente(f"{NOMBRE_CSV}: avisos sin fila html: {', '.join(sin_html)}")
    return filas


def verificar_ficheros(filas: Sequence[FilaEntrada], carpeta: Path) -> list[str]:
    """Comprueba que cada fichero existe y tiene el SHA256 del CSV (si no, `ErrorFuente`).

    Devuelve los ficheros de la carpeta que no están en el CSV (aviso, no error).
    """
    for f in filas:
        ruta = carpeta / f.fichero
        if not ruta.is_file():
            raise ErrorFuente(f"Falta {f.fichero} (aviso {f.aviso}, {f.tipo})")
        if (calculado := sha256_fichero(ruta)) != f.sha256:
            raise ErrorFuente(f"SHA256 de {f.fichero} distinto del CSV: {calculado} ≠ {f.sha256}")
    listados = {f.fichero for f in filas} | {NOMBRE_CSV, NOMBRE_DESCARGAS}
    return sorted(p.name for p in carpeta.iterdir() if p.is_file() and p.name not in listados)


def leer_descargas(texto: str) -> dict[str, tuple[str, str]]:
    """`descargas.tsv` del anfitrión: fichero → (hora de descarga UTC, SHA256 en el anfitrión)."""
    salida: dict[str, tuple[str, str]] = {}
    for numero, linea in enumerate(texto.splitlines(), 1):
        if not linea.strip():
            continue
        partes = linea.split("\t")
        if (len(partes) != 3 or not _PATRON_INSTANTE.fullmatch(partes[1])
                or not _PATRON_SHA256.fullmatch(partes[2])):
            raise ErrorFuente(f"{NOMBRE_DESCARGAS}, línea {numero}: se espera fichero, AAAA-MM-DDTHH:MM:SSZ y SHA256")
        salida[partes[0]] = (partes[1], partes[2])
    return salida


def generar_csv(carpeta: Path) -> tuple[str, list[str]]:
    """Construye `avisos.csv` a partir de los ficheros subidos. Devuelve (CSV, avisos para revisar).

    El SHA256 se recalcula aquí y debe coincidir con el del anfitrión (`descargas.tsv`): así se
    comprueba también que la copia al SOC llegó entera.
    """
    descargas = leer_descargas((carpeta / NOMBRE_DESCARGAS).read_text(encoding="utf-8"))
    avisos: list[str] = []
    filas: list[list[str]] = []
    jsons = {p.name: p for p in carpeta.iterdir() if p.is_file() and p.suffix.lower() == ".json"}
    usados: set[str] = set()

    def descarga(nombre: str) -> tuple[str, str]:
        if nombre not in descargas:
            raise ErrorFuente(f"{nombre} no está en {NOMBRE_DESCARGAS}")
        instante, sha_anfitrion = descargas[nombre]
        if (sha := sha256_fichero(carpeta / nombre)) != sha_anfitrion:
            raise ErrorFuente(f"{nombre}: SHA256 en el SOC {sha} ≠ en el anfitrión {sha_anfitrion}")
        return instante, sha

    for ruta in sorted(p for p in carpeta.iterdir() if p.is_file() and _PATRON_HTML.fullmatch(p.name)):
        analisis = analizar_html(ruta.read_text(encoding="utf-8", errors="replace"))
        aviso = _PATRON_HTML.fullmatch(ruta.name).group(1).upper()  # type: ignore[union-attr]
        if analisis.aviso not in (None, aviso):
            raise ErrorFuente(f"{ruta.name} contiene el aviso {analisis.aviso}, no {aviso}")
        if analisis.publicado is None:
            raise ErrorFuente(f"{ruta.name}: no se encuentra la fecha de publicación")
        instante, sha = descarga(ruta.name)
        url = analisis.url_canonica if (analisis.url_canonica or "").startswith(URL_CISA + "/") else URL_AVISO.format(aviso=aviso.lower())
        comunes = [analisis.publicado, analisis.revisado or ""]
        filas.append([aviso, "html", url, *comunes, instante, ruta.name, sha])
        stix = [(enlace, unquote(Path(urlsplit(enlace).path).name)) for enlace in analisis.enlaces_stix]
        encontrado = next(((e, n) for e, n in stix if n in jsons), None)
        if encontrado is None:
            avisos.append(f"{aviso}: sin STIX descargado" + (f" (la página enlaza {stix[0][1]})" if stix else " (la página no enlaza ninguno)"))
            continue
        enlace, nombre = encontrado
        instante, sha = descarga(nombre)
        filas.append([aviso, "stix", urljoin(URL_CISA + "/", enlace), *comunes, instante, nombre, sha])
        usados.add(nombre)
    for sobrante in sorted(set(jsons) - usados):
        avisos.append(f"{sobrante}: JSON que no enlaza ninguna página descargada (no entra en el CSV)")

    salida = io.StringIO()
    escritor = csv.writer(salida, lineterminator="\n")
    escritor.writerow(CAMPOS)
    escritor.writerows(filas)
    return salida.getvalue(), avisos


def avisos_conocidos(raiz_entrada: Path) -> set[str]:
    """Avisos que ya están en algún `avisos.csv` de la entrada (para el RSS)."""
    conocidos: set[str] = set()
    if not raiz_entrada.is_dir():
        return conocidos
    for ruta in sorted(raiz_entrada.glob(f"*/{NOMBRE_CSV}")):
        conocidos.update(f.aviso for f in leer_csv(ruta.read_text(encoding="utf-8")))
    return conocidos


def agrupar(filas: Iterable[FilaEntrada]) -> dict[str, dict[str, FilaEntrada]]:
    grupos: dict[str, dict[str, FilaEntrada]] = {}
    for f in filas:
        grupos.setdefault(f.aviso, {})[f.tipo] = f
    return dict(sorted(grupos.items()))
