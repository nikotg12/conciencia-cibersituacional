"""Análisis de la página HTML de un aviso AA de CISA, guardada a mano.

Estructura observada en cinco avisos de 2025 y 2026:
- el contenido está en `<main>`; el título es el `h1` y las secciones van en `h2` (Summary o
  Advisory at a Glance, Technical Details, Indicators of Compromise, MITRE ATT&CK Tactics and
  Techniques, Mitigations…, Disclaimer, Version History y, a veces, apéndices después);
- las **tablas de ATT&CK** tienen las columnas `Technique Title | ID | Use`;
- el texto lleva **marcas en línea** `[T1110]` y `[TA0001]`, enlazadas a attack.mitre.org
  (cada aviso con su versión, de la v15 a la v20);
- fechas: campo «Release Date» o, si se revisó, «Last Revised»; la publicación es la entrada
  «Initial version» de «Version History».

Qué devuelve `analizar_html`:
- **texto limpio**: título y secciones de contenido, con las tablas de IoC y demás tablas como
  filas `celda | celda`, **sin las tablas de ATT&CK y sin ningún identificador
  `T\\d{4}(\\.\\d{3})?` ni `TA\\d{4}`** (se comprueba al final: si quedara alguno, error);
- los identificadores de técnica de las tablas (`ids_tabla`), del texto (`ids_marca`) y de los
  enlaces a attack.mitre.org cuyo texto no es el identificador (`ids_enlace`);
- fechas de publicación y revisión, URL canónica, enlaces al STIX y versiones de ATT&CK enlazadas.

Secciones que no entran en el texto: Disclaimer, Acknowledgements, Version History, Contact
Information, Reporting, Please share your thoughts, Related Advisories (texto institucional o de
navegación, igual en todos los avisos).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from html.parser import HTMLParser

from tfg_middleware.colectores.errores import ErrorFuente

# Identificador de técnica o táctica. Sin letra ni cifra delante y sin cifra detrás, para no
# cortar palabras; el mismo patrón sirve para quitar y para comprobar que no queda ninguno.
PATRON_ID = re.compile(r"(?<![A-Za-z0-9])(?:TA\d{4}|T\d{4}(?:\.\d{3})?)(?![0-9])")
_PATRON_TECNICA = re.compile(r"^T\d{4}(\.\d{3})?$")
_PATRON_ENLACE_ATTACK = re.compile(r"attack\.mitre\.org/(?:versions/(v\d+)/)?(techniques|tactics)/(T[A0-9]{4,5})(?:/(\d{3}))?",
                                   re.IGNORECASE)
_PATRON_FECHA = re.compile(r"(January|February|March|April|May|June|July|August|September|October|November|December)"
                           r"\s+(\d{1,2}),\s+(\d{4})")
_PATRON_AVISO = re.compile(r"\b(aa\d{2}-\d{3}[a-z])\b", re.IGNORECASE)
# Restos de quitar identificadores: «[]», «[, ]», «( and )»… (nunca «[.]»: no hay punto en la clase).
_CORCHETES_VACIOS = re.compile(r"\s*[\[\(]\s*(?:(?:,|;|/|and|&)\s*)*[\]\)]")
_LINK_EXTERNO = re.compile(r"\(link is external\)", re.IGNORECASE)

SECCIONES_EXCLUIDAS = frozenset({
    "disclaimer", "acknowledgements", "acknowledgments", "version history", "contact information",
    "reporting", "please share your thoughts", "related advisories",
    # Bloques institucionales de los avisos conjuntos con la NSA (p. ej., AA25-141A)
    "disclaimer of endorsement", "purpose", "contact",
})
_VERSION_HISTORY = "version history"
_VACIOS = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"})
_IGNORADOS = frozenset({"script", "style", "noscript", "svg", "form", "button", "nav", "template", "iframe", "select"})
_BLOQUES = frozenset({"p", "div", "li", "ul", "ol", "section", "article", "blockquote", "pre", "dl", "dt", "dd",
                      "figure", "figcaption", "caption", "header", "footer", "aside"})


# --- Árbol mínimo ----------------------------------------------------------------------------

@dataclass(eq=False)
class Nodo:
    etiqueta: str
    atributos: dict[str, str]
    hijos: list[Nodo | str] = field(default_factory=list)
    padre: Nodo | None = None

    def clases(self) -> str:
        return self.atributos.get("class", "")

    def descendientes(self) -> Iterator[Nodo]:
        for hijo in self.hijos:
            if isinstance(hijo, Nodo):
                yield hijo
                yield from hijo.descendientes()

    def texto(self) -> str:
        """Texto de todos los descendientes, con los espacios colapsados."""
        partes: list[str] = []

        def recoger(n: Nodo) -> None:
            for h in n.hijos:
                if isinstance(h, str):
                    partes.append(h)
                elif h.etiqueta not in _IGNORADOS:
                    # Celdas, filas y bloques separan palabras aunque el HTML no tenga espacios
                    # entre etiquetas («<td>Logs</td><td>T1070.001</td>»).
                    separa = h.etiqueta in _BLOQUES or h.etiqueta in ("br", "td", "th", "tr")
                    if separa:
                        partes.append(" ")
                    recoger(h)
                    if separa:
                        partes.append(" ")
        recoger(self)
        return " ".join("".join(partes).split())


class _Constructor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.raiz = Nodo("#raiz", {})
        self.actual = self.raiz

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        nodo = Nodo(tag, {k: (v or "") for k, v in attrs}, padre=self.actual)
        self.actual.hijos.append(nodo)
        if tag not in _VACIOS:
            self.actual = nodo

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.actual.hijos.append(Nodo(tag, {k: (v or "") for k, v in attrs}, padre=self.actual))

    def handle_endtag(self, tag: str) -> None:
        nodo: Nodo | None = self.actual
        while nodo is not None and nodo.etiqueta != tag:
            nodo = nodo.padre
        if nodo is not None and nodo.padre is not None:  # etiqueta de cierre sin apertura: se ignora
            self.actual = nodo.padre

    def handle_data(self, data: str) -> None:
        self.actual.hijos.append(data)


def construir_arbol(html: str) -> Nodo:
    constructor = _Constructor()
    constructor.feed(html)
    constructor.close()
    return constructor.raiz


# --- Resultado -------------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class AvisoHtml:
    aviso: str | None  # AA26-293A
    titulo: str
    url_canonica: str | None
    publicado: str | None  # AAAA-MM-DD
    origen_publicado: str | None  # version_history | release_date | codigo_aviso
    revisado: str | None
    versiones: tuple[tuple[str, str], ...]  # (fecha, nota) de Version History
    texto: str  # texto limpio
    ids_tabla: tuple[str, ...]  # técnicas de las tablas de ATT&CK, sin repetir, en orden
    ids_marca: tuple[str, ...]  # técnicas marcadas en el texto
    ids_enlace: tuple[str, ...]  # técnicas solo en el destino de un enlace
    tacticas: tuple[str, ...]  # TA#### vistos (se quitan del texto; no son referencia de técnica)
    tablas_attack: int
    tablas_conservadas: int
    secciones: tuple[str, ...]
    versiones_attack: tuple[str, ...]  # versiones de ATT&CK enlazadas (v20…)
    enlaces_stix: tuple[str, ...]


@dataclass
class _Estado:
    partes: list[str] = field(default_factory=list)
    seccion: str = ""
    excluir: bool = False
    texto_versiones: list[str] = field(default_factory=list)
    ids_tabla: list[str] = field(default_factory=list)
    ids_enlace: list[str] = field(default_factory=list)
    tacticas: list[str] = field(default_factory=list)
    tablas_attack: int = 0
    tablas_conservadas: int = 0
    secciones: list[str] = field(default_factory=list)
    versiones_attack: set[str] = field(default_factory=set)
    campos: dict[str, str] = field(default_factory=dict)  # etiqueta del campo → datetime

    def emitir(self, texto: str) -> None:
        if self.excluir:
            if self.seccion == _VERSION_HISTORY:
                self.texto_versiones.append(texto)
            return
        self.partes.append(texto)


def _anadir(lista: list[str], valor: str) -> None:
    if valor not in lista:
        lista.append(valor)


def fecha_del_codigo(aviso: str) -> str:
    """`AA25-141A` → `2025-05-21`: CISA numera los AA por el día del año de publicación.

    Comprobado con fechas conocidas: AA26-293A (20-10-2026), AA26-097A (07-04-2026), AA25-022A
    (22-01-2025). Solo se usa si la página no da el día de publicación.
    """
    m = re.fullmatch(r"AA(\d{2})-(\d{3})[A-Z]", aviso.upper())
    if m is None:
        raise ValueError(f"código de aviso no válido: {aviso!r}")
    return (date(2000 + int(m.group(1)), 1, 1) + timedelta(days=int(m.group(2)) - 1)).isoformat()


def _fecha_iso(texto: str) -> str | None:
    """`2026-10-20T12:00:00Z` o `October 20, 2026` → `2026-10-20`."""
    if m := re.match(r"(\d{4}-\d{2}-\d{2})", texto.strip()):
        return m.group(1)
    if m := _PATRON_FECHA.search(texto):
        return datetime.strptime(f"{m.group(1)} {m.group(2)} {m.group(3)}", "%B %d %Y").date().isoformat()
    return None


def _es_tabla_attack(tabla: Nodo) -> bool:
    cabeceras = [c.texto().lower() for c in tabla.descendientes() if c.etiqueta == "th"]
    if any("technique" in c or "tactic" in c for c in cabeceras):
        return True
    celdas = [c.texto() for c in tabla.descendientes() if c.etiqueta == "td"]
    return "id" in cabeceras and any(_PATRON_TECNICA.match(c) for c in celdas)


def _enlace_attack(href: str, estado: _Estado) -> str | None:
    """Registra la versión enlazada y devuelve el identificador del destino (T…, TA… o T….NNN)."""
    m = _PATRON_ENLACE_ATTACK.search(href)
    if m is None:
        return None
    if m.group(1):
        estado.versiones_attack.add(m.group(1).lower())
    identificador = m.group(3).upper()
    return f"{identificador}.{m.group(4)}" if m.group(4) else identificador


def _tabla(tabla: Nodo, estado: _Estado) -> None:
    if _es_tabla_attack(tabla):
        estado.tablas_attack += 1
        texto = " ".join([tabla.texto()] + [d.atributos.get("href", "") for d in tabla.descendientes() if d.etiqueta == "a"])
        for m in PATRON_ID.finditer(texto):
            identificador = m.group(0)
            _anadir(estado.tacticas if identificador.startswith("TA") else estado.ids_tabla, identificador)
        for d in tabla.descendientes():
            if d.etiqueta == "a":
                _enlace_attack(d.atributos.get("href", ""), estado)
        return
    estado.tablas_conservadas += 1
    for d in tabla.descendientes():
        if d.etiqueta == "caption":
            estado.emitir("\n" + d.texto() + "\n")
        elif d.etiqueta == "tr":
            celdas = [c.texto() for c in d.hijos if isinstance(c, Nodo) and c.etiqueta in ("td", "th")]
            if any(celdas):
                estado.emitir(" | ".join(celdas) + "\n")
        elif d.etiqueta == "a":
            _enlace_attack(d.atributos.get("href", ""), estado)
    estado.emitir("\n")


def _campo(nodo: Nodo, estado: _Estado) -> None:
    """Campos de Drupal fuera del cuerpo (Release Date, Last Revised, Alert Code): solo metadatos."""
    etiqueta = next((d.texto() for d in nodo.descendientes() if "c-field__label" in d.clases()), "")
    tiempo = next((d.atributos.get("datetime", "") for d in nodo.descendientes() if d.etiqueta == "time"), "")
    contenido = next((d.texto() for d in nodo.descendientes() if "c-field__content" in d.clases()), "")
    if etiqueta:
        estado.campos[etiqueta.lower()] = tiempo or contenido


def _recorrer(nodo: Nodo, estado: _Estado) -> None:
    for hijo in nodo.hijos:
        if isinstance(hijo, str):
            estado.emitir(hijo)
            continue
        etiqueta = hijo.etiqueta
        if etiqueta in _IGNORADOS:
            continue
        clases = hijo.clases()
        if "c-page-title__" in clases:
            # Cabecera de la página (tipo de aviso y «Related topics»): fuera del texto (el título
            # ya se emitió), pero sus campos de fecha (Release Date, Last Revised) sí se leen.
            for campo in hijo.descendientes():
                if "c-field--name-field-" in campo.clases():
                    _campo(campo, estado)
            continue
        if "c-field--name-field-" in clases:
            _campo(hijo, estado)
            continue
        if re.fullmatch(r"h[1-6]", etiqueta):
            titulo = hijo.texto()
            nombre = titulo.lower().strip(" :")
            if etiqueta in ("h3", "h4", "h5", "h6") and (nombre == "tags" or nombre in SECCIONES_EXCLUIDAS):
                # Etiquetas de la página o bloque institucional como subtítulo (p. ej., «Disclaimer»
                # en h4 en AA26-113A): fuera del texto hasta el siguiente h2.
                estado.seccion, estado.excluir = nombre, True
                continue
            if etiqueta == "h2":
                estado.seccion = titulo.lower().strip(" :")
                estado.excluir = estado.seccion in SECCIONES_EXCLUIDAS
                if not estado.excluir:
                    estado.secciones.append(titulo)
            if etiqueta != "h1" or not estado.partes:  # el h1 solo como primera línea
                estado.emitir(f"\n\n{titulo}\n\n")
            continue
        if etiqueta == "table":
            if not estado.excluir:
                _tabla(hijo, estado)
            continue
        if etiqueta == "a":
            href = hijo.atributos.get("href", "")
            destino = _enlace_attack(href, estado)
            if destino and not estado.excluir and not PATRON_ID.search(hijo.texto()):
                # Enlace a una técnica con otro texto (p. ej., «Brute Force»): el destino también es
                # una marca (por su enlace); el texto se queda, el identificador no está en él.
                if not destino.startswith("TA"):
                    _anadir(estado.ids_enlace, destino)
        if etiqueta == "br":
            estado.emitir("\n")
            continue
        bloque = etiqueta in _BLOQUES or etiqueta == "tr"
        if bloque:
            estado.emitir("\n")
        _recorrer(hijo, estado)
        if bloque:
            estado.emitir("\n")


def limpiar_identificadores(texto: str) -> str:
    """Quita todo identificador T/TA, los corchetes que quedan vacíos y «(link is external)»."""
    salida = _LINK_EXTERNO.sub("", texto)
    salida = PATRON_ID.sub("", salida)
    salida = _CORCHETES_VACIOS.sub("", salida)
    salida = re.sub(r"[ \t ]+", " ", salida)
    salida = re.sub(r" +([,.;:)\]])", r"\1", salida)
    lineas = [linea.strip() for linea in salida.split("\n")]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lineas)).strip()


def identificadores_restantes(texto: str) -> list[str]:
    """Identificadores T/TA que quedan en un texto (debe ser una lista vacía)."""
    return [m.group(0) for m in PATRON_ID.finditer(texto)]


def analizar_html(html: str) -> AvisoHtml:
    """Analiza la página de un aviso AA. `ErrorFuente` si no tiene la estructura esperada."""
    raiz = construir_arbol(html)
    principal = next((n for n in raiz.descendientes() if n.etiqueta == "main"), None)
    if principal is None:
        raise ErrorFuente("La página no tiene <main>: ¿es la página de un aviso de CISA guardada como HTML?")
    titulo = next((n.texto() for n in principal.descendientes() if n.etiqueta == "h1"), "")
    if not titulo:
        raise ErrorFuente("La página no tiene título (h1)")

    estado = _Estado()
    estado.emitir(titulo + "\n\n")
    _recorrer(principal, estado)
    bruto = "".join(estado.partes)
    ids_marca: list[str] = []
    for m in PATRON_ID.finditer(_LINK_EXTERNO.sub("", bruto)):
        _anadir(estado.tacticas if m.group(0).startswith("TA") else ids_marca, m.group(0))
    texto = limpiar_identificadores(bruto)
    if restantes := identificadores_restantes(texto):
        raise ErrorFuente(f"Quedan identificadores de ATT&CK en el texto limpio: {restantes[:5]}")

    canonica = next((n.atributos.get("href") for n in raiz.descendientes()
                     if n.etiqueta == "link" and n.atributos.get("rel", "").lower() == "canonical"), None)
    alerta = estado.campos.get("alert code", "")
    m_aviso = _PATRON_AVISO.search(alerta) or _PATRON_AVISO.search(canonica or "")
    versiones = tuple((f, _nota_version(t)) for f, t in _versiones("".join(estado.texto_versiones)))
    aviso = m_aviso.group(1).upper() if m_aviso else None
    # Fecha de publicación (el año que cuenta es el de la publicación), por orden de preferencia:
    # entrada inicial de Version History, campo «Release Date» y, si la página no da el día (p. ej.,
    # «May 2025: Initial publication» en AA25-141A), el propio código del aviso, AAaa-ddd = día ddd.
    publicado, origen_publicado = None, None
    if versiones:
        publicado, origen_publicado = versiones[0][0], "version_history"
    elif fecha := _fecha_iso(estado.campos.get("release date", "")):
        publicado, origen_publicado = fecha, "release_date"
    elif aviso is not None:
        publicado, origen_publicado = fecha_del_codigo(aviso), "codigo_aviso"
    revisado = _fecha_iso(estado.campos.get("last revised", "")) or (versiones[-1][0] if len(versiones) > 1 else None)
    if revisado == publicado:
        revisado = None
    enlaces_stix = tuple(dict.fromkeys(
        n.atributos["href"] for n in raiz.descendientes()
        if n.etiqueta == "a" and re.search(r"stix[^/]*\.json$", n.atributos.get("href", ""), re.IGNORECASE)))
    return AvisoHtml(
        aviso=aviso,
        titulo=titulo,
        url_canonica=canonica,
        publicado=publicado,
        origen_publicado=origen_publicado,
        revisado=revisado,
        versiones=versiones,
        texto=texto,
        ids_tabla=tuple(estado.ids_tabla),
        ids_marca=tuple(ids_marca),
        ids_enlace=tuple(i for i in estado.ids_enlace if i not in ids_marca),
        tacticas=tuple(estado.tacticas),
        tablas_attack=estado.tablas_attack,
        tablas_conservadas=estado.tablas_conservadas,
        secciones=tuple(estado.secciones),
        versiones_attack=tuple(sorted(estado.versiones_attack)),
        enlaces_stix=enlaces_stix,
    )


def _versiones(texto: str) -> list[tuple[str, str]]:
    """Entradas de Version History: (fecha ISO, resto del texto hasta la fecha siguiente).

    Solo cuentan las fechas seguidas de «:» («October 20, 2026: Initial version.»), que es el
    formato de las entradas; así no se cuela una fecha del texto institucional que va detrás.
    """
    coincidencias = [m for m in _PATRON_FECHA.finditer(texto) if texto[m.end():m.end() + 3].lstrip().startswith(":")]
    salida: list[tuple[str, str]] = []
    for i, m in enumerate(coincidencias):
        fin = coincidencias[i + 1].start() if i + 1 < len(coincidencias) else len(texto)
        fecha = _fecha_iso(m.group(0))
        if fecha is not None:
            salida.append((fecha, texto[m.end():fin]))
    return salida


def _nota_version(texto: str) -> str:
    return " ".join(texto.strip(" :\n\t").split())[:200]
