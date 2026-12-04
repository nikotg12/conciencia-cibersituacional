"""Procesado de los avisos AA de CISA descargados a mano.

Entrada: una carpeta `<TFG_ENTRADA_CISA>/<sello>/` con `avisos.csv` y los ficheros que lista.
Salida, en `<raíz>/cisa/AAAA/MM/DD/cisa-<sello>` y por este orden:
1. `.avisos.csv` y, por aviso, `.<AVISO>.html` y `.<AVISO>.stix.json`: copias de la entrada (brutos);
2. `.textos.jsonl`: un texto limpio por aviso incluido, con `origen = "cisa"`;
3. `.referencias.jsonl`: referencia de técnicas y de IoC de cada aviso incluido;
4. `.descartes.jsonl`: avisos excluidos, con su motivo (p. ej., `sin_tabla_attack`);
5. `.meta.json`: entrada, ficheros con SHA256 y recuentos.

Reglas:
- **Periodo:** solo avisos publicados desde 2025 (año de la **fecha de publicación**); un aviso sin
  tabla de ATT&CK se excluye y se registra.
- **Texto limpio:** el texto no tiene tablas de ATT&CK ni identificadores T/TA (se comprueba); las tablas
  de IoC se quedan. Referencia de técnicas = unión de tablas, marcas y enlaces, con el origen de
  cada una y el número de discrepancias, traducida al catálogo 19.2. Se miden los tokens.
- **Referencia de IoC:** indicadores del STIX presentes en el texto normalizado (*refang*).
  Los `attack-pattern` del STIX se guardan, pero no son referencia.

**Tokens:** sin el tokenizador de cada modelo (solo biblioteca estándar) se da una **estimación**
de 4 caracteres por token; la cifra exacta de cada modelo se mide al usarlo (`prompt_eval_count`
de Ollama).
"""

from __future__ import annotations

import json
import logging
import math
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tfg_middleware.catalogo import Catalogo, traducir
from tfg_middleware.colectores.almacen import Almacen, FicheroGuardado
from tfg_middleware.colectores.cisa.entrada import NOMBRE_CSV, FilaEntrada, agrupar, leer_csv, verificar_ficheros
from tfg_middleware.colectores.cisa.html import AvisoHtml, analizar_html, identificadores_restantes
from tfg_middleware.colectores.cisa.stix import AvisoStix, analizar_stix
from tfg_middleware.colectores.errores import ErrorFuente
from tfg_middleware.texto import normalizar, presente

registro = logging.getLogger(__name__)

FUENTE = "cisa"
ORIGEN_TEXTO = "cisa"
ANO_MINIMO = 2025  # AA de 2025 y 2026 (y los nuevos hasta el fin de la ventana)
CARACTERES_POR_TOKEN = 4
VERSION_COLECTOR = "0.1.0"
TERMINOS = ("Avisos de CISA, TLP:CLEAR; obras del Gobierno de EE. UU. (17 U.S.C. § 105), salvo partes "
            "de agencias asociadas. Descarga manual; el SOC no descarga avisos")

MOTIVO_PERIODO = "fuera_de_periodo"
MOTIVO_SIN_TABLA = "sin_tabla_attack"
MOTIVO_HTML = "html_no_valido"
MOTIVO_STIX = "stix_no_valido"
MOTIVO_AVISO = "aviso_no_coincide"


@dataclass(frozen=True, slots=True)
class ResultadoCisa:
    brutos: tuple[FicheroGuardado, ...]
    textos: FicheroGuardado
    referencias: FicheroGuardado
    descartes: FicheroGuardado
    meta: FicheroGuardado
    resumen: Mapping[str, Any]


def tokens_estimados(texto: str) -> int:
    return math.ceil(len(texto) / CARACTERES_POR_TOKEN)


def referencia_tecnicas(html: AvisoHtml, catalogo: Catalogo) -> dict[str, Any]:
    """Unión de tablas, marcas y enlaces, con origen, discrepancias y traducción a la 19.2."""
    origenes: dict[str, list[str]] = {}
    for nombre, ids in (("tabla", html.ids_tabla), ("marca", html.ids_marca), ("enlace", html.ids_enlace)):
        for identificador in ids:
            origenes.setdefault(identificador, []).append(nombre)
    tecnicas: list[dict[str, Any]] = []
    sin_traduccion: list[str] = []
    for identificador, origen in origenes.items():
        t = traducir(catalogo, identificador)
        fila: dict[str, Any] = {"id_origen": identificador, "origen": origen, "tecnica": t.tecnica,
                                "estado": str(t.estado)}
        if t.tecnica is None:
            fila["motivo"] = t.motivo
            sin_traduccion.append(identificador)
            registro.warning("Técnica sin traducción en el aviso %s: %s (%s, %s)", html.aviso, identificador,
                             t.estado, t.motivo)
        tecnicas.append(fila)
    en_tabla = set(html.ids_tabla)
    en_texto = set(html.ids_marca) | set(html.ids_enlace)
    return {
        "tecnicas": tecnicas,
        "referencia": sorted({f["tecnica"] for f in tecnicas if f["tecnica"]}),
        "sin_traduccion": sin_traduccion,
        "discrepancias": {"solo_tabla": len(en_tabla - en_texto), "solo_texto": len(en_texto - en_tabla),
                          "total": len(en_tabla ^ en_texto)},
        "tacticas_marcadas": list(html.tacticas),
        "version_attack": catalogo.version,
        "versiones_attack_enlazadas": list(html.versiones_attack),
    }


def referencia_iocs(texto: str, stix: AvisoStix | None) -> dict[str, Any]:
    """Indicadores del STIX presentes en el texto normalizado."""
    if stix is None:
        return {"stix": False, "indicadores_stix": 0, "presentes": [], "ausentes": 0}
    normalizado = normalizar(texto)
    presentes = [{"tipo": i.tipo, "valor": i.valor} for i in stix.indicadores if presente(i.valor, normalizado)]
    return {
        "stix": True,
        "indicadores_stix": len(stix.indicadores),
        "presentes": presentes,
        "ausentes": len(stix.indicadores) - len(presentes),
        "patrones_no_admitidos": stix.patrones_no_admitidos,
        "por_tipo_presentes": dict(sorted(Counter(p["tipo"] for p in presentes).items())),
    }


def procesar(*, carpeta: Path, almacen: Almacen, catalogo: Catalogo, ahora: datetime | None = None) -> ResultadoCisa:
    """Procesa la carpeta de entrada y guarda los ficheros en el almacén."""
    inicio = ahora or datetime.now(UTC)
    texto_csv = (carpeta / NOMBRE_CSV).read_text(encoding="utf-8")
    filas = leer_csv(texto_csv)
    sobrantes = verificar_ficheros(filas, carpeta)  # antes de escribir nada
    for nombre in sobrantes:
        registro.warning("%s está en la carpeta pero no en %s: no se usa", nombre, NOMBRE_CSV)

    base = f"{Almacen.carpeta_del_dia(FUENTE, inicio)}/{FUENTE}-{Almacen.sello(inicio)}"
    marca = _iso(inicio)
    brutos = [almacen.guardar_bytes(f"{base}.avisos.csv", texto_csv.encode("utf-8"))]
    textos: list[dict[str, Any]] = []
    referencias: list[dict[str, Any]] = []
    descartes: list[dict[str, Any]] = []
    por_aviso: list[dict[str, Any]] = []

    for aviso, grupo in agrupar(filas).items():
        fila_html = grupo["html"]
        fila_stix = grupo.get("stix")
        bruto_html = almacen.guardar_bytes(f"{base}.{aviso}.html", (carpeta / fila_html.fichero).read_bytes())
        brutos.append(bruto_html)
        bruto_stix = None
        if fila_stix is not None:
            bruto_stix = almacen.guardar_bytes(f"{base}.{aviso}.stix.json", (carpeta / fila_stix.fichero).read_bytes())
            brutos.append(bruto_stix)
        refs_brutos = {"html": _ref(bruto_html), **({"stix": _ref(bruto_stix)} if bruto_stix else {})}

        def descartar(motivo: str, detalle: str) -> None:
            descartes.append({"@timestamp": marca, "origen": ORIGEN_TEXTO, "aviso": aviso,
                              "motivo_descarte": motivo, "detalle_descarte": detalle[:300],
                              "publicado": fila_html.publicado, "Enriquecimiento": {"fuente": FUENTE, "bruto": refs_brutos}})
            por_aviso.append({"aviso": aviso, "incluido": False, "motivo": motivo})
            registro.warning("Aviso %s excluido: %s (%s)", aviso, motivo, detalle[:120])

        try:
            html = analizar_html(bruto_html.ruta.read_text(encoding="utf-8", errors="replace"))
        except ErrorFuente as error:
            descartar(MOTIVO_HTML, str(error))
            continue
        if html.aviso not in (None, aviso):
            descartar(MOTIVO_AVISO, f"la página es del aviso {html.aviso}")
            continue
        if int(fila_html.publicado[:4]) < ANO_MINIMO:
            descartar(MOTIVO_PERIODO, f"publicado el {fila_html.publicado} (desde {ANO_MINIMO})")
            continue
        if html.tablas_attack == 0:
            descartar(MOTIVO_SIN_TABLA, "el aviso no tiene tabla de ATT&CK")
            continue
        stix: AvisoStix | None = None
        if bruto_stix is not None:
            try:
                stix = analizar_stix(bruto_stix.ruta.read_bytes())
            except ErrorFuente as error:
                descartar(MOTIVO_STIX, str(error))
                continue
        assert not identificadores_restantes(html.texto)  # analizar_html ya lo garantiza

        textos.append(_documento_texto(aviso, html, fila_html, marca, refs_brutos))
        ref_tec = referencia_tecnicas(html, catalogo)
        ref_ioc = referencia_iocs(html.texto, stix)
        referencias.append({
            "@timestamp": marca, "origen": ORIGEN_TEXTO, "aviso": aviso, "texto_id": f"{FUENTE}:{aviso}",
            "publicado": fila_html.publicado, "tecnicas": ref_tec, "iocs": ref_ioc,
            "stix_attack_pattern": [{"id": i, "nombre": n} for i, n in stix.tecnicas] if stix else [],
            "stix_tipos_objeto": dict(stix.tipos_objeto) if stix else {},
            "Enriquecimiento": {"fuente": FUENTE, "bruto": refs_brutos},
        })
        por_aviso.append({
            "aviso": aviso, "incluido": True, "publicado": fila_html.publicado, "revisado": fila_html.revisado,
            "origen_publicado": html.origen_publicado,
            "discrepancia_fechas": (html.publicado, html.revisado) != (fila_html.publicado, fila_html.revisado),
            "caracteres": len(html.texto), "tokens_estimados": tokens_estimados(html.texto),
            "tablas_attack": html.tablas_attack, "tecnicas_referencia": len(ref_tec["referencia"]),
            "sin_traduccion": ref_tec["sin_traduccion"], "discrepancias": ref_tec["discrepancias"]["total"],
            "stix": stix is not None, "iocs_presentes": len(ref_ioc["presentes"]), "iocs_stix": ref_ioc["indicadores_stix"],
        })

    fichero_tex = almacen.guardar_jsonl(f"{base}.textos.jsonl", textos)
    fichero_ref = almacen.guardar_jsonl(f"{base}.referencias.jsonl", referencias)
    fichero_desc = almacen.guardar_jsonl(f"{base}.descartes.jsonl", descartes)
    resumen = _resumen(por_aviso, textos, referencias)
    meta = {
        "fuente": FUENTE,
        "colector": {"modulo": __name__, "version": VERSION_COLECTOR},
        "inicio": _iso(inicio),
        "entrada": {"carpeta": str(carpeta), "csv_sha256": brutos[0].sha256, "filas": len(filas),
                    "ficheros_no_listados": sobrantes},
        "catalogo": {"version": catalogo.version, "sha256": catalogo.sha256},
        "reglas": {"ano_minimo": ANO_MINIMO, "caracteres_por_token": CARACTERES_POR_TOKEN},
        "brutos": [_ref(b) for b in brutos],
        "salida": {n: {"fichero": f.ruta_relativa, "sha256": f.sha256, "documentos": k}
                   for n, f, k in (("textos", fichero_tex, len(textos)), ("referencias", fichero_ref, len(referencias)),
                                   ("descartes", fichero_desc, len(descartes)))},
        "avisos": por_aviso,
        "resumen": resumen,
        "terminos": TERMINOS,
    }
    fichero_meta = almacen.guardar_json(f"{base}.meta.json", meta)
    registro.info("CISA: %d avisos → %d textos, %d excluidos; %s", len(por_aviso), len(textos), len(descartes),
                  json.dumps(resumen["motivos_descarte"], sort_keys=True))
    return ResultadoCisa(tuple(brutos), fichero_tex, fichero_ref, fichero_desc, fichero_meta, resumen)


def _documento_texto(aviso: str, html: AvisoHtml, fila: FilaEntrada, marca: str,
                     refs_brutos: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "@timestamp": marca,
        "origen": ORIGEN_TEXTO,
        "texto": {
            "id": f"{FUENTE}:{aviso}",
            "titulo": html.titulo,
            "contenido": html.texto,
            "caracteres": len(html.texto),
            "palabras": len(html.texto.split()),
            "tokens_estimados": tokens_estimados(html.texto),
        },
        "cisa": {
            "aviso": aviso,
            "url": fila.url,
            "publicado": fila.publicado,
            "ano_publicacion": int(fila.publicado[:4]),
            "origen_publicado": html.origen_publicado,
            "revisado": fila.revisado,
            "descargado": fila.descargado,
            "secciones": list(html.secciones),
            "tablas_conservadas": html.tablas_conservadas,
            "tablas_attack_quitadas": html.tablas_attack,
        },
        "Enriquecimiento": {"fuente": FUENTE, "bruto": dict(refs_brutos)},
    }


def _resumen(por_aviso: list[dict[str, Any]], textos: list[dict[str, Any]],
             referencias: list[dict[str, Any]]) -> dict[str, Any]:
    incluidos = [a for a in por_aviso if a["incluido"]]
    tokens = sorted(a["tokens_estimados"] for a in incluidos)
    return {
        "avisos": len(por_aviso),
        "incluidos": len(incluidos),
        "excluidos": len(por_aviso) - len(incluidos),
        "motivos_descarte": dict(sorted(Counter(a["motivo"] for a in por_aviso if not a["incluido"]).items())),
        "por_ano": dict(sorted(Counter(str(a["publicado"])[:4] for a in incluidos).items())),
        "tokens_estimados": {"total": sum(tokens), "min": tokens[0] if tokens else 0,
                             "max": tokens[-1] if tokens else 0,
                             "mediana": tokens[len(tokens) // 2] if tokens else 0},
        "tecnicas_referencia": sum(a["tecnicas_referencia"] for a in incluidos),
        "tecnicas_sin_traduccion": dict(sorted(Counter(i for a in incluidos for i in a["sin_traduccion"]).items())),
        "avisos_con_discrepancias": sum(a["discrepancias"] > 0 for a in incluidos),
        "avisos_con_stix": sum(a["stix"] for a in incluidos),
        "iocs_presentes": sum(a["iocs_presentes"] for a in incluidos),
        "iocs_stix": sum(a["iocs_stix"] for a in incluidos),
        "avisos_con_discrepancia_de_fechas": sum(a["discrepancia_fechas"] for a in incluidos),
        "textos": len(textos),
        "referencias": len(referencias),
    }


def _ref(fichero: FicheroGuardado) -> dict[str, str]:
    return {"fichero": fichero.ruta_relativa, "sha256": fichero.sha256}


def _iso(instante: datetime) -> str:
    return instante.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
