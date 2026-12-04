"""Tabla de feeds: caracterización de los indicadores recogidos.

Por feed (y por tipo de indicador), sobre los mismos documentos que se cargan en
`tfg-indicadores` (deduplicados con su `_id` determinista):

- **indicadores:** número de documentos;
- **valores distintos:** observables distintos (IP, dominio, URL o hash, normalizados como en
  la correlación: minúsculas, salvo la URL, que se compara tal cual);
- **en común:** valores distintos que aparecen también en el otro feed (solapamiento
  ThreatFox–OTX) y su % sobre los valores distintos del feed;
- **con país:** indicadores con `threat.indicator.geo.country_iso_code` (solo pueden tenerlo las
  IP y las URL con una IP como anfitrión) y su % sobre todos los indicadores del feed;
- **con técnica:** indicadores con al menos una `threat.technique.id` y su %.

La fila `total` suma los indicadores; sus valores distintos son la unión, y «en común» los que
están en más de un feed.
"""

from __future__ import annotations

import csv
import io
import ipaddress
from collections.abc import Iterable
from dataclasses import astuple, dataclass, field, fields
from typing import Any

from tfg_middleware.carga.identificadores import id_indicador

# Tipo de ECS (threat.indicator.type) → tipo de observable de la correlación.
TIPOS = {"ipv4-addr": "ip", "ipv6-addr": "ip", "domain-name": "dominio", "url": "url", "file": "hash"}
ORDEN_TIPOS = ["todos", "ip", "dominio", "url", "hash"]
# Si un indicador trajera varios hashes, se usa el más fuerte (en los datos solo hay uno).
ORDEN_HASH = ["sha256", "sha1", "md5"]
TOTAL = "total"


@dataclass(frozen=True)
class Fila:
    feed: str
    tipo: str
    indicadores: int
    valores_distintos: int
    en_comun: int
    pct_en_comun: float
    con_pais: int
    pct_con_pais: float
    con_tecnica: int
    pct_con_tecnica: float


def valor_indicador(doc: dict[str, Any]) -> tuple[str, str] | None:
    """(tipo, valor normalizado) del observable del indicador, o None si no tiene."""
    indicador = (doc.get("threat") or {}).get("indicator") or {}
    tipo = TIPOS.get(indicador.get("type"))
    url = indicador.get("url") or {}
    valor: Any = None
    if tipo == "ip":
        valor = indicador.get("ip")
    elif tipo == "dominio":
        valor = url.get("domain")
    elif tipo == "url":
        valor = url.get("original")
    elif tipo == "hash":
        hashes = (indicador.get("file") or {}).get("hash") or {}
        valor = next((hashes[a] for a in ORDEN_HASH if hashes.get(a)), None)
    if not isinstance(valor, str) or not valor.strip():
        return None
    valor = valor.strip()
    if tipo == "ip":
        try:
            valor = ipaddress.ip_address(valor).compressed  # forma canónica (IPv6 en minúsculas)
        except ValueError:
            return None
    elif tipo == "dominio":
        valor = valor.lower().rstrip(".")
    elif tipo == "hash":
        valor = valor.lower()
    return tipo, valor  # type: ignore[return-value]


def _tiene_pais(doc: dict[str, Any]) -> bool:
    geo = ((doc.get("threat") or {}).get("indicator") or {}).get("geo") or {}
    return bool(geo.get("country_iso_code"))


def _tiene_tecnica(doc: dict[str, Any]) -> bool:
    identificadores = ((doc.get("threat") or {}).get("technique") or {}).get("id")
    if isinstance(identificadores, str):
        return bool(identificadores)
    return bool(identificadores) and any(identificadores)


def _pct(parte: int, total: int) -> float:
    return round(100.0 * parte / total, 1) if total else 0.0


@dataclass
class _Grupo:
    """Acumulador de un feed y un tipo."""

    indicadores: int = 0
    con_pais: int = 0
    con_tecnica: int = 0
    valores: set[tuple[str, str]] = field(default_factory=set)


def calcular_tabla(documentos: Iterable[dict[str, Any]]) -> list[Fila]:
    """Calcula las filas de la tabla: por feed y tipo, y la fila `total`."""
    vistos: set[str] = set()
    grupos: dict[tuple[str, str], _Grupo] = {}
    for doc in documentos:
        identificador = id_indicador(doc)
        if identificador in vistos:  # mismo documento que en el índice: cuenta una vez
            continue
        vistos.add(identificador)
        feed = str(doc["Enriquecimiento"]["fuente"])
        valor = valor_indicador(doc)
        tipo_doc = valor[0] if valor else TIPOS.get(((doc.get("threat") or {}).get("indicator") or {}).get("type"), "otro")
        for tipo in ("todos", tipo_doc):
            grupo = grupos.setdefault((feed, tipo), _Grupo())
            grupo.indicadores += 1
            grupo.con_pais += _tiene_pais(doc)
            grupo.con_tecnica += _tiene_tecnica(doc)
            if valor:
                grupo.valores.add(valor)

    feeds = sorted({f for f, _ in grupos}, key=lambda f: (f != "threatfox", f))  # ThreatFox primero
    tipos = ORDEN_TIPOS + sorted({t for _, t in grupos} - set(ORDEN_TIPOS))
    filas: list[Fila] = []
    for feed in [*feeds, TOTAL]:
        for tipo in tipos:
            if feed == TOTAL:
                partes = [grupos[(f, tipo)] for f in feeds if (f, tipo) in grupos]
                if not partes:
                    continue
                conjuntos = [g.valores for g in partes]
                valores: set[tuple[str, str]] = set().union(*conjuntos)
                comunes = {v for v in valores if sum(v in c for c in conjuntos) > 1}
                indicadores = sum(g.indicadores for g in partes)
                con_pais = sum(g.con_pais for g in partes)
                con_tecnica = sum(g.con_tecnica for g in partes)
            else:
                grupo = grupos.get((feed, tipo))
                if grupo is None:
                    continue
                valores = grupo.valores
                otros: set[tuple[str, str]] = set().union(
                    *(grupos[(f, tipo)].valores for f in feeds if f != feed and (f, tipo) in grupos))
                comunes = valores & otros
                indicadores, con_pais, con_tecnica = grupo.indicadores, grupo.con_pais, grupo.con_tecnica
            filas.append(Fila(feed, tipo, indicadores, len(valores), len(comunes), _pct(len(comunes), len(valores)),
                              con_pais, _pct(con_pais, indicadores), con_tecnica, _pct(con_tecnica, indicadores)))
    return filas


def tabla_csv(filas: list[Fila]) -> str:
    """CSV con cabecera (separador «,», decimales con punto)."""
    salida = io.StringIO()
    escritor = csv.writer(salida, lineterminator="\n")
    escritor.writerow([f.name for f in fields(Fila)])
    for fila in filas:
        escritor.writerow(astuple(fila))
    return salida.getvalue()


def _n(valor: int) -> str:
    """Entero con espacio fino de miles (como en la memoria)."""
    return f"{valor:,}".replace(",", " ")


def _p(valor: float) -> str:
    return f"{valor:.1f}".replace(".", ",") + " %"


NOMBRES = {"threatfox": "ThreatFox", "otx": "OTX", TOTAL: "Total"}


def tabla_markdown(filas: list[Fila]) -> str:
    """Tabla en Markdown, con números en formato español."""
    lineas = ["| Feed | Tipo | Indicadores | Valores distintos | En común con el otro feed | Con país | Con técnica |",
              "|---|---|--:|--:|--:|--:|--:|"]
    for f in filas:
        lineas.append(
            f"| {NOMBRES.get(f.feed, f.feed)} | {f.tipo} | {_n(f.indicadores)} | {_n(f.valores_distintos)} | "
            f"{_n(f.en_comun)} ({_p(f.pct_en_comun)}) | {_n(f.con_pais)} ({_p(f.pct_con_pais)}) | "
            f"{_n(f.con_tecnica)} ({_p(f.pct_con_tecnica)}) |")
    return "\n".join(lineas) + "\n"
