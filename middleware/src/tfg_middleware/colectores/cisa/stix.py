"""Lectura del STIX 2 (JSON) de un aviso AA de CISA.

El JSON es un `bundle` con objetos `indicator` (patrones como `[ipv4-addr:value = '1.2.3.4']` o
`[file:hashes.'SHA-256' = 'ABC…']`), `attack-pattern`, `malware`, `vulnerability`, `report`…
(AA26-293A: 19 indicadores y 23 técnicas). Uso:
- **Referencia de IoC** = valores de los indicadores que aparecen en el texto normalizado del aviso
  (`texto.presente`, tras el *refang*); los demás se cuentan, pero no son referencia.
- Los `attack-pattern` se guardan (identificador y nombre), pero **no son referencia** de técnicas.

Solo se interpretan comparaciones de igualdad `objeto:propiedad = 'valor'` (unidas o no por OR o
AND); cualquier otra expresión se cuenta como patrón no admitido.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from tfg_middleware.colectores.errores import ErrorFuente

_COMPARACION = re.compile(r"([a-z0-9-]+):([A-Za-z0-9_.'\-]+)\s*=\s*'((?:[^'\\]|\\.)*)'")
_ID_TECNICA = re.compile(r"\[?(T\d{4}(?:\.\d{3})?)\]?")
# Tipos de observable que tienen sentido como IoC del texto, con la propiedad que lleva el valor.
_SCO = {"ipv4-addr": "value", "ipv6-addr": "value", "domain-name": "value", "url": "value", "email-addr": "value"}


@dataclass(frozen=True, slots=True)
class IndicadorStix:
    tipo: str  # ipv4-addr, domain-name, url, file:hashes.SHA-256…
    valor: str
    origen: str  # indicator (patrón) u observable (SCO suelto)


@dataclass(frozen=True, slots=True)
class AvisoStix:
    indicadores: tuple[IndicadorStix, ...]  # sin repetir
    patrones_no_admitidos: int
    tecnicas: tuple[tuple[str, str], ...]  # (identificador, nombre) de los attack-pattern
    tipos_objeto: Mapping[str, int]


def _sin_comillas(propiedad: str) -> str:
    return propiedad.replace("'", "")


def analizar_stix(datos: bytes) -> AvisoStix:
    """Lee el bundle. `ErrorFuente` si no es JSON o no es un bundle de STIX."""
    try:
        paquete = json.loads(datos)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ErrorFuente(f"El STIX no es JSON: {error}") from None
    if not isinstance(paquete, dict) or paquete.get("type") != "bundle" or not isinstance(paquete.get("objects"), list):
        raise ErrorFuente("El STIX no es un bundle con objects")

    indicadores: dict[tuple[str, str], IndicadorStix] = {}
    no_admitidos = 0
    tecnicas: dict[str, str] = {}
    tipos: dict[str, int] = {}
    for objeto in paquete["objects"]:
        if not isinstance(objeto, dict):
            continue
        tipo = str(objeto.get("type"))
        tipos[tipo] = tipos.get(tipo, 0) + 1
        if tipo == "indicator":
            patron = objeto.get("pattern")
            comparaciones = _COMPARACION.findall(patron) if isinstance(patron, str) else []
            if objeto.get("pattern_type", "stix") != "stix" or not comparaciones:
                no_admitidos += 1
                continue
            for tipo_sco, propiedad, valor in comparaciones:
                clave = tipo_sco if propiedad == "value" else f"{tipo_sco}:{_sin_comillas(propiedad)}"
                valor = valor.replace("\\'", "'").replace("\\\\", "\\").strip()
                if valor:
                    indicadores.setdefault((clave, valor.casefold()), IndicadorStix(clave, valor, "indicator"))
        elif tipo in _SCO and isinstance(objeto.get(_SCO[tipo]), str):
            valor = objeto[_SCO[tipo]].strip()
            indicadores.setdefault((tipo, valor.casefold()), IndicadorStix(tipo, valor, "observable"))
        elif tipo == "file" and isinstance(objeto.get("hashes"), dict):
            for algoritmo, valor in objeto["hashes"].items():
                if isinstance(valor, str) and valor.strip():
                    clave = f"file:hashes.{algoritmo}"
                    indicadores.setdefault((clave, valor.strip().casefold()), IndicadorStix(clave, valor.strip(), "observable"))
        elif tipo == "attack-pattern":
            identificador = _id_tecnica(objeto)
            if identificador is not None:
                tecnicas.setdefault(identificador, str(objeto.get("name", "")))
    return AvisoStix(tuple(indicadores.values()), no_admitidos, tuple(sorted(tecnicas.items())),
                     dict(sorted(tipos.items())))


def _id_tecnica(objeto: Mapping[str, Any]) -> str | None:
    """Identificador de MITRE del attack-pattern: de external_references o, si no, del nombre («… [T1486] (ENT)»)."""
    for referencia in objeto.get("external_references") or []:
        if isinstance(referencia, dict) and str(referencia.get("source_name", "")).startswith("mitre"):
            externo = referencia.get("external_id")
            if isinstance(externo, str) and _ID_TECNICA.fullmatch(externo.strip()):
                return externo.strip()
    nombre = objeto.get("name")
    if isinstance(nombre, str) and (m := re.search(r"\[(T\d{4}(?:\.\d{3})?)\]", nombre)):
        return m.group(1)
    return None
