"""Ventana retrospectiva de la instantánea y filtros de cada feed.

La ventana es `[fin − N días, fin]`, cerrada por los dos extremos, con `fin` = momento en que
empieza la instantánea (UTC). El criterio es la **marca temporal del feed**, no la hora de
recogida:
- **ThreatFox:** `first_seen_utc` de cada registro de la exportación completa;
- **OTX:** `created` de cada **indicador**. Los pulsos se piden con `modified_since = fin − N días`
  (así llegan todos los que han cambiado en la ventana), pero un pulso creado antes y modificado
  después trae indicadores antiguos: esos se quitan aquí. Un pulso se queda si conserva algún
  indicador; uno que ya venía sin indicadores, solo si el propio pulso se creó en la ventana.

Un registro con la fecha ausente o mal formada **no se filtra**: pasa a la normalización, que lo
descarta con `fecha_no_valida` y queda en el JSONL de descartes (así no se pierde en silencio).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from tfg_middleware.colectores.otx.normalizacion import Bruto, fecha_otx
from tfg_middleware.colectores.threatfox.exportacion import Exportacion, adaptar
from tfg_middleware.colectores.threatfox.normalizacion import fecha_threatfox

DIAS_MINIMO, DIAS_MAXIMO = 1, 30  # OTX no admite más de 30 en el colector


def _iso(instante: datetime) -> str:
    return instante.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class Ventana:
    inicio: datetime
    fin: datetime

    @classmethod
    def hacia_atras(cls, fin: datetime, dias: int) -> Ventana:
        if not isinstance(dias, int) or isinstance(dias, bool) or not DIAS_MINIMO <= dias <= DIAS_MAXIMO:
            raise ValueError(f"dias debe ser un entero de {DIAS_MINIMO} a {DIAS_MAXIMO}: {dias!r}")
        if fin.utcoffset() != timedelta(0):
            raise ValueError("fin debe ser UTC")
        return cls(fin - timedelta(days=dias), fin)

    def posicion(self, instante: datetime) -> str:
        """`dentro`, `antes` o `despues` de la ventana."""
        if instante < self.inicio:
            return "antes"
        if instante > self.fin:
            return "despues"
        return "dentro"

    def como_dict(self) -> dict[str, Any]:
        return {"inicio": _iso(self.inicio), "fin": _iso(self.fin),
                "dias": (self.fin - self.inicio) / timedelta(days=1)}


def _instante(iso: str) -> datetime:
    return datetime.fromisoformat(iso)


# --- ThreatFox -------------------------------------------------------------------------------

@dataclass(slots=True)
class FiltroThreatFox:
    elementos: list[dict[str, Any]] = field(default_factory=list)  # forma de get_iocs, para normalizar
    posiciones: Counter[str] = field(default_factory=Counter)  # dentro / antes / despues / sin_fecha
    primera_min: datetime | None = None  # first_seen más antiguo de toda la exportación
    primera_max: datetime | None = None

    def como_dict(self) -> dict[str, Any]:
        return {"registros": dict(sorted(self.posiciones.items())),
                "first_seen_min": _iso(self.primera_min) if self.primera_min else None,
                "first_seen_max": _iso(self.primera_max) if self.primera_max else None}


def filtrar_threatfox(exportacion: Exportacion, ventana: Ventana) -> FiltroThreatFox:
    """Registros de la exportación con `first_seen` en la ventana (y los que no tienen fecha válida)."""
    filtro = FiltroThreatFox()
    for ioc_id, lista in exportacion.registros.items():
        for registro_exp in lista:
            elemento = adaptar(ioc_id, registro_exp)
            try:
                iso = fecha_threatfox(elemento["first_seen"])
            except ValueError:
                iso = None
            if iso is None:
                filtro.posiciones["sin_fecha"] += 1
                filtro.elementos.append(elemento)
                continue
            instante = _instante(iso)
            filtro.primera_min = instante if filtro.primera_min is None else min(filtro.primera_min, instante)
            filtro.primera_max = instante if filtro.primera_max is None else max(filtro.primera_max, instante)
            posicion = ventana.posicion(instante)
            filtro.posiciones[posicion] += 1
            if posicion == "dentro":
                filtro.elementos.append(elemento)
    return filtro


# --- OTX -------------------------------------------------------------------------------------

@dataclass(slots=True)
class FiltroOtx:
    pulsos: list[tuple[Mapping[str, Any], Bruto]] = field(default_factory=list)
    pulsos_recibidos: int = 0
    pulsos_conservados: int = 0
    pulsos_sin_indicadores_en_ventana: int = 0
    pulsos_creados_antes: int = 0  # conservados, aunque el pulso se creó antes de la ventana
    indicadores: Counter[str] = field(default_factory=Counter)  # dentro / antes / despues / sin_fecha

    def como_dict(self) -> dict[str, Any]:
        return {"pulsos": {"recibidos": self.pulsos_recibidos, "conservados": self.pulsos_conservados,
                           "sin_indicadores_en_ventana": self.pulsos_sin_indicadores_en_ventana,
                           "creados_antes_de_la_ventana": self.pulsos_creados_antes},
                "indicadores": dict(sorted(self.indicadores.items()))}


def _posicion_otx(valor: object, ventana: Ventana) -> str:
    try:
        iso = fecha_otx(valor)
    except ValueError:
        return "sin_fecha"
    return "sin_fecha" if iso is None else ventana.posicion(_instante(iso))


def filtrar_otx(pulsos: Sequence[tuple[Mapping[str, Any], Bruto]], ventana: Ventana) -> FiltroOtx:
    """Pulsos con sus indicadores ya filtrados por `created` (ver el docstring del módulo)."""
    filtro = FiltroOtx()
    for registro_pulso, bruto in pulsos:
        filtro.pulsos_recibidos += 1
        indicadores = registro_pulso.get("indicators")
        if not isinstance(indicadores, list):
            filtro.pulsos.append((registro_pulso, bruto))  # la normalización lo descarta (pulso_no_valido)
            filtro.pulsos_conservados += 1
            continue
        conservados: list[Any] = []
        for indicador in indicadores:
            posicion = _posicion_otx(indicador.get("created"), ventana) if isinstance(indicador, Mapping) else "sin_fecha"
            filtro.indicadores[posicion] += 1
            if posicion in ("dentro", "sin_fecha"):
                conservados.append(indicador)
        posicion_pulso = _posicion_otx(registro_pulso.get("created"), ventana)
        if not conservados and (indicadores or posicion_pulso != "dentro"):
            filtro.pulsos_sin_indicadores_en_ventana += 1
            continue
        if posicion_pulso == "antes":
            filtro.pulsos_creados_antes += 1
        filtro.pulsos.append(({**registro_pulso, "indicators": conservados}, bruto))
        filtro.pulsos_conservados += 1
    return filtro


# --- Recuentos sobre los documentos normalizados ---------------------------------------------

def valor_indicador(documento: Mapping[str, Any]) -> tuple[str, str]:
    """(tipo ECS, valor) de un documento normalizado: la clave para contar valores distintos."""
    indicador = documento["threat"]["indicator"]
    tipo = indicador["type"]
    if tipo in ("ipv4-addr", "ipv6-addr"):
        valor = indicador["ip"] + (f":{indicador['port']}" if "port" in indicador else "")
    elif tipo == "domain-name":
        valor = indicador["url"]["domain"]
    elif tipo == "url":
        valor = indicador["url"]["original"]
    else:  # file
        algoritmo, resumen = next(iter(indicador["file"]["hash"].items()))
        valor = f"{algoritmo}:{resumen}"
    return tipo, valor


def resumen_valores(documentos: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Documentos y valores distintos por tipo ECS, y documentos por día de `first_seen` (UTC)."""
    por_tipo: Counter[str] = Counter()
    distintos: dict[str, set[str]] = {}
    por_dia: Counter[str] = Counter()
    for documento in documentos:
        tipo, valor = valor_indicador(documento)
        por_tipo[tipo] += 1
        distintos.setdefault(tipo, set()).add(valor)
        por_dia[documento["threat"]["indicator"]["first_seen"][:10]] += 1
    return {
        "documentos": sum(por_tipo.values()),
        "valores_distintos": sum(len(v) for v in distintos.values()),
        "por_tipo": {t: {"documentos": por_tipo[t], "valores_distintos": len(distintos[t])} for t in sorted(por_tipo)},
        "por_dia_first_seen": dict(sorted(por_dia.items())),
    }
