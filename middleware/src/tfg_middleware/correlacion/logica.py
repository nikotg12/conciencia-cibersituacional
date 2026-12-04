"""Lógica de la correlación por IoC, sin acceso a la red.

Una alerta de `tfg-alertas` coincide con un indicador de `tfg-indicadores` cuando comparten un
valor exacto (en minúsculas):

- IP: `related.ip` ↔ `threat.indicator.ip`;
- dominio: `related.hosts` ↔ `threat.indicator.url.domain`, solo en indicadores de tipo
  `domain-name` (en los de tipo `url`, el dominio es el del alojamiento, p. ej.
  `raw.githubusercontent.com`, y daría coincidencias falsas con tráfico legítimo);
- hash: `related.hash` ↔ `threat.indicator.file.hash.{md5,sha1,sha256}`.

Un indicador está vigente si su última observación (`last_seen` o, si no la tiene, `first_seen`:
OTX no da `last_seen`) es posterior al corte (30 días antes del inicio de la ventana de alertas).
Se escribe un documento por pareja alerta–indicador, con la estructura `threat.enrichments` de ECS
y `_id` = `<_id de la alerta>|<_id del indicador>`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

INDICE_INDICADORES = "tfg-indicadores"
TIPO_COINCIDENCIA = "indicator_match_rule"  # valor de ECS para coincidencias calculadas por una regla

# Tipo de observable → (campo de la alerta, campos del indicador).
CAMPOS: dict[str, tuple[str, tuple[str, ...]]] = {
    "ip": ("related.ip", ("threat.indicator.ip",)),
    "dominio": ("related.hosts", ("threat.indicator.url.domain",)),
    "hash": ("related.hash", ("threat.indicator.file.hash.md5", "threat.indicator.file.hash.sha1",
                              "threat.indicator.file.hash.sha256")),
}
TIPO_INDICADOR_DOMINIO = "domain-name"


def _obtener(datos: Mapping[str, Any], ruta: str) -> Any:
    """Valor de un campo con puntos (`a.b.c`) o None."""
    actual: Any = datos
    for parte in ruta.split("."):
        if not isinstance(actual, Mapping):
            return None
        actual = actual.get(parte)
    return actual


def _valores(valor: Any) -> set[str]:
    """Cadena o lista de cadenas → conjunto en minúsculas, sin vacíos."""
    lista = valor if isinstance(valor, list) else [valor]
    return {v.strip().lower() for v in lista if isinstance(v, str) and v.strip()}


def observables(alerta: Mapping[str, Any]) -> dict[str, set[str]]:
    """Observables de una alerta por tipo (solo los tipos que tiene)."""
    resultado: dict[str, set[str]] = {}
    for tipo, (campo, _) in CAMPOS.items():
        valores = _valores(_obtener(alerta, campo))
        if valores:
            resultado[tipo] = valores
    return resultado


def ultima_observacion(indicador: Mapping[str, Any]) -> str | None:
    """`last_seen` del indicador o, si falta, `first_seen`."""
    return _obtener(indicador, "threat.indicator.last_seen") or _obtener(indicador, "threat.indicator.first_seen")


def consulta_indicadores(valores: Mapping[str, set[str]], corte: str, tamano: int) -> dict[str, Any]:
    """Cuerpo de `_search` de los indicadores vigentes que contienen alguno de los valores."""
    alternativas: list[dict[str, Any]] = []
    for tipo, conjunto in valores.items():
        if not conjunto:
            continue
        lista = sorted(conjunto)
        for campo in CAMPOS[tipo][1]:
            termino: dict[str, Any] = {"terms": {campo: lista}}
            if tipo == "dominio":
                termino = {"bool": {"filter": [termino, {"term": {"threat.indicator.type": TIPO_INDICADOR_DOMINIO}}]}}
            alternativas.append(termino)
    vigente = {"bool": {"should": [
        {"range": {"threat.indicator.last_seen": {"gte": corte}}},
        {"bool": {"must_not": {"exists": {"field": "threat.indicator.last_seen"}},
                  "filter": {"range": {"threat.indicator.first_seen": {"gte": corte}}}}},
    ], "minimum_should_match": 1}}
    return {
        "size": tamano,
        "track_total_hits": True,
        "query": {"bool": {"filter": [vigente], "should": alternativas, "minimum_should_match": 1}},
    }


@dataclass(frozen=True)
class Coincidencia:
    """Primer valor común entre una alerta y un indicador."""

    tipo: str          # ip | dominio | hash
    campo_alerta: str  # p. ej. related.ip
    valor: str


def valores_indicador(indicador: Mapping[str, Any], tipo: str) -> set[str]:
    """Valores del indicador para un tipo; vacío para el dominio de un indicador que no es `domain-name`."""
    if tipo == "dominio" and _obtener(indicador, "threat.indicator.type") != TIPO_INDICADOR_DOMINIO:
        return set()
    valores: set[str] = set()
    for campo in CAMPOS[tipo][1]:
        valores |= _valores(_obtener(indicador, campo))
    return valores


def coincidencia(alerta: Mapping[str, Any], indicador: Mapping[str, Any]) -> Coincidencia | None:
    """Primer valor que comparten (en el orden ip, dominio, hash), o None."""
    obs = observables(alerta)
    for tipo, (campo_alerta, _) in CAMPOS.items():
        if tipo not in obs:
            continue
        comunes = sorted(obs[tipo] & valores_indicador(indicador, tipo))
        if comunes:
            return Coincidencia(tipo, campo_alerta, comunes[0])
    return None


def id_correlacion(id_alerta: str, id_indicador: str) -> str:
    """`_id` determinista de la pareja: repetir la correlación no duplica."""
    return f"{id_alerta}|{id_indicador}"


def _copiar(origen: Mapping[str, Any], destino: dict[str, Any], rutas: tuple[str, ...]) -> None:
    """Copia los campos que existan, conservando su ruta."""
    for ruta in rutas:
        valor = _obtener(origen, ruta)
        if valor is None:
            continue
        partes = ruta.split(".")
        actual = destino
        for parte in partes[:-1]:
            actual = actual.setdefault(parte, {})
        actual[partes[-1]] = valor


def documento(id_alerta: str, alerta: Mapping[str, Any], id_indicador: str, indicador: Mapping[str, Any],
              encontrada: Coincidencia, ahora: str) -> dict[str, Any]:
    """Documento de `tfg-correlaciones` para una pareja alerta–indicador.

    `@timestamp` es la hora de la alerta y `event.created`, la de la correlación (para medir la
    latencia). Del indicador se copian país, feed, familia (`threat.software`) y técnica.
    """
    indicador_ecs: dict[str, Any] = {}
    _copiar(indicador, indicador_ecs, tuple(f"threat.indicator.{c}" for c in (
        "type", "ip", "port", "url.domain", "url.full", "file.hash.md5", "file.hash.sha1", "file.hash.sha256",
        "first_seen", "confidence", "reference", "geo.country_iso_code")))
    datos_indicador = indicador_ecs.get("threat", {}).get("indicator", {})
    datos_indicador["last_seen"] = ultima_observacion(indicador)

    doc: dict[str, Any] = {
        "@timestamp": alerta.get("@timestamp"),
        "event": {"kind": "enrichment", "dataset": "tfg.correlaciones", "provider": "tfg-middleware",
                  "id": id_correlacion(id_alerta, id_indicador), "created": ahora},
    }
    _copiar(alerta, doc, ("rule.id", "rule.level", "rule.description", "agent.id", "agent.name",
                          "source.ip", "destination.ip", "destination.port", "dns.question.name",
                          "process.executable", "observer.geo.location"))
    amenaza: dict[str, Any] = {
        "enrichments": {
            "matched": {"atomic": encontrada.valor, "field": encontrada.campo_alerta, "type": TIPO_COINCIDENCIA,
                        "id": id_indicador, "index": INDICE_INDICADORES, "occurred": alerta.get("@timestamp")},
            "indicator": datos_indicador,
        },
    }
    _copiar(indicador, {"threat": amenaza}, ("threat.feed.name", "threat.software.name", "threat.technique.id",
                                             "threat.technique.name", "threat.technique.subtechnique.id",
                                             "threat.technique.subtechnique.name"))
    doc["threat"] = amenaza
    doc["Enriquecimiento"] = {
        "metodo": "ioc", "tipo_coincidencia": encontrada.tipo, "alerta_id": id_alerta, "indicador_id": id_indicador,
        "fuente_alerta": _obtener(alerta, "Enriquecimiento.fuente"),
        "fuente_indicador": _obtener(indicador, "Enriquecimiento.fuente"),
        "tecnicas_alerta": _obtener(alerta, "threat.technique.id") or [],
    }
    return doc
