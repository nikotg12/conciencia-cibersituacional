"""`_id` determinista de los documentos de `tfg-indicadores` y `tfg-descartes`.

El `_id` se forma con los identificadores que da la propia fuente, unidos por «:», de modo que
el mismo indicador tiene siempre el mismo `_id` aunque llegue en recogidas distintas (la
instantánea, `get_iocs` de ThreatFox, cada página de OTX). Al cargarlo otra vez, Elasticsearch
reescribe el documento en lugar de crear uno nuevo, y gana la versión cargada la última.

- Indicador de ThreatFox: `threatfox:<id del IoC>` (el id es único en ThreatFox).
- Indicador de OTX: `otx:<pulso>:<id del indicador>`. El id de OTX se repite entre pulsos
  (492 veces en la instantánea), así que el pulso forma parte de la clave.
- Descarte: `<fuente>:[<pulso>:]<id o aviso>:<motivo>`. Los descartes de CISA no tienen
  `id_fuente`: se usa el aviso (`AA25-093A`). Dos descartes idénticos dan el mismo `_id`.

Es legible a propósito: en Kibana o en `GET tfg-indicadores/_doc/threatfox:2022332` se ve de
dónde viene cada documento.
"""

from __future__ import annotations

from typing import Any

# Límite de Elasticsearch para `_id`, en bytes.
_LONGITUD_MAXIMA_ID = 512


class ErrorCarga(Exception):
    """Un documento o una petición de la carga no se pueden procesar."""


def _parte(valor: Any, nombre: str) -> str:
    """Convierte un identificador en texto y comprueba que sirve como trozo del `_id`."""
    # bool es un int en Python: se rechaza aparte para no aceptar «True» como id.
    if valor is None or isinstance(valor, bool) or not isinstance(valor, (str, int)):
        raise ErrorCarga(f"falta {nombre} o no es texto ni entero: {valor!r}")
    texto = str(valor).strip()
    if not texto:
        raise ErrorCarga(f"{nombre} vacío")
    if ":" in texto:
        # «:» separa las partes; si apareciera dentro, dos claves distintas podrían coincidir.
        raise ErrorCarga(f"{nombre} contiene «:»: {texto!r}")
    return texto


def _unir(partes: list[str]) -> str:
    identificador = ":".join(partes)
    if len(identificador.encode("utf-8")) > _LONGITUD_MAXIMA_ID:
        raise ErrorCarga(f"_id de más de {_LONGITUD_MAXIMA_ID} bytes: {identificador[:80]!r}…")
    return identificador


def _enriquecimiento(doc: dict[str, Any]) -> dict[str, Any]:
    enriquecimiento = doc.get("Enriquecimiento")
    if not isinstance(enriquecimiento, dict):
        raise ErrorCarga("el documento no tiene el objeto Enriquecimiento")
    return enriquecimiento


def _pulso(enriquecimiento: dict[str, Any]) -> list[str]:
    """Pulso de OTX como parte de la clave (lista vacía si la fuente no es OTX)."""
    if enriquecimiento.get("fuente") != "otx":
        return []
    otx = enriquecimiento.get("otx")
    return [_parte(otx.get("pulso_id") if isinstance(otx, dict) else None, "Enriquecimiento.otx.pulso_id")]


def id_indicador(doc: dict[str, Any]) -> str:
    """`_id` de un indicador de `tfg-indicadores`."""
    enriquecimiento = _enriquecimiento(doc)
    fuente = _parte(enriquecimiento.get("fuente"), "Enriquecimiento.fuente")
    id_fuente = _parte(enriquecimiento.get("id_fuente"), "Enriquecimiento.id_fuente")
    return _unir([fuente, *_pulso(enriquecimiento), id_fuente])


def id_descarte(doc: dict[str, Any]) -> str:
    """`_id` de un descarte de `tfg-descartes`."""
    enriquecimiento = _enriquecimiento(doc)
    fuente = _parte(enriquecimiento.get("fuente"), "Enriquecimiento.fuente")
    origen = enriquecimiento.get("id_fuente")
    if origen is None:
        origen = doc.get("aviso")  # descartes de CISA (un aviso sin tabla de ATT&CK)
    id_fuente = _parte(origen, "Enriquecimiento.id_fuente (o aviso)")
    motivo = _parte(enriquecimiento.get("motivo_descarte", doc.get("motivo_descarte")), "motivo_descarte")
    return _unir([fuente, *_pulso(enriquecimiento), id_fuente, motivo])
