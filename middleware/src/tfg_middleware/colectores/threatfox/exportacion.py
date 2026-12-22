"""Exportación completa de ThreatFox (`full.json.zip`) para la instantánea retrospectiva.

URL: `https://threatfox-api.abuse.ch/v2/files/exports/<Auth-Key>/full.json.zip` (página
`threatfox.abuse.ch/export/`, 2026-11-09). **La clave va en la ruta**: se pide con
`secretos_en_url`, así que el cliente la tacha en el registro, en los errores y en la URL que
devuelve. Contiene los IoC **no caducados** (menos de 6 meses); un fichero de unos 5,5 MB que
se descomprime en unos 86 MB.

Formato observado (2026-11-09): un objeto JSON cuyas claves son el `ioc_id` y cuyos valores son
listas de registros con `ioc_value, ioc_type, threat_type, malware, malware_alias,
malware_printable, first_seen_utc, last_seen_utc, confidence_level, is_compromised, reference,
tags, anonymous, reporter`. `tags` es una cadena separada por comas y las fechas van sin zona
(`2026-11-09 18:37:30`, UTC).

`adaptar` convierte cada registro a la forma de `get_iocs` para reutilizar sin cambios la
normalización de `get_iocs`. Respecto a la API faltan `threat_type_desc` (así que no hay
`threat.indicator.description`), `ioc_type_desc` y `malware_malpedia`.

Validación (si algo falla, `ErrorFuente`; el bruto ya está guardado para estudiarlo):
- ZIP íntegro: se lee el directorio central (falta si el fichero está truncado) y el CRC de cada
  miembro; exactamente un miembro `full.json`, de como mucho `TAMANO_MAXIMO` bytes sin comprimir
  (protección frente a una bomba de compresión);
- JSON completo y con la estructura esperada; una clave repetida no se pierde en silencio: sus
  registros se juntan, y la normalización los descarta después como `id_duplicado`.
"""

from __future__ import annotations

import io
import json
import logging
import zipfile
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from tfg_middleware.colectores.errores import ErrorFuente

registro = logging.getLogger(__name__)

URL_EXPORTACION = "https://threatfox-api.abuse.ch/v2/files/exports/{clave}/full.json.zip"
MIEMBRO = "full.json"
TAMANO_MAXIMO = 512 * 1024 * 1024  # sin comprimir; hoy son unos 86 MB
CAMPOS_AUSENTES = ("threat_type_desc", "ioc_type_desc", "malware_malpedia")


@dataclass(slots=True)
class Exportacion:
    """Contenido de `full.json`: registros por `ioc_id` y claves que venían repetidas."""

    registros: dict[str, list[dict[str, Any]]]
    bytes_json: int
    claves_repetidas: int = 0
    tipos_raros: Counter[str] = field(default_factory=Counter)  # valores que no son listas de objetos

    @property
    def total(self) -> int:
        return sum(len(v) for v in self.registros.values())


def descomprimir(datos: bytes) -> bytes:
    """Bytes de `full.json` dentro del ZIP, comprobando su integridad."""
    try:
        with zipfile.ZipFile(io.BytesIO(datos)) as archivo:
            miembros = archivo.infolist()
            if [m.filename for m in miembros] != [MIEMBRO]:
                raise ErrorFuente(f"La exportación de ThreatFox no contiene solo {MIEMBRO}: "
                                  f"{[m.filename for m in miembros][:5]}")
            if miembros[0].file_size > TAMANO_MAXIMO:
                raise ErrorFuente(f"{MIEMBRO} ocupa {miembros[0].file_size} bytes sin comprimir "
                                  f"(más de {TAMANO_MAXIMO}): no se descomprime")
            return archivo.read(MIEMBRO)  # comprueba el CRC
    except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, OSError) as error:
        raise ErrorFuente(f"La exportación de ThreatFox no es un ZIP íntegro (¿truncada?): {error}") from None


def interpretar(datos_json: bytes) -> Exportacion:
    """Objeto `{ioc_id: [registro, …]}` de `full.json`."""
    repetidas = 0

    def juntar(pares: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal repetidas
        objeto: dict[str, Any] = {}
        for clave, valor in pares:
            if clave in objeto:
                repetidas += 1
                if isinstance(objeto[clave], list) and isinstance(valor, list):
                    objeto[clave] = objeto[clave] + valor
                    continue
            objeto[clave] = valor
        return objeto

    try:
        contenido = json.loads(datos_json, object_pairs_hook=juntar)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ErrorFuente(f"{MIEMBRO} no es JSON válido (¿truncado?): {error}") from None
    if not isinstance(contenido, dict):
        raise ErrorFuente(f"{MIEMBRO} no es un objeto con los ioc_id como claves")
    registros: dict[str, list[dict[str, Any]]] = {}
    raros: Counter[str] = Counter()
    for clave, valor in contenido.items():
        if not isinstance(valor, list) or not all(isinstance(r, dict) for r in valor):
            raros[type(valor).__name__] += 1
            continue
        registros[clave] = valor
    if contenido and not registros:
        raise ErrorFuente(f"{MIEMBRO} no tiene ninguna lista de registros: estructura desconocida")
    if raros:
        registro.warning("Exportación de ThreatFox: %d valores que no son listas de objetos (%s)",
                         sum(raros.values()), dict(raros))
    return Exportacion(registros, len(datos_json), repetidas, raros)


def _fecha_api(valor: object) -> object:
    """`2026-11-09 18:37:30` → `2026-11-09 18:37:30 UTC` (formato de `get_iocs`). Lo demás, igual."""
    if isinstance(valor, str) and valor.strip():
        return f"{valor.strip()} UTC"
    if isinstance(valor, str):
        return None  # cadena vacía = sin fecha
    return valor  # None u otro tipo (la normalización lo rechaza si hace falta)


def adaptar(ioc_id: str, registro_exp: Mapping[str, Any]) -> dict[str, Any]:
    """Registro de la exportación → elemento con la forma de `get_iocs`."""
    etiquetas = registro_exp.get("tags")
    if isinstance(etiquetas, str):
        etiquetas = [e.strip() for e in etiquetas.split(",") if e.strip()]
    return {
        "id": ioc_id,
        "ioc": registro_exp.get("ioc_value"),
        "ioc_type": registro_exp.get("ioc_type"),
        "threat_type": registro_exp.get("threat_type"),
        "malware": registro_exp.get("malware"),
        "malware_alias": registro_exp.get("malware_alias"),
        "malware_printable": registro_exp.get("malware_printable"),
        "first_seen": _fecha_api(registro_exp.get("first_seen_utc")),
        "last_seen": _fecha_api(registro_exp.get("last_seen_utc")),
        "confidence_level": registro_exp.get("confidence_level"),
        "is_compromised": registro_exp.get("is_compromised"),
        "reference": registro_exp.get("reference"),
        "tags": etiquetas,
    }
