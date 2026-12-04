"""Construcción y escritura de la tabla de equivalencias (CSV).

Una fila por (origen, identificador). Columnas:
- `origen`: `wazuh` o `et_open`.
- `identificador`: tal como aparece en la fuente.
- `estado`: `vigente`, `revocada`, `obsoleta`, `inexistente` o `mal_formado` (en el catálogo v19).
- `tecnica_v19`: técnica vigente resultante; vacía si no hay traducción.
- `cadena`: recorrido de `revoked-by` (`T1073>T1574.002>T1574.001`); solo si no es vigente.
- `tacticas_v19`: tácticas del catálogo de la técnica resultante (`;`), nunca de la fuente.
- `motivo`: por qué no hay traducción.
- `num_reglas`: reglas de Wazuh o firmas activas de ET que usan el identificador.
- `reglas_afectadas`: lista de reglas (` `), solo para identificadores no vigentes.

El fichero es determinista (orden fijo, UTF-8, fin de línea LF): con las mismas fuentes y el
mismo catálogo, el SHA256 es siempre el mismo.
"""

from __future__ import annotations

import csv
import hashlib
import io
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from tfg_middleware.catalogo import Catalogo, Estado, traducir
from tfg_middleware.equivalencias.fuentes import IdentificadoresFuente

COLUMNAS = (
    "origen",
    "identificador",
    "estado",
    "tecnica_v19",
    "cadena",
    "tacticas_v19",
    "motivo",
    "num_reglas",
    "reglas_afectadas",
)


@dataclass(frozen=True, slots=True)
class Fila:
    origen: str
    identificador: str
    estado: Estado
    tecnica_v19: str | None
    cadena: tuple[str, ...]
    tacticas_v19: tuple[str, ...]
    motivo: str | None
    reglas: tuple[str, ...]

    def como_texto(self) -> dict[str, str]:
        vigente = self.estado is Estado.VIGENTE
        return {
            "origen": self.origen,
            "identificador": self.identificador,
            "estado": str(self.estado),
            "tecnica_v19": self.tecnica_v19 or "",
            "cadena": "" if vigente else ">".join(self.cadena),
            "tacticas_v19": ";".join(self.tacticas_v19),
            "motivo": self.motivo or "",
            "num_reglas": str(len(self.reglas)),
            "reglas_afectadas": "" if vigente else " ".join(self.reglas),
        }


def construir_filas(catalogo: Catalogo, fuentes: Iterable[IdentificadoresFuente]) -> list[Fila]:
    """Traduce cada identificador de cada fuente con el catálogo."""
    filas: list[Fila] = []
    for fuente in fuentes:
        for identificador, reglas in fuente.reglas_por_identificador.items():
            t = traducir(catalogo, identificador)
            filas.append(
                Fila(
                    origen=fuente.origen,
                    identificador=identificador,
                    estado=t.estado,
                    tecnica_v19=t.tecnica,
                    cadena=t.cadena,
                    tacticas_v19=t.tacticas,
                    motivo=t.motivo,
                    reglas=reglas,
                )
            )
    return sorted(filas, key=lambda f: (f.origen, f.identificador))


def csv_como_bytes(filas: Sequence[Fila]) -> bytes:
    salida = io.StringIO(newline="")
    escritor = csv.DictWriter(salida, fieldnames=COLUMNAS, lineterminator="\n")
    escritor.writeheader()
    for fila in filas:
        escritor.writerow(fila.como_texto())
    return salida.getvalue().encode("utf-8")


def escribir_tabla(filas: Sequence[Fila], ruta: Path) -> str:
    """Escribe el CSV y, a su lado, `<nombre>.sha256` (formato de `sha256sum`). Devuelve el SHA256."""
    return escribir_con_sha256(csv_como_bytes(filas), ruta)


def escribir_con_sha256(contenido: bytes, ruta: Path) -> str:
    """Escribe `contenido` en `ruta` y su resumen en `<nombre>.sha256`. Devuelve el SHA256."""
    sha256 = hashlib.sha256(contenido).hexdigest()
    ruta.write_bytes(contenido)
    ruta.with_name(ruta.name + ".sha256").write_text(f"{sha256}  {ruta.name}\n", encoding="utf-8")
    return sha256
