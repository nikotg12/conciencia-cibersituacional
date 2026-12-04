"""Técnicas de Wazuh que perdieron subtécnicas hacia otra técnica padre en la v19.

Definición:

- «Antes» es la base de ATT&CK de Wazuh (`mitre.db`, v13.1): las subtécnicas vigentes de cada
  técnica en esa base. Como contraste, se repite el cálculo tomando como «antes» las subtécnicas
  del STIX 19.2 agrupadas por el prefijo del identificador (incluye revocadas y obsoletas).
- **Directa:** para cada identificador P de las reglas de Wazuh que es una técnica (sin «.»),
  P′ = padre de su traducción a la v19 (P′ = P si sigue vigente). Una subtécnica S de P se
  pierde **hacia otro padre** si la traducción de S tiene un padre distinto de P′
  (T1070.001 → T1685.005, padre T1685 ≠ T1070). P cuenta si pierde al menos una; sus reglas
  afectadas son las que llevan P en `<mitre><id>`.
- **Sin traducción** (informativo): subtécnicas de P obsoletas o sin destino en la v19; se
  pierden, pero no hacia otro padre.
- **Indirecta** (informativo): identificadores de Wazuh que son subtécnicas y que se quedan con
  el mismo padre en la v19 (T1070.004), cuyas hermanas se fueron a otro padre.

No cuenta el cambio dentro del mismo padre (T1574.002 → T1574.001) ni el de una técnica revocada
cuyas subtécnicas van al padre de su destino (T1562 → T1685 y T1562.001 → T1685).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import logging
import re
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType

from tfg_middleware.catalogo import (
    RUTA_ATTACK,
    SHA256_ATTACK,
    VERSION_ATTACK,
    Catalogo,
    ErrorCatalogo,
    Traduccion,
    cargar_catalogo,
    tecnica_padre,
    traducir,
)
from tfg_middleware.equivalencias.fuentes import (
    BaseSubtecnicas,
    ErrorFuente,
    IdentificadoresFuente,
    extraer_wazuh,
    leer_base_wazuh,
)
from tfg_middleware.equivalencias.tabla import escribir_con_sha256

registro = logging.getLogger(__name__)

_ID_TECNICA = re.compile(r"^T\d{4}(\.\d{3})?$")


class Alcance(StrEnum):
    DIRECTA = "directa"  # el identificador de Wazuh es la técnica que pierde la subtécnica
    INDIRECTA = "indirecta"  # el identificador de Wazuh es una hermana que se queda


class Tipo(StrEnum):
    OTRO_PADRE = "otro_padre"  # la subtécnica sigue existiendo, pero bajo otra técnica padre
    SIN_TRADUCCION = "sin_traduccion"  # la subtécnica no tiene técnica vigente en la v19


@dataclass(frozen=True, slots=True)
class Perdida:
    """Una subtécnica de la base «de antes» que ya no cuelga del padre de referencia en la v19."""

    alcance: Alcance
    identificador: str  # tal como aparece en las reglas de Wazuh
    tecnica_v19: str  # traducción del identificador
    padre_referencia: str  # padre en la v19 de la traducción del identificador
    subtecnica: str  # subtécnica en la base «de antes»
    tipo: Tipo
    traduccion: Traduccion  # de la subtécnica
    padre_v19: str | None  # padre en la v19 de la traducción de la subtécnica
    reglas: tuple[str, ...]  # reglas de Wazuh con el identificador


def base_por_prefijo(catalogo: Catalogo) -> BaseSubtecnicas:
    """Contraste: subtécnicas del catálogo (vigentes o no) agrupadas por el prefijo del identificador."""
    por_padre: dict[str, set[str]] = {}
    for id_externo in catalogo.tecnicas:
        if "." in id_externo:
            por_padre.setdefault(id_externo.split(".")[0], set()).add(id_externo)
    return BaseSubtecnicas(
        origen=f"prefijo en el STIX {catalogo.version}",
        subtecnicas=MappingProxyType({p: tuple(sorted(h)) for p, h in sorted(por_padre.items())}),
    )


def _padre_en_base(base: BaseSubtecnicas, subtecnica: str) -> str | None:
    for padre, hijas in base.subtecnicas.items():
        if subtecnica in hijas:
            return padre
    return None


def calcular_perdidas(
    catalogo: Catalogo, base: BaseSubtecnicas, wazuh: IdentificadoresFuente
) -> list[Perdida]:
    """Aplica la definición del módulo a cada identificador de las reglas de Wazuh."""
    perdidas: list[Perdida] = []
    for identificador, reglas in wazuh.reglas_por_identificador.items():
        clave = identificador.strip().upper()
        if not _ID_TECNICA.match(clave):
            registro.debug("Se omite %s: no es un identificador de técnica", identificador)
            continue
        traduccion = traducir(catalogo, clave)
        if traduccion.tecnica is None:
            # El propio identificador se pierde: ya figura en la tabla de equivalencias.
            registro.warning("Se omite %s: sin traducción en la v19 (%s)", identificador, traduccion.motivo)
            continue
        referencia = tecnica_padre(catalogo, traduccion.tecnica)

        if "." not in clave:
            alcance, grupo = Alcance.DIRECTA, clave
        else:
            grupo = _padre_en_base(base, clave)
            if grupo is None:
                registro.debug("Se omite %s: no es subtécnica vigente en %s", identificador, base.origen)
                continue
            traduccion_grupo = traducir(catalogo, grupo)
            if traduccion_grupo.tecnica is None or tecnica_padre(catalogo, traduccion_grupo.tecnica) != referencia:
                # La subtécnica de Wazuh se fue ella misma a otro padre (T1070.001 → T1685.005):
                # ese cambio ya lo recoge su traducción; no se cuentan sus hermanas.
                continue
            alcance = Alcance.INDIRECTA

        for subtecnica in base.subtecnicas.get(grupo, ()):
            if subtecnica == clave:
                continue
            t = traducir(catalogo, subtecnica)
            if t.tecnica is None:
                tipo, padre = Tipo.SIN_TRADUCCION, None
            else:
                padre = tecnica_padre(catalogo, t.tecnica)
                if padre == referencia:
                    continue
                tipo = Tipo.OTRO_PADRE
            perdidas.append(
                Perdida(alcance, identificador, traduccion.tecnica, referencia, subtecnica, tipo, t, padre, reglas)
            )
    return sorted(perdidas, key=lambda p: (p.alcance, p.identificador, p.subtecnica))


def resumir(perdidas: Iterable[Perdida]) -> dict[str, dict[str, object]]:
    """Cifras por alcance y tipo: técnicas de Wazuh, subtécnicas perdidas y reglas distintas."""
    resumen: dict[str, dict[str, object]] = {}
    lista = list(perdidas)
    for alcance in Alcance:
        for tipo in Tipo:
            propias = [p for p in lista if p.alcance is alcance and p.tipo is tipo]
            resumen[f"{alcance}_{tipo}"] = {
                "identificadores_wazuh": sorted({p.identificador for p in propias}),
                "num_identificadores_wazuh": len({p.identificador for p in propias}),
                "num_subtecnicas": len({p.subtecnica for p in propias}),
                "num_reglas": len({r for p in propias for r in p.reglas}),
            }
    return resumen


# --- CSV ----------------------------------------------------------------------------------

COLUMNAS = (
    "alcance",
    "identificador_wazuh",
    "tecnica_v19",
    "padre_referencia",
    "subtecnica_antes",
    "tipo",
    "estado",
    "subtecnica_v19",
    "padre_v19",
    "cadena",
    "motivo",
    "num_reglas",
    "reglas",
)


def csv_como_bytes(perdidas: Sequence[Perdida]) -> bytes:
    """CSV determinista (orden de `calcular_perdidas`, UTF-8, LF)."""
    salida = io.StringIO(newline="")
    escritor = csv.DictWriter(salida, fieldnames=COLUMNAS, lineterminator="\n")
    escritor.writeheader()
    for p in perdidas:
        escritor.writerow(
            {
                "alcance": str(p.alcance),
                "identificador_wazuh": p.identificador,
                "tecnica_v19": p.tecnica_v19,
                "padre_referencia": p.padre_referencia,
                "subtecnica_antes": p.subtecnica,
                "tipo": str(p.tipo),
                "estado": str(p.traduccion.estado),
                "subtecnica_v19": p.traduccion.tecnica or "",
                "padre_v19": p.padre_v19 or "",
                "cadena": ">".join(p.traduccion.cadena),
                "motivo": p.traduccion.motivo or "",
                "num_reglas": str(len(p.reglas)),
                "reglas": " ".join(p.reglas),
            }
        )
    return salida.getvalue().encode("utf-8")


def _claves(perdidas: Iterable[Perdida]) -> set[str]:
    return {f"{p.alcance}:{p.identificador}:{p.subtecnica}:{p.tipo}" for p in perdidas}


# --- Orden --------------------------------------------------------------------------------

_FUENTES = Path("/opt/tfg/middleware/datos/fuentes")


def main(argv: list[str] | None = None) -> int:
    """Uso en el SOC, como `tfg-middleware` (la salida va a un directorio en el que pueda escribir):

        sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m \\
            tfg_middleware.equivalencias.subtecnicas --salida /tmp/x/perdidas_subtecnicas_attack_19.2.csv
    """
    p = argparse.ArgumentParser(prog="python -m tfg_middleware.equivalencias.subtecnicas", description=__doc__.splitlines()[0])
    base_wazuh = _FUENTES / "wazuh-4.14.9"
    p.add_argument("--stix", type=Path, default=RUTA_ATTACK)
    p.add_argument("--mitre-db", type=Path, default=base_wazuh / "mitre.db")
    p.add_argument("--wazuh", type=Path, action="append", help="directorio de reglas de Wazuh (se puede repetir)")
    p.add_argument("--excluir", action="append", default=None, help="fichero de reglas excluido (rule_exclude)")
    p.add_argument("--salida", type=Path, required=True, help="ruta del CSV")
    args = p.parse_args(argv)
    directorios = args.wazuh or [base_wazuh / "ruleset-rules", base_wazuh / "etc-rules"]
    excluir = args.excluir if args.excluir is not None else ["0215-policy_rules.xml"]
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    try:
        catalogo = cargar_catalogo(args.stix, sha256_esperado=SHA256_ATTACK, version_esperada=VERSION_ATTACK)
        wazuh = extraer_wazuh(directorios, excluir=excluir)
        base = leer_base_wazuh(args.mitre_db)
    except (ErrorCatalogo, ErrorFuente) as error:
        registro.error("%s", error)
        return 1

    perdidas = calcular_perdidas(catalogo, base, wazuh)
    contraste = calcular_perdidas(catalogo, base_por_prefijo(catalogo), wazuh)
    try:
        sha256 = escribir_con_sha256(csv_como_bytes(perdidas), args.salida)
    except OSError as error:
        registro.error("No se puede escribir %s: %s", args.salida, error)
        return 1

    metadatos = {
        "tabla": args.salida.name,
        "sha256_tabla": sha256,
        "catalogo": {"version": catalogo.version, "sha256": catalogo.sha256, "fichero": args.stix.name},
        "base_antes": {
            "origen": base.origen,
            "sha256": hashlib.sha256(args.mitre_db.read_bytes()).hexdigest(),
            "tecnicas_con_subtecnicas": len(base.subtecnicas),
            "subtecnicas_vigentes": sum(map(len, base.subtecnicas.values())),
        },
        "wazuh": {"directorios": [str(d) for d in directorios], "excluidos": sorted(excluir)},
        "resumen": resumir(perdidas),
        "contraste_prefijo_stix": {
            "resumen": resumir(contraste),
            "solo_en_contraste": sorted(_claves(contraste) - _claves(perdidas)),
            "solo_en_base_wazuh": sorted(_claves(perdidas) - _claves(contraste)),
        },
    }
    ruta_meta = args.salida.with_name(args.salida.stem + ".metadatos.json")
    try:
        ruta_meta.write_text(json.dumps(metadatos, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except OSError as error:
        registro.error("No se puede escribir %s: %s", ruta_meta, error)
        return 1
    for clave, datos in metadatos["resumen"].items():  # type: ignore[union-attr]
        registro.info("%s: %s", clave, json.dumps(datos, ensure_ascii=False))
    registro.info("Tabla escrita en %s (%d filas, SHA256 %s)", args.salida, len(perdidas), sha256)
    return 0


if __name__ == "__main__":
    sys.exit(main())
