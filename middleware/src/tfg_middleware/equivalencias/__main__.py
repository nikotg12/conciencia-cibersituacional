"""Genera la tabla de equivalencias de ATT&CK.

Uso en el SOC, como el usuario del middleware (la salida va a un directorio en el que pueda
escribir, p. ej. un temporal; luego se copia al repositorio):

    cd /opt/tfg/middleware
    sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m \\
        tfg_middleware.equivalencias --salida /tmp/equivalencias/equivalencias_attack_19.2.csv

Por defecto lee las fuentes congeladas de `datos/fuentes/` (Wazuh 4.14.9 y ET Open del
2026-11-02) y excluye `0215-policy_rules.xml`, igual que el `ossec.conf` del gestor.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
from collections import Counter
from pathlib import Path

from tfg_middleware.catalogo import (
    RUTA_ATTACK,
    SHA256_ATTACK,
    VERSION_ATTACK,
    ErrorCatalogo,
    Estado,
    cargar_catalogo,
)
from tfg_middleware.equivalencias.fuentes import ErrorFuente, extraer_et, extraer_wazuh
from tfg_middleware.equivalencias.tabla import construir_filas, escribir_tabla

registro = logging.getLogger("tfg_middleware.equivalencias")

_FUENTES = Path("/opt/tfg/middleware/datos/fuentes")


def _argumentos(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="python -m tfg_middleware.equivalencias", description=__doc__.splitlines()[0])
    p.add_argument("--stix", type=Path, default=RUTA_ATTACK)
    p.add_argument(
        "--wazuh",
        type=Path,
        action="append",
        help="directorio de reglas de Wazuh (se puede repetir)",
    )
    p.add_argument("--excluir", action="append", default=None, help="fichero de reglas excluido (rule_exclude)")
    p.add_argument("--et", type=Path, default=_FUENTES / "et-open-2026-11-02" / "suricata.rules")
    p.add_argument("--salida", type=Path, required=True, help="ruta del CSV")
    p.add_argument("--detalle", action="store_true", help="registro DEBUG")
    args = p.parse_args(argv)
    if args.wazuh is None:
        base = _FUENTES / "wazuh-4.14.9"
        args.wazuh = [base / "ruleset-rules", base / "etc-rules"]
    if args.excluir is None:
        args.excluir = ["0215-policy_rules.xml"]
    return args


def _sha256(ruta: Path) -> str:
    return hashlib.sha256(ruta.read_bytes()).hexdigest()


def _huella(directorios: list[Path]) -> str:
    lineas = sorted(f"{_sha256(r)}  {d.name}/{r.name}\n" for d in directorios for r in d.glob("*.xml"))
    return hashlib.sha256("".join(lineas).encode("utf-8")).hexdigest()


def main(argv: list[str] | None = None) -> int:
    args = _argumentos(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.detalle else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        catalogo = cargar_catalogo(args.stix, sha256_esperado=SHA256_ATTACK, version_esperada=VERSION_ATTACK)
        wazuh = extraer_wazuh(args.wazuh, excluir=args.excluir)
        et = extraer_et(args.et)
    except (ErrorCatalogo, ErrorFuente) as error:
        registro.error("%s", error)
        return 1

    filas = construir_filas(catalogo, [wazuh, et])
    try:
        sha256 = escribir_tabla(filas, args.salida)
    except OSError as error:
        registro.error("No se puede escribir %s: %s", args.salida, error)
        return 1

    # Resumen por origen y estado, y metadatos de reproducibilidad junto al CSV.
    resumen: dict[str, dict[str, object]] = {}
    for fuente in (wazuh, et):
        propias = [f for f in filas if f.origen == fuente.origen]
        resumen[fuente.origen] = {
            "ficheros": fuente.ficheros,
            "reglas_totales": fuente.reglas_totales,
            "reglas_con_tecnica": fuente.reglas_con_tecnica,
            "identificadores": len(propias),
            "por_estado": dict(sorted(Counter(str(f.estado) for f in propias).items())),
            "sin_traduccion": [f.identificador for f in propias if f.tecnica_v19 is None],
            "reglas_con_identificador_no_vigente": len(
                {r for f in propias if f.estado is not Estado.VIGENTE for r in f.reglas}
            ),
        }
    metadatos = {
        "tabla": args.salida.name,
        "sha256_tabla": sha256,
        "catalogo": {"version": catalogo.version, "sha256": catalogo.sha256, "fichero": args.stix.name},
        "fuentes": {
            "wazuh": {
                "directorios": [str(d) for d in args.wazuh],
                "excluidos": sorted(args.excluir),
                # Huella del conjunto: SHA256 de las líneas «sha256  directorio/fichero» ordenadas.
                "huella_sha256": _huella(args.wazuh),
            },
            "et_open": {"fichero": str(args.et), "sha256": _sha256(args.et)},
        },
        "resumen": resumen,
    }
    ruta_meta = args.salida.with_name(args.salida.stem + ".metadatos.json")
    ruta_meta.write_text(json.dumps(metadatos, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for origen, datos in resumen.items():
        registro.info("%s: %s", origen, json.dumps(datos, ensure_ascii=False))
    registro.info("Tabla escrita en %s (%d filas, SHA256 %s)", args.salida, len(filas), sha256)
    return 0


if __name__ == "__main__":
    sys.exit(main())
