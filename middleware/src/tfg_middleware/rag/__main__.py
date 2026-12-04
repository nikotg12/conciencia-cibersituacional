"""Índice del RAG y prueba de recuperación.

Uso en el SOC, como el usuario del middleware:

    cd /opt/tfg/middleware
    sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m \
        tfg_middleware.rag construir          # embeddings de las técnicas vigentes → fichero
    … -m tfg_middleware.rag probar [--csv f]  # cobertura de las candidatas en los avisos de CISA

`probar` parte cada aviso de CISA en fragmentos, recupera 10 candidatas por fragmento y mide qué
parte de las técnicas de su tabla (sin subtécnica, solo Enterprise) aparece entre las candidatas
de alguno de sus fragmentos: es el techo de lo que el LLM puede acertar eligiendo entre ellas.
Códigos de salida: 0 bien, 1 error.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import re
import sys
import time
from pathlib import Path
from typing import Any

from tfg_middleware.catalogo.carga import RUTA_ATTACK, SHA256_ATTACK, VERSION_ATTACK, cargar_catalogo
from tfg_middleware.catalogo.errores import ErrorCatalogo
from tfg_middleware.llm.ollama import ClienteOllama, ErrorOllama
from tfg_middleware.rag.logica import (CANDIDATAS, INSTRUCCION_CONSULTA, RUTA_INDICE, ErrorRag, IndiceRag,
                                       crear_indice, fragmentar, tecnicas_del_indice, texto_tecnica)

registro = logging.getLogger("tfg_middleware.rag")

# Procesado válido de CISA: textos limpios y referencias de los 19 avisos con tabla.
_CISA = Path("/opt/tfg/middleware/datos/osint/cisa/2026/11/09/cisa-20261109T184705.241375Z")
TEXTOS_CISA = _CISA.with_name(_CISA.name + ".textos.jsonl")
REFERENCIAS_CISA = _CISA.with_name(_CISA.name + ".referencias.jsonl")
# Avisos con identificadores de ICS: fuera del conjunto de evaluación (16 = 19 − 3).
AVISOS_ICS = frozenset({"AA25-343A", "AA26-097A", "AA26-231A"})
_ENTERPRISE = re.compile(r"^T1\d{3}")


def construir(ruta: Path) -> int:
    catalogo = cargar_catalogo(RUTA_ATTACK, sha256_esperado=SHA256_ATTACK, version_esperada=VERSION_ATTACK)
    cliente = ClienteOllama()
    tecnicas = tecnicas_del_indice(catalogo)
    textos = [texto_tecnica(t, catalogo) for t in tecnicas]
    inicio = time.monotonic()
    respuesta = cliente.embeddings(textos)
    digest = cliente.modelos().get(cliente.modelo_embeddings, "")
    indice = crear_indice(catalogo, respuesta.vectores, respuesta.modelo, digest)
    indice.guardar(ruta)
    subtecnicas = sum(t.es_subtecnica for t in tecnicas)
    print(f"Índice: {len(tecnicas)} entradas ({len(tecnicas) - subtecnicas} técnicas y {subtecnicas} subtécnicas "
          f"vigentes del catálogo {catalogo.version}), dimensión {len(respuesta.vectores[0])}, "
          f"{respuesta.tokens_entrada} tokens, {time.monotonic() - inicio:.1f} s → {ruta} "
          f"({ruta.stat().st_size / 1e6:.1f} MB)")
    print(f"Texto más largo: {max(map(len, textos))} caracteres; modelo {respuesta.modelo} (sha256:{digest})")
    return 0


def _leer_jsonl(ruta: Path) -> list[dict[str, Any]]:
    with ruta.open(encoding="utf-8") as fichero:
        return [json.loads(linea) for linea in fichero if linea.strip()]


def probar(ruta: Path, salida_csv: Path | None, n: int) -> int:
    catalogo = cargar_catalogo(RUTA_ATTACK, sha256_esperado=SHA256_ATTACK, version_esperada=VERSION_ATTACK)
    cliente = ClienteOllama()
    indice = IndiceRag.cargar(ruta, catalogo, cliente.modelo_embeddings)
    referencias = {r["aviso"]: r for r in _leer_jsonl(REFERENCIAS_CISA)}

    filas: list[dict[str, Any]] = []
    inicio = time.monotonic()
    for texto in _leer_jsonl(TEXTOS_CISA):
        aviso = texto["cisa"]["aviso"]
        fragmentos = fragmentar(texto["texto"]["contenido"])
        vectores = cliente.embeddings([INSTRUCCION_CONSULTA + f for f in fragmentos]).vectores
        recuperadas = {c.tecnica for v in vectores for c in indice.candidatas(v, n)}
        esperadas = {t.split(".")[0] for t in referencias[aviso]["tecnicas"]["referencia"] if _ENTERPRISE.match(t)}
        cubiertas = esperadas & recuperadas
        filas.append({"aviso": aviso, "evaluacion": aviso not in AVISOS_ICS, "caracteres": len(texto["texto"]["contenido"]),
                      "fragmentos": len(fragmentos), "fragmento_max": max(map(len, fragmentos)),
                      "candidatas_distintas": len(recuperadas), "esperadas": len(esperadas),
                      "cubiertas": len(cubiertas), "no_cubiertas": " ".join(sorted(esperadas - cubiertas))})
        print(f"{aviso}: {len(fragmentos)} fragmentos, {len(recuperadas)} candidatas distintas, "
              f"{len(cubiertas)}/{len(esperadas)} de la tabla cubiertas"
              + ("" if aviso not in AVISOS_ICS else " (ICS, fuera de la evaluación)"))

    for nombre, grupo in (("19 avisos", filas), ("16 de la evaluación", [f for f in filas if f["evaluacion"]])):
        esperadas = sum(f["esperadas"] for f in grupo)
        cubiertas = sum(f["cubiertas"] for f in grupo)
        fragmentos = sum(f["fragmentos"] for f in grupo)
        print(f"{nombre}: {fragmentos} fragmentos; cobertura de las candidatas {cubiertas}/{esperadas} "
              f"= {cubiertas / esperadas:.1%}")
    print(f"Fragmento más largo: {max(f['fragmento_max'] for f in filas)} caracteres; "
          f"{time.monotonic() - inicio:.1f} s en total")
    if salida_csv:
        with salida_csv.open("w", newline="", encoding="utf-8") as fichero:
            escritor = csv.DictWriter(fichero, fieldnames=list(filas[0]))
            escritor.writeheader()
            escritor.writerows(filas)
        print(f"CSV: {salida_csv}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tfg_middleware.rag", description=__doc__.splitlines()[0])
    parser.add_argument("orden", choices=["construir", "probar"])
    parser.add_argument("--indice", type=Path, default=RUTA_INDICE, help="fichero del índice")
    parser.add_argument("--csv", type=Path, help="(probar) CSV con una fila por aviso")
    parser.add_argument("-n", type=int, default=CANDIDATAS, help="(probar) candidatas por fragmento")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        if args.orden == "construir":
            return construir(args.indice)
        return probar(args.indice, args.csv, args.n)
    except (ErrorOllama, ErrorRag, ErrorCatalogo, OSError, KeyError) as error:
        registro.error("%s", error)
        return 1


if __name__ == "__main__":
    sys.exit(main())
