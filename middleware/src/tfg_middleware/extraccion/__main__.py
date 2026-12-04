"""Prueba de la extracción sobre avisos de CISA; la evaluación completa está en `tfg_middleware.evaluacion`.

Uso en el SOC, como el usuario del middleware:

    cd /opt/tfg/middleware
    sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m \
        tfg_middleware.extraccion --aviso AA26-113A [--aviso …] [--sin-rag]

Por aviso: técnicas válidas (y cuántas coinciden con su tabla, sin subtécnica), familia, actor,
descartes, IoC por patrones (y cuántos están entre los del STIX presentes en el texto), y la
latencia y los tokens de las peticiones (para fijar `num_ctx`). Códigos de salida: 0 bien, 1 error.
"""

from __future__ import annotations

import argparse
import json
import logging
import statistics
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from tfg_middleware.catalogo.carga import RUTA_ATTACK, SHA256_ATTACK, VERSION_ATTACK, cargar_catalogo
from tfg_middleware.catalogo.errores import ErrorCatalogo
from tfg_middleware.extraccion.contexto import extraer_contexto
from tfg_middleware.extraccion.iocs import extraer_iocs
from tfg_middleware.llm.ollama import ClienteOllama, ErrorOllama
from tfg_middleware.rag.__main__ import REFERENCIAS_CISA, TEXTOS_CISA
from tfg_middleware.rag.logica import RUTA_INDICE, ErrorRag, IndiceRag
from tfg_middleware.texto.refang import normalizar

registro = logging.getLogger("tfg_middleware.extraccion")


def _leer_jsonl(ruta: Path) -> dict[str, dict[str, Any]]:
    with ruta.open(encoding="utf-8") as fichero:
        documentos = [json.loads(linea) for linea in fichero if linea.strip()]
    return {d.get("aviso") or d["cisa"]["aviso"]: d for d in documentos}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tfg_middleware.extraccion", description=__doc__.splitlines()[0])
    parser.add_argument("--aviso", action="append", required=True, help="aviso de CISA (se puede repetir)")
    parser.add_argument("--sin-rag", action="store_true", help="sin técnicas candidatas")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        catalogo = cargar_catalogo(RUTA_ATTACK, sha256_esperado=SHA256_ATTACK, version_esperada=VERSION_ATTACK)
        cliente = ClienteOllama()
        indice = None if args.sin_rag else IndiceRag.cargar(RUTA_INDICE, catalogo, cliente.modelo_embeddings)
        textos, referencias = _leer_jsonl(TEXTOS_CISA), _leer_jsonl(REFERENCIAS_CISA)
        for aviso in args.aviso:
            texto = textos[aviso]["texto"]["contenido"]
            ref = referencias[aviso]
            contexto = extraer_contexto(texto, cliente, catalogo, indice)
            obtenidas = {t.split(".")[0] for t in contexto.tecnicas}
            esperadas = {t.split(".")[0] for t in ref["tecnicas"]["referencia"] if t.startswith("T1")}
            iocs = extraer_iocs(texto)
            stix = {normalizar(i["valor"]) for i in ref["iocs"]["presentes"]}
            aciertos_ioc = sum(normalizar(i.valor) in stix for i in iocs)
            print(f"== {aviso} ({'sin' if args.sin_rag else 'con'} RAG): {contexto.fragmentos} fragmentos, "
                  f"{contexto.fragmentos_fallidos} fallidos")
            print(f"  técnicas (sin subtécnica): {len(obtenidas)}; en la tabla {len(obtenidas & esperadas)} "
                  f"de {len(esperadas)} → {' '.join(sorted(obtenidas))}")
            print(f"  familia: {contexto.familia}; actor: {contexto.actor}")
            motivos = Counter(d.motivo for d in contexto.descartes)
            print(f"  descartes: {len(contexto.descartes)} {dict(motivos)} "
                  f"{[d.valor for d in contexto.descartes][:10]}")
            print(f"  IoC por patrones: {len(iocs)} {dict(Counter(i.tipo for i in iocs))}; "
                  f"en el STIX {aciertos_ioc} de {len(stix)} presentes")
            if contexto.segundos:
                print(f"  chat: mediana {statistics.median(contexto.segundos):.2f} s, máx. {max(contexto.segundos):.2f} s; "
                      f"tokens de entrada máx. {max(contexto.tokens_entrada)}, de salida máx. {max(contexto.tokens_salida)}")
    except (ErrorOllama, ErrorRag, ErrorCatalogo, OSError, KeyError) as error:
        registro.error("%s", error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
