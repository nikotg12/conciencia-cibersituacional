"""Evaluación del módulo LLM sobre los 16 avisos de CISA con tabla Enterprise.

Uso en el SOC, como el usuario del middleware (~30 min con los dos modos):

    cd /opt/tfg/middleware
    sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m \
        tfg_middleware.evaluacion [--salida DIR] [--modo con|sin|ambos] [--solo-metricas]

1. Extracción: cada aviso, con RAG y sin RAG, por `extraccion.contexto`; una línea por aviso y modo
   en `DIR/extracciones.jsonl`, escrita al terminar cada aviso. Si el directorio ya tiene líneas, se
   continúa por donde se quedó (útil si se corta la sesión).
2. Métricas (siempre, o solo ellas con `--solo-metricas`): `DIR/tecnicas.csv` (P, R y F1 por aviso
   y micro por modo), `DIR/iocs.csv` (IoC por patrones frente al STIX, 12 avisos) y
   `DIR/resumen.json`. Las definiciones están en `evaluacion.metricas`.
Códigos de salida: 0 bien, 1 error.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import statistics
import sys
import time
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tfg_middleware.catalogo.carga import RUTA_ATTACK, SHA256_ATTACK, VERSION_ATTACK, cargar_catalogo
from tfg_middleware.catalogo.errores import ErrorCatalogo
from tfg_middleware.catalogo.modelo import Catalogo
from tfg_middleware.evaluacion.metricas import (TIPOS_IOC_PATRONES, Recuento, clave_ioc, comparar, micro,
                                                tecnicas_padre)
from tfg_middleware.extraccion.contexto import extraer_contexto
from tfg_middleware.extraccion.iocs import extraer_iocs
from tfg_middleware.llm.ollama import ClienteOllama, ErrorOllama
from tfg_middleware.rag.__main__ import AVISOS_ICS, REFERENCIAS_CISA, TEXTOS_CISA
from tfg_middleware.rag.logica import RUTA_INDICE, ErrorRag, IndiceRag

registro = logging.getLogger("tfg_middleware.evaluacion")

DIRECTORIO = Path("/opt/tfg/middleware/datos/evaluacion")
MODOS = {"con": "con_rag", "sin": "sin_rag"}


def _leer(ruta: Path) -> list[dict[str, Any]]:
    if not ruta.exists():
        return []
    with ruta.open(encoding="utf-8") as fichero:
        return [json.loads(linea) for linea in fichero if linea.strip()]


def _avisos() -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    """Textos y referencias de los avisos de la evaluación (los 19 con tabla menos los 3 de ICS)."""
    textos = {d["cisa"]["aviso"]: d["texto"]["contenido"] for d in _leer(TEXTOS_CISA)}
    referencias = {d["aviso"]: d for d in _leer(REFERENCIAS_CISA) if d["aviso"] not in AVISOS_ICS}
    if len(referencias) != 16:
        raise ValueError(f"se esperaban 16 avisos en la evaluación y hay {len(referencias)}")
    return textos, referencias


def extraer(salida: Path, modos: list[str], catalogo: Catalogo) -> None:
    cliente = ClienteOllama()
    indice = IndiceRag.cargar(RUTA_INDICE, catalogo, cliente.modelo_embeddings)
    textos, referencias = _avisos()
    fichero = salida / "extracciones.jsonl"
    hechos = {(d["aviso"], d["modo"]) for d in _leer(fichero)}
    for modo in modos:
        for aviso in sorted(referencias):
            if (aviso, modo) in hechos:
                continue
            inicio = time.monotonic()
            contexto = extraer_contexto(textos[aviso], cliente, catalogo, indice if modo == "con_rag" else None)
            documento = {
                "aviso": aviso, "modo": modo, "tecnicas": contexto.tecnicas, "familia": contexto.familia,
                "actor": contexto.actor, "descartes": [asdict(d) for d in contexto.descartes],
                "fragmentos": contexto.fragmentos, "fragmentos_fallidos": contexto.fragmentos_fallidos,
                "segundos_aviso": round(time.monotonic() - inicio, 2), "segundos_chat": contexto.segundos,
                "tokens_entrada": contexto.tokens_entrada, "tokens_salida": contexto.tokens_salida,
                "modelo": cliente.modelo_chat, "num_ctx": cliente.num_ctx,
                "terminado": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            }
            with fichero.open("a", encoding="utf-8") as f:
                f.write(json.dumps(documento, ensure_ascii=False) + "\n")
            print(f"{modo} {aviso}: {len(contexto.tecnicas)} técnicas, {contexto.fragmentos} fragmentos "
                  f"({contexto.fragmentos_fallidos} fallidos), {documento['segundos_aviso']} s", flush=True)


def _percentil(valores: list[float], q: float) -> float:
    ordenados = sorted(valores)
    return ordenados[min(len(ordenados) - 1, int(q * len(ordenados)))] if ordenados else 0.0


def metricas(salida: Path, catalogo: Catalogo) -> dict[str, Any]:
    textos, referencias = _avisos()
    extracciones = _leer(salida / "extracciones.jsonl")
    resumen: dict[str, Any] = {"avisos": len(referencias), "tecnicas": {}, "latencia": {}}

    # --- Técnicas ---------------------------------------------------------------------------------
    filas: list[dict[str, Any]] = []
    fuera_de_referencia: dict[str, list[str]] = {}
    for modo in MODOS.values():
        por_aviso = {d["aviso"]: d for d in extracciones if d["modo"] == modo}
        if not por_aviso:
            continue
        recuentos: list[Recuento] = []
        for aviso in sorted(referencias):
            if aviso not in por_aviso:
                raise ValueError(f"falta la extracción de {aviso} ({modo})")
            ref, fuera = tecnicas_padre(referencias[aviso]["tecnicas"]["referencia"], catalogo)
            if fuera:
                fuera_de_referencia[aviso] = fuera
            pred, _ = tecnicas_padre(por_aviso[aviso]["tecnicas"], catalogo)
            r = comparar(pred, ref)
            recuentos.append(r)
            d = por_aviso[aviso]
            filas.append({"modo": modo, "aviso": aviso, "referencia": len(ref), "predichas": len(pred),
                          "vp": r.vp, "fp": r.fp, "fn": r.fn, "precision": round(r.precision, 4),
                          "exhaustividad": round(r.exhaustividad, 4), "f1": round(r.f1, 4),
                          "familia": d["familia"] or "", "actor": d["actor"] or "", "fragmentos": d["fragmentos"],
                          "fragmentos_fallidos": d["fragmentos_fallidos"], "segundos": d["segundos_aviso"],
                          "fn_tecnicas": " ".join(sorted(ref - pred)), "fp_tecnicas": " ".join(sorted(pred - ref))})
        total = micro(recuentos)
        fila_total = {"modo": modo, "aviso": "TOTAL (micro)", "referencia": total.vp + total.fn,
                      "predichas": total.vp + total.fp, "vp": total.vp, "fp": total.fp, "fn": total.fn,
                      "precision": round(total.precision, 4), "exhaustividad": round(total.exhaustividad, 4),
                      "f1": round(total.f1, 4)}
        filas.append(fila_total)
        segundos = [s for d in por_aviso.values() for s in d["segundos_chat"]]
        fragmentos = sum(d["fragmentos"] for d in por_aviso.values())
        fallidos = sum(d["fragmentos_fallidos"] for d in por_aviso.values())
        resumen["tecnicas"][modo] = {k: fila_total[k] for k in ("vp", "fp", "fn", "precision", "exhaustividad", "f1")}
        resumen["latencia"][modo] = {
            "fragmentos": fragmentos, "fragmentos_fallidos": fallidos,
            "segundos_total": round(sum(d["segundos_aviso"] for d in por_aviso.values()), 1),
            "chat_mediana": round(statistics.median(segundos), 2), "chat_p95": round(_percentil(segundos, 0.95), 2),
            "chat_maximo": round(max(segundos), 2),
            "tokens_entrada_max": max(t for d in por_aviso.values() for t in d["tokens_entrada"]),
            "tokens_salida_max": max(t for d in por_aviso.values() for t in d["tokens_salida"]),
            "descartes": sum(len(d["descartes"]) for d in por_aviso.values()),
        }
    resumen["fuera_de_referencia"] = fuera_de_referencia
    with (salida / "tecnicas.csv").open("w", newline="", encoding="utf-8") as f:
        escritor = csv.DictWriter(f, fieldnames=list(filas[0]))
        escritor.writeheader()
        escritor.writerows(filas)

    # --- IoC por patrones -------------------------------------------------------------------------
    filas_ioc: list[dict[str, Any]] = []
    recuentos_ioc: list[Recuento] = []
    excluidos = 0
    for aviso in sorted(referencias):
        datos_ioc = referencias[aviso]["iocs"]
        if not datos_ioc.get("indicadores_stix"):
            continue  # sin STIX
        presentes = datos_ioc["presentes"]
        stix = {clave_ioc(i["valor"]) for i in presentes if i["tipo"] in TIPOS_IOC_PATRONES}
        excluidos += sum(i["tipo"] not in TIPOS_IOC_PATRONES for i in presentes)
        extraidos = {clave_ioc(i.valor) for i in extraer_iocs(textos[aviso])}
        r = comparar(extraidos, stix)
        recuentos_ioc.append(r)
        filas_ioc.append({"aviso": aviso, "stix_presentes": len(presentes), "referencia": len(stix),
                          "extraidos": len(extraidos), "vp": r.vp, "fp": r.fp, "fn": r.fn,
                          "precision": round(r.precision, 4), "exhaustividad": round(r.exhaustividad, 4)})
    total = micro(recuentos_ioc)
    filas_ioc.append({"aviso": "TOTAL", "stix_presentes": sum(f["stix_presentes"] for f in filas_ioc),
                      "referencia": total.vp + total.fn, "extraidos": total.vp + total.fp, "vp": total.vp,
                      "fp": total.fp, "fn": total.fn, "precision": round(total.precision, 4),
                      "exhaustividad": round(total.exhaustividad, 4)})
    with (salida / "iocs.csv").open("w", newline="", encoding="utf-8") as f:
        escritor = csv.DictWriter(f, fieldnames=list(filas_ioc[0]))
        escritor.writeheader()
        escritor.writerows(filas_ioc)
    resumen["iocs"] = {"avisos": len(recuentos_ioc), **{k: filas_ioc[-1][k] for k in (
        "stix_presentes", "referencia", "extraidos", "vp", "fp", "fn", "precision", "exhaustividad")},
        "excluidos_por_tipo": excluidos}
    (salida / "resumen.json").write_text(json.dumps(resumen, ensure_ascii=False, indent=2), encoding="utf-8")
    return resumen


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tfg_middleware.evaluacion", description=__doc__.splitlines()[0])
    parser.add_argument("--salida", type=Path, help="directorio (por defecto, uno nuevo con la hora en datos/evaluacion)")
    parser.add_argument("--modo", choices=["con", "sin", "ambos"], default="ambos")
    parser.add_argument("--solo-metricas", action="store_true", help="recalcular las métricas sin el LLM")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    salida = args.salida or DIRECTORIO / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    try:
        catalogo = cargar_catalogo(RUTA_ATTACK, sha256_esperado=SHA256_ATTACK, version_esperada=VERSION_ATTACK)
        salida.mkdir(parents=True, exist_ok=True)
        print(f"Directorio: {salida}", flush=True)
        if not args.solo_metricas:
            modos = list(MODOS.values()) if args.modo == "ambos" else [MODOS[args.modo]]
            extraer(salida, modos, catalogo)
        resumen = metricas(salida, catalogo)
        print(json.dumps(resumen, ensure_ascii=False, indent=2))
    except (ErrorOllama, ErrorRag, ErrorCatalogo, OSError, KeyError, ValueError) as error:
        registro.error("%s", error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
