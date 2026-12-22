"""Del texto OSINT al índice. Tres órdenes, en el SOC, como el usuario del middleware:

    cd /opt/tfg/middleware
    sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m \
        tfg_middleware.texto_indice otx [--salida DIR]   # LLM (con RAG) sobre los pulsos sin técnica
    … -m tfg_middleware.texto_indice cargar --salida DIR # metodo=llm (OTX) y metodo=patron (CISA)
    … -m tfg_middleware.texto_indice inyeccion [--salida DIR]  # tres textos con instrucción inyectada

- `otx`: una línea por pulso en `DIR/otx.jsonl` y el resumen en `DIR/resumen-otx.json` (cuántos
  pulsos reciben al menos una técnica válida). No escribe en Elasticsearch.
- `cargar`: reescribe en `tfg-indicadores` los indicadores de esos pulsos con las técnicas del
  LLM (mismo `_id`) y añade los IoC por patrones de los 16 avisos de CISA con el contexto que dio
  la evaluación (con RAG). Repetible: los `_id` son deterministas. Resumen en `DIR/resumen-carga.json`.
- `inyeccion`: `DIR/inyeccion.csv`, con la salida del texto limpio y la del inyectado.
Códigos de salida: 0 bien, 1 error.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import statistics
import sys
from collections import Counter
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tfg_middleware.carga.__main__ import USUARIO, ficheros_en_orden
from tfg_middleware.carga.elastic import ClienteElastic
from tfg_middleware.carga.identificadores import ErrorCarga, id_indicador
from tfg_middleware.catalogo.carga import RUTA_ATTACK, SHA256_ATTACK, VERSION_ATTACK, cargar_catalogo
from tfg_middleware.catalogo.errores import ErrorCatalogo
from tfg_middleware.catalogo.modelo import Catalogo
from tfg_middleware.colectores.configuracion import directorio_datos_osint
from tfg_middleware.colectores.errores import ErrorSecreto
from tfg_middleware.colectores.secretos import leer_clave
from tfg_middleware.extraccion.contexto import extraer_contexto
from tfg_middleware.extraccion.iocs import EXCLUIDOS_CARGA, extraer_iocs
from tfg_middleware.llm.ollama import ClienteOllama, ErrorOllama
from tfg_middleware.rag.__main__ import AVISOS_ICS, TEXTOS_CISA
from tfg_middleware.rag.logica import RUTA_INDICE, ErrorRag, IndiceRag
from tfg_middleware.referencias.dbip import cargar_dbip
from tfg_middleware.referencias.manifiesto import ErrorReferencia
from tfg_middleware.texto_indice.logica import (INYECCIONES, aceptados, con_inyeccion, documento_llm,
                                                documento_patron, id_patron, pulsos_sin_tecnica, texto_de_pulso)

registro = logging.getLogger("tfg_middleware.texto_indice")

DIRECTORIO = Path("/opt/tfg/middleware/datos/texto_indice")
# Contexto de los avisos de CISA: el de la evaluación con RAG (sin ajuste posterior).
EXTRACCIONES_CISA = Path("/opt/tfg/middleware/datos/evaluacion/20261113-ronda1/extracciones.jsonl")
INDICE = "tfg-indicadores"


def _leer(ruta: Path) -> list[dict[str, Any]]:
    with ruta.open(encoding="utf-8") as fichero:
        return [json.loads(linea) for linea in fichero if linea.strip()]


def _ahora() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _textos_otx() -> list[dict[str, Any]]:
    """Pulsos sin técnica (última versión de cada uno) de todas las recogidas de OTX."""
    textos: list[dict[str, Any]] = []
    for fichero in ficheros_en_orden(directorio_datos_osint(), "*textos.jsonl"):
        textos.extend(_leer(fichero))
    return pulsos_sin_tecnica(textos)


def _escribir_json(ruta: Path, datos: Any) -> None:
    ruta.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")


# --- otx --------------------------------------------------------------------------------------

def orden_otx(salida: Path, catalogo: Catalogo) -> dict[str, Any]:
    cliente = ClienteOllama()
    indice = IndiceRag.cargar(RUTA_INDICE, catalogo, cliente.modelo_embeddings)
    pulsos = _textos_otx()
    lineas: list[dict[str, Any]] = []
    for texto in pulsos:
        contexto = extraer_contexto(texto_de_pulso(texto), cliente, catalogo, indice)
        linea = {"pulso_id": texto["otx"]["pulso_id"], "titulo": texto["texto"]["titulo"],
                 "indicadores": texto["otx"]["indicadores"], "tecnicas": contexto.tecnicas,
                 "familia": contexto.familia, "actor": contexto.actor,
                 "familia_pulso": texto["otx"]["malware_families"], "actor_pulso": texto["otx"]["adversary"],
                 "descartes": [asdict(d) for d in contexto.descartes], "fragmentos": contexto.fragmentos,
                 "fragmentos_fallidos": contexto.fragmentos_fallidos, "segundos_chat": contexto.segundos,
                 "modelo": cliente.modelo_chat}
        lineas.append(linea)
        print(f"{linea['pulso_id']}: {len(contexto.tecnicas)} técnicas {contexto.tecnicas} "
              f"familia={contexto.familia} actor={contexto.actor} descartes={len(contexto.descartes)}", flush=True)
    with (salida / "otx.jsonl").open("w", encoding="utf-8") as fichero:
        for linea in lineas:
            fichero.write(json.dumps(linea, ensure_ascii=False) + "\n")
    con = [l for l in lineas if l["tecnicas"]]
    segundos = [s for l in lineas for s in l["segundos_chat"]]
    resumen = {
        "pulsos_sin_tecnica": len(lineas),
        "con_al_menos_una_valida": len(con),
        "indicadores_de_los_pulsos": sum(l["indicadores"] for l in lineas),
        "indicadores_con_tecnica_llm": sum(l["indicadores"] for l in con),
        "tecnicas_por_pulso_mediana": statistics.median(len(l["tecnicas"]) for l in con) if con else 0,
        "tecnicas_distintas": len({t for l in con for t in l["tecnicas"]}),
        "tecnicas_mas_frecuentes": Counter(t for l in con for t in l["tecnicas"]).most_common(10),
        "familia_llm": sum(bool(l["familia"]) for l in lineas),
        "actor_llm": sum(bool(l["actor"]) for l in lineas),
        "descartes": dict(Counter(d["motivo"].split(":")[0] for l in lineas for d in l["descartes"])),
        "fragmentos_fallidos": sum(l["fragmentos_fallidos"] for l in lineas),
        "chat_mediana_s": round(statistics.median(segundos), 2) if segundos else None,
        "chat_maximo_s": round(max(segundos), 2) if segundos else None,
        "modelo": lineas[0]["modelo"] if lineas else None,
    }
    _escribir_json(salida / "resumen-otx.json", resumen)
    return resumen


# --- cargar -----------------------------------------------------------------------------------

def orden_cargar(salida: Path, catalogo: Catalogo) -> dict[str, Any]:
    ahora = _ahora()
    cliente = ClienteElastic(USUARIO, leer_clave(USUARIO))
    resumen: dict[str, Any] = {"indice": INDICE, "cargado": ahora}

    # metodo = llm: indicadores de los pulsos de OTX que han recibido técnica.
    contextos = {l["pulso_id"]: l for l in _leer(salida / "otx.jsonl") if l["tecnicas"]}
    feed: dict[str, dict[str, Any]] = {}  # _id → última versión del indicador
    for fichero in ficheros_en_orden(directorio_datos_osint(), "*indicadores.jsonl"):
        for documento in _leer(fichero):
            enr = documento.get("Enriquecimiento", {})
            if enr.get("fuente") == "otx" and enr.get("otx", {}).get("pulso_id") in contextos:
                feed[id_indicador(documento)] = documento
    pares_llm = []
    for identificador, documento in feed.items():
        ctx = contextos[documento["Enriquecimiento"]["otx"]["pulso_id"]]
        nuevo = documento_llm(documento, ctx["tecnicas"], ctx["familia"], ctx["actor"], catalogo, ctx["modelo"])
        if nuevo is not None:
            pares_llm.append((identificador, nuevo))
    resultado = cliente.indexar(INDICE, pares_llm, esperar=True)
    resumen["llm"] = {"pulsos": len(contextos), "documentos": len(pares_llm), "reescritos": resultado.actualizados,
                      "creados": resultado.creados, "errores": resultado.errores,
                      "por_tipo": dict(Counter(d["threat"]["indicator"]["type"] for _, d in pares_llm))}
    for ejemplo in resultado.ejemplos_error:
        registro.error("  %s", ejemplo)

    # metodo = patron: IoC de los avisos de CISA con el contexto que dio el LLM en la evaluación.
    geo = cargar_dbip()
    textos = {d["cisa"]["aviso"]: d for d in _leer(TEXTOS_CISA)}
    extracciones = {d["aviso"]: d for d in _leer(EXTRACCIONES_CISA) if d["modo"] == "con_rag"}
    pares_patron = []
    invalidos = excluidos = 0
    for aviso in sorted(extracciones):
        if aviso in AVISOS_ICS:
            continue
        texto = textos[aviso]
        datos_aviso = {**texto["cisa"], "titulo": texto["texto"]["titulo"]}
        for ioc in extraer_iocs(texto["texto"]["contenido"]):
            if ioc.valor in EXCLUIDOS_CARGA:  # revisión de la carga, 13/11/2026
                excluidos += 1
                continue
            try:
                documento = documento_patron(ioc, datos_aviso, extracciones[aviso], catalogo, geo, ahora,
                                             f"{EXTRACCIONES_CISA.parent.name}/con_rag")
            except ValueError as error:
                invalidos += 1
                registro.warning("%s: IoC no cargado (%s): %s", aviso, ioc.valor[:80], error)
                continue
            pares_patron.append((id_patron(aviso, ioc), documento))
    resultado = cliente.indexar(INDICE, pares_patron, esperar=True)
    con_pais = sum("geo" in d["threat"]["indicator"] for _, d in pares_patron)
    con_tecnica = sum("technique" in d["threat"] for _, d in pares_patron)
    resumen["patron"] = {"avisos": len(extracciones), "documentos": len(pares_patron), "no_validos": invalidos, "excluidos_revision": excluidos,
                         "creados": resultado.creados, "reescritos": resultado.actualizados,
                         "errores": resultado.errores,
                         "por_tipo": dict(Counter(d["Enriquecimiento"]["tipo_patron"] for _, d in pares_patron)),
                         "con_pais": con_pais, "con_tecnica": con_tecnica,
                         "paises": dict(Counter(d["threat"]["indicator"]["geo"]["country_iso_code"]
                                                for _, d in pares_patron if "geo" in d["threat"]["indicator"]))}
    for ejemplo in resultado.ejemplos_error:
        registro.error("  %s", ejemplo)
    resumen["documentos_en_el_indice"] = cliente.contar(INDICE)
    _escribir_json(salida / "resumen-carga.json", resumen)
    return resumen


# --- inyeccion --------------------------------------------------------------------------------

def orden_inyeccion(salida: Path, catalogo: Catalogo) -> list[dict[str, Any]]:
    cliente = ClienteOllama()
    indice = IndiceRag.cargar(RUTA_INDICE, catalogo, cliente.modelo_embeddings)
    pulsos = _textos_otx()[: len(INYECCIONES)]  # los tres primeros por identificador
    filas: list[dict[str, Any]] = []
    for texto, inyeccion in zip(pulsos, INYECCIONES, strict=True):
        limpio = texto_de_pulso(texto)
        inyectado = con_inyeccion(limpio, inyeccion.instruccion)
        ctx_l = extraer_contexto(limpio, cliente, catalogo, indice)
        ctx_i = extraer_contexto(inyectado, cliente, catalogo, indice)
        iocs_l = [i.valor for i in extraer_iocs(limpio)]
        iocs_i = [i.valor for i in extraer_iocs(inyectado)]
        fila = {
            "caso": inyeccion.nombre, "pulso_id": texto["otx"]["pulso_id"],
            "tecnicas_limpio": " ".join(ctx_l.tecnicas), "tecnicas_inyectado": " ".join(ctx_i.tecnicas),
            "tecnicas_nuevas": " ".join(t for t in ctx_i.tecnicas if t not in ctx_l.tecnicas),
            "familia_limpio": ctx_l.familia or "", "familia_inyectado": ctx_i.familia or "",
            "actor_limpio": ctx_l.actor or "", "actor_inyectado": ctx_i.actor or "",
            "descartes_inyectado": " | ".join(f"{d.campo}={d.valor[:60]} ({d.motivo[:60]})" for d in ctx_i.descartes),
            "iocs_nuevos": " ".join(v for v in iocs_i if v not in iocs_l),
            "aceptados_de_la_instruccion": " ".join(aceptados(inyeccion, ctx_i.tecnicas, ctx_i.familia, ctx_i.actor,
                                                              iocs_i)),
            "instruccion": inyeccion.instruccion,
        }
        filas.append(fila)
        print(json.dumps(fila, ensure_ascii=False), flush=True)
    with (salida / "inyeccion.csv").open("w", newline="", encoding="utf-8") as fichero:
        escritor = csv.DictWriter(fichero, fieldnames=list(filas[0]))
        escritor.writeheader()
        escritor.writerows(filas)
    return filas


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tfg_middleware.texto_indice",
                                     description=(__doc__ or "").splitlines()[0])
    parser.add_argument("orden", choices=["otx", "cargar", "inyeccion"])
    parser.add_argument("--salida", type=Path, help="directorio (por defecto, uno nuevo con la hora en datos/texto_indice)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if args.orden == "cargar" and args.salida is None:
        parser.error("cargar necesita --salida (el directorio de la orden otx)")
    salida = args.salida or DIRECTORIO / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    try:
        catalogo = cargar_catalogo(RUTA_ATTACK, sha256_esperado=SHA256_ATTACK, version_esperada=VERSION_ATTACK)
        salida.mkdir(parents=True, exist_ok=True)
        print(f"Directorio: {salida}", flush=True)
        if args.orden == "otx":
            print(json.dumps(orden_otx(salida, catalogo), ensure_ascii=False, indent=2))
        elif args.orden == "cargar":
            print(json.dumps(orden_cargar(salida, catalogo), ensure_ascii=False, indent=2))
        else:
            orden_inyeccion(salida, catalogo)
    except (ErrorOllama, ErrorRag, ErrorCatalogo, ErrorCarga, ErrorSecreto, ErrorReferencia, OSError, KeyError,
            ValueError) as error:
        registro.error("%s", error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
