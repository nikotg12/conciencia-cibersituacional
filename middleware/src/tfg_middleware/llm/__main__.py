"""Prueba del cliente de Ollama desde el SOC: versión, digest y latencias.

Uso en el SOC, como el usuario del middleware:

    cd /opt/tfg/middleware
    sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m \
        tfg_middleware.llm [--repeticiones 3] [--tiempo-espera 300]

Escribe la versión de Ollama y el digest de los dos modelos (Tabla C.1); descarga los modelos de
la GPU y hace una petición de chat en frío y varias en caliente con un texto de prueba inventado,
comprobando que todas devuelven lo mismo; después, embeddings de dos textos. Códigos de salida:
0 bien, 1 error (de Ollama o salida distinta entre repeticiones).
"""

from __future__ import annotations

import argparse
import json
import logging
import sys

from tfg_middleware.llm.ollama import TIEMPO_ESPERA, ClienteOllama, ErrorOllama

registro = logging.getLogger("tfg_middleware.llm")

# Solo para esta prueba: el esquema y el prompt definitivos son los de `extraccion.contexto`.
_ESQUEMA_PRUEBA = {
    "type": "object",
    "properties": {
        "tecnicas": {"type": "array", "items": {"type": "string", "pattern": r"^T\d{4}(\.\d{3})?$"}},
        "familia": {"type": ["string", "null"]},
        "actor": {"type": ["string", "null"]},
    },
    "required": ["tecnicas", "familia", "actor"],
}
_SISTEMA_PRUEBA = ("Eres un analista de CTI. Devuelve las técnicas de MITRE ATT&CK Enterprise del texto, "
                   "la familia de malware y el actor, o null si no aparecen.")
_TEXTO_PRUEBA = ("The actor sent spearphishing emails with malicious Word attachments. Opening them ran a "
                 "PowerShell script that installed the ExampleRAT backdoor, which beaconed to its C2 over HTTPS.")


def main(argumentos: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tfg_middleware.llm", description=__doc__.splitlines()[0])
    parser.add_argument("--repeticiones", type=int, default=3, help="peticiones en caliente (por defecto, 3)")
    parser.add_argument("--tiempo-espera", type=float, default=TIEMPO_ESPERA, help="segundos por petición")
    opciones = parser.parse_args(argumentos)
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    cliente = ClienteOllama(tiempo_espera=opciones.tiempo_espera)
    try:
        print(f"Ollama {cliente.version()} en {cliente.url_base}")
        modelos = cliente.modelos()
        for nombre in (cliente.modelo_chat, cliente.modelo_embeddings):
            if nombre not in modelos:
                raise ErrorOllama(f"el modelo {nombre} no está instalado")
            print(f"  {nombre}: sha256:{modelos[nombre]}")

        # Chat: una vez en frío (modelo descargado de la GPU) y varias en caliente.
        cliente.descargar(cliente.modelo_chat)
        salidas = []
        for i in range(1 + opciones.repeticiones):
            r = cliente.chat_json(_SISTEMA_PRUEBA, f"<texto>\n{_TEXTO_PRUEBA}\n</texto>", _ESQUEMA_PRUEBA)
            estado = "frío" if i == 0 else "caliente"
            print(f"chat ({estado}): {r.segundos_total:.2f} s (carga {r.segundos_carga:.2f} s), "
                  f"{r.tokens_entrada} + {r.tokens_salida} tokens → {json.dumps(r.datos, ensure_ascii=False)}")
            salidas.append(r.datos)
        iguales = all(s == salidas[0] for s in salidas)
        print(f"Salidas iguales en las {len(salidas)} peticiones: {'sí' if iguales else 'NO'}")

        # Embeddings: en frío y en caliente.
        cliente.descargar(cliente.modelo_embeddings)
        for estado in ("frío", "caliente"):
            e = cliente.embeddings([_TEXTO_PRUEBA, "Credential dumping from LSASS memory."])
            print(f"embeddings ({estado}): {len(e.vectores)} × {len(e.vectores[0])}, "
                  f"{e.segundos_total:.2f} s (carga {e.segundos_carga:.2f} s)")
    except ErrorOllama as error:
        registro.error("%s", error)
        return 1
    return 0 if iguales else 1


if __name__ == "__main__":
    sys.exit(main())
