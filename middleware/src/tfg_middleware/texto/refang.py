"""*Refang* y normalización de textos de CTI, y comprobación de presencia literal.

Los informes escriben los indicadores «desactivados» (*defanged*) para que no se puedan pulsar:
`104.26.2[.]223`, `hxxps://malo[.]example`, `user[@]dominio`. Los IoC del
texto se extraen tras el *refang* (`extraccion.iocs`); la referencia de IoC de CISA se calcula con
`presente` sobre el texto normalizado, y la evaluación compara valores con `normalizar`.

Solo biblioteca estándar. Las sustituciones son deliberadamente conservadoras: únicamente formas
de *defang* habituales entre corchetes, paréntesis o llaves, y `hxxp`/`fxp` al principio de un
esquema.
"""

from __future__ import annotations

import re
import unicodedata

# Punto: [.] (.) {.} [dot] (dot) {dot}, con espacios opcionales dentro.
_PUNTO = re.compile(r"[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]", re.IGNORECASE)
# Dos puntos y «://»: [:] [://]
_DOS_PUNTOS = re.compile(r"\[\s*(:|://)\s*\]")
# Arroba: [@] (@) [at] (at)
_ARROBA = re.compile(r"[\[\(\{]\s*(?:@|at)\s*[\]\)\}]", re.IGNORECASE)
# Esquemas: hxxp, hxxps, hXXp, fxp (solo delante de «:» o de «[:]»)
_ESQUEMA = re.compile(r"\b(hxxp(s?)|fxp)(?=:|\[:)", re.IGNORECASE)
# Barra invertida delante del punto en dominios o IP: malo\.example
_PUNTO_ESCAPADO = re.compile(r"(?<=\w)\\\.(?=\w)")


def refang(texto: str) -> str:
    """Devuelve el texto con los indicadores «reactivados» (`1.2.3[.]4` → `1.2.3.4`)."""
    salida = _PUNTO.sub(".", texto)
    salida = _DOS_PUNTOS.sub(lambda m: m.group(1), salida)
    salida = _ARROBA.sub("@", salida)
    salida = _ESQUEMA.sub(lambda m: ("https" if m.group(2) else "http") if m.group(1)[0] in "hH" else "ftp", salida)
    return _PUNTO_ESCAPADO.sub(".", salida)


def normalizar(texto: str) -> str:
    """Refang + NFKC + minúsculas (`casefold`). La misma función para el texto y para la salida."""
    return unicodedata.normalize("NFKC", refang(texto)).casefold()


def presente(valor: str, texto_normalizado: str) -> bool:
    """¿Aparece `valor` (normalizado igual) en el texto, sin formar parte de otro token?

    Se exige que antes y después no haya un carácter de palabra, `-` ni `.` seguido de palabra,
    para que `1.2.3.4` no case dentro de `11.2.3.45` ni `malo.example` dentro de `nomalo.example`.
    El punto final de una frase sí se admite detrás.
    """
    buscado = normalizar(valor).strip()
    if not buscado:
        return False
    patron = re.compile(r"(?<![\w.-])" + re.escape(buscado) + r"(?![\w-]|\.\w)")
    return patron.search(texto_normalizado) is not None
