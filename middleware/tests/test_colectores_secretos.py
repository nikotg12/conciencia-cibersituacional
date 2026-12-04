"""Lectura de claves: formato, errores sin el valor y representación tachada."""

from __future__ import annotations

from pathlib import Path

import pytest

from tfg_middleware.colectores.errores import ErrorSecreto
from tfg_middleware.colectores.secretos import Secreto, leer_clave

CLAVE_TF = "0123456789abcdef" * 3  # 48 hexadecimales (inventada)
CLAVE_OTX = "fedcba9876543210" * 4  # 64


def _escribir(directorio: Path, fuente: str, contenido: bytes) -> None:
    (directorio / f"{fuente}_clave").write_bytes(contenido)


def test_lee_claves_validas(tmp_path: Path) -> None:
    _escribir(tmp_path, "threatfox", CLAVE_TF.encode())
    _escribir(tmp_path, "otx", CLAVE_OTX.encode() + b"\n")  # un salto final se admite
    assert leer_clave("threatfox", tmp_path).revelar() == CLAVE_TF
    assert leer_clave("otx", tmp_path).revelar() == CLAVE_OTX


def test_lee_del_directorio_de_entorno(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _escribir(tmp_path, "threatfox", CLAVE_TF.encode())
    monkeypatch.setenv("TFG_SECRETOS", str(tmp_path))
    assert leer_clave("threatfox").revelar() == CLAVE_TF


@pytest.mark.parametrize(
    "contenido",
    [
        b"n",  # el fallo real del 2026-11-03
        CLAVE_TF.upper().encode(),
        CLAVE_TF[:-1].encode(),
        (CLAVE_TF + "0").encode(),
        CLAVE_TF.encode() + b"\n\n",
        b" " + CLAVE_TF.encode(),
        CLAVE_TF.encode()[:-2] + "é".encode(),
    ],
)
def test_formato_incorrecto_sin_revelar(tmp_path: Path, contenido: bytes) -> None:
    _escribir(tmp_path, "threatfox", contenido)
    with pytest.raises(ErrorSecreto) as error:
        leer_clave("threatfox", tmp_path)
    texto = str(error.value)
    assert CLAVE_TF not in texto and CLAVE_TF[:20] not in texto


def test_fichero_ausente(tmp_path: Path) -> None:
    with pytest.raises(ErrorSecreto, match="No se puede leer la clave de threatfox"):
        leer_clave("threatfox", tmp_path)


def test_fichero_enorme(tmp_path: Path) -> None:
    _escribir(tmp_path, "threatfox", b"a" * 10000)
    with pytest.raises(ErrorSecreto, match="demasiado grande"):
        leer_clave("threatfox", tmp_path)


def test_fuente_desconocida(tmp_path: Path) -> None:
    with pytest.raises(ErrorSecreto, match="Fuente sin formato"):
        leer_clave("urlhaus", tmp_path)


def test_secreto_no_se_muestra() -> None:
    s = Secreto(CLAVE_TF)
    assert CLAVE_TF not in repr(s)
    assert CLAVE_TF not in str(s)
    assert CLAVE_TF not in f"{s} {s!r} {[s]} {({'k': s})}"
    assert s == Secreto(CLAVE_TF)
