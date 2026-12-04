"""Uso especial de IANA: bloque más específico, notas «[n]», varios bloques por fila y los registros reales."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tfg_middleware.referencias import FICHEROS_IANA, ErrorReferencia, UsoEspecial, bloques_de_csv, cargar_uso_especial

CABECERA = ("Address Block,Name,RFC,Allocation Date,Termination Date,Source,Destination,Forwardable,"
            "Globally Reachable,Reserved-by-Protocol\n")


def test_bloque_mas_especifico_y_notas() -> None:
    v6 = CABECERA + (
        "2001::/23,IETF Protocol Assignments,[RFC 2928],2000-09,N/A,False [1],False [1],False [1],False [1],False\n"
        "2001::/32,TEREDO,[RFC 4380],2006-01,N/A,True,True,True,N/A [2],False\n"
        "2001:4:112::/48,AS112-v6,[RFC 7535],2014-12,N/A,True,True,True,True,False\n"
        "2001:10::/28,Deprecated (previously ORCHID),[RFC 4843],2007-03,2014-03,,,,,\n"
    )
    v4 = CABECERA + (
        '"192.0.0.170/32, 192.0.0.171/32",NAT64/DNS64 Discovery,x,2013-02,N/A,False,False,False,False,True\n'
        "192.0.0.0/24 [2],IETF Protocol Assignments,x,2010-01,N/A,False,False,False,False,False\n"
        "192.0.0.9/32,Port Control Protocol Anycast,[RFC 7723],2015-10,N/A,True,True,True,True,False\n"
    )
    u = UsoEspecial(bloques_de_csv(v4) + bloques_de_csv(v6))
    assert u.bloques == 8
    assert u.es_especial("2001:1::5")  # solo en 2001::/23 (False [1])
    assert not u.es_especial("2001:4:112::1")  # AS112-v6 (True) dentro de 2001::/23
    assert not u.es_especial("2001::1")  # Teredo: N/A → no se trata como especial
    assert not u.es_especial("2001:10::1")  # obsoleto, campo vacío
    assert u.es_especial("192.0.0.171") and u.es_especial("192.0.0.1")
    assert not u.es_especial("192.0.0.9")  # más específico y alcanzable
    assert not u.es_especial("8.8.8.8")


def test_csv_no_valido() -> None:
    with pytest.raises(ErrorReferencia, match="columnas"):
        bloques_de_csv("a,b\n1,2\n")
    with pytest.raises(ErrorReferencia, match="bloque no válido"):
        bloques_de_csv(CABECERA + "10.0.0.0/33,x,x,x,x,x,x,x,False,x\n")
    with pytest.raises(ErrorReferencia, match="vacío"):
        bloques_de_csv(CABECERA)


REFERENCIAS = Path(os.environ.get("TFG_REFERENCIAS") or "/opt/tfg/middleware/datos/referencias")


@pytest.mark.skipif(not all((REFERENCIAS / f).exists() for f in FICHEROS_IANA), reason="registros de IANA no disponibles")
def test_registros_reales_congelados() -> None:
    u = cargar_uso_especial(REFERENCIAS)
    especiales = ["10.10.10.20", "10.0.2.15", "127.0.0.1", "169.254.1.1", "192.168.1.1", "100.64.0.1",
                  "192.0.2.1", "198.51.100.1", "203.0.113.1", "240.0.0.1", "255.255.255.255", "0.1.2.3",
                  "::1", "fe80::1", "fd00::1", "2001:db8::1", "3fff::1", "::ffff:8.8.8.8"]
    globales = ["8.8.8.8", "1.1.1.1", "192.0.0.9", "192.31.196.1", "2a00:1450::1", "2001:4:112::1", "2002::1"]
    assert [ip for ip in especiales if not u.es_especial(ip)] == []
    assert [ip for ip in globales if u.es_especial(ip)] == []
