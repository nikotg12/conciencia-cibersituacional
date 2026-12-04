"""Unidades de systemd de las recogidas: horas, Persistent, órdenes y endurecimiento.

ThreatFox y OTX se recogen cada hora; las unidades `tfg-middleware-*` (ciclo de 60 s y carga)
no tienen endurecimiento propio ni se prueban aquí.

Prueba estática del texto de las unidades (sin systemd). `systemd-analyze verify` se pasa en el
SOC al instalarlas (`scripts/instalar_temporizadores.sh`).
"""

from __future__ import annotations

import configparser
from pathlib import Path

import pytest

CARPETA = Path(__file__).parents[1] / "systemd"
FEEDS = {  # unidad → (OnCalendar, orden)
    "tfg-osint-threatfox": ("*-*-* *:10:00", "tfg_middleware.colectores.threatfox --dias 2"),
    "tfg-osint-otx": ("*-*-* *:25:00", "tfg_middleware.colectores.otx --desde-ultima --dias 2"),
    "tfg-osint-cisa-rss": ("*-*-* 20:40:00 Europe/Madrid", "tfg_middleware.colectores.cisa rss"),
}
ENDURECIMIENTO = {
    "User": "tfg-middleware", "Group": "tfg-middleware", "NoNewPrivileges": "true", "ProtectSystem": "strict",
    "ReadWritePaths": "/opt/tfg/middleware/datos/osint", "ProtectHome": "true", "PrivateTmp": "true",
    "PrivateDevices": "true", "CapabilityBoundingSet": "", "RestrictSUIDSGID": "true", "UMask": "0027",
}


def _leer(nombre: str) -> configparser.ConfigParser:
    # strict=False: systemd admite claves repetidas (p. ej., SystemCallFilter) y aquí basta la última.
    c = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",), comment_prefixes=("#",))
    c.optionxform = str  # type: ignore[assignment,method-assign]
    c.read(CARPETA / nombre, encoding="utf-8")
    return c


def test_solo_las_unidades_esperadas() -> None:
    assert sorted(p.name for p in CARPETA.iterdir()) == sorted(
        [f"{u}.service" for u in FEEDS] + [f"{u}.timer" for u in FEEDS] + ["tfg-osint-fallo@.service"]
        + [f"tfg-middleware-{u}.{t}" for u in ("ciclo", "carga") for t in ("service", "timer")])


@pytest.mark.parametrize("unidad", sorted(FEEDS))
def test_temporizador(unidad: str) -> None:
    t = _leer(f"{unidad}.timer")
    calendario, _ = FEEDS[unidad]
    assert t["Timer"]["OnCalendar"] == calendario
    assert t["Timer"]["Persistent"] == "true" and t["Timer"]["Unit"] == f"{unidad}.service"
    assert t["Install"]["WantedBy"] == "timers.target"


@pytest.mark.parametrize("unidad", sorted(FEEDS))
def test_servicio_endurecido(unidad: str) -> None:
    s = _leer(f"{unidad}.service")
    _, orden = FEEDS[unidad]
    assert s["Service"]["ExecStart"] == f"/opt/tfg/middleware/.venv/bin/python -m {orden}"
    assert s["Service"]["Type"] == "oneshot"
    for clave, valor in ENDURECIMIENTO.items():
        assert s["Service"][clave] == valor, clave
    assert s["Unit"]["OnFailure"] == "tfg-osint-fallo@%n.service"
    # Ni escritura fuera de los datos OSINT ni acceso a los secretos de los demás servicios.
    assert "/opt/tfg/elastic" in s["Service"]["InaccessiblePaths"]
    assert "/opt/tfg/wazuh-docker" in s["Service"]["InaccessiblePaths"]


def test_registro_de_fallos_sin_red_ni_secretos() -> None:
    s = _leer("tfg-osint-fallo@.service")
    assert s["Service"]["User"] == "tfg-middleware" and s["Service"]["PrivateNetwork"] == "true"
    assert s["Service"]["ReadWritePaths"] == "/opt/tfg/middleware/datos/registro"
    assert "/opt/tfg/middleware/secretos" in s["Service"]["InaccessiblePaths"]
    assert s["Service"]["ExecStart"] == "/opt/tfg/middleware/scripts/registrar_fallo.sh %i"
