"""Genera el suricata.yaml del TFG a partir del de la imagen (edición textual).

Uso: python3 tfg_suricata_yaml.py <origen> <destino>
Falla si algún cambio no encuentra exactamente su línea, para no aplicar
una configuración a medias si cambia el fichero de la imagen.
"""
import re
import sys

src, dst = sys.argv[1], sys.argv[2]
lines = open(src, encoding="utf-8").read().split("\n")


def sustituir(patron: str, nuevo: str) -> None:
    idx = [i for i, l in enumerate(lines) if re.fullmatch(patron, l)]
    if len(idx) != 1:
        sys.exit(f"patrón {patron!r}: {len(idx)} coincidencias")
    lines[idx[0]] = nuevo


# 1. Redes: solo el SOC y la víctima son propios; Kali queda como externa.
sustituir(r'    HOME_NET: "\[192\.168\.0\.0/16,10\.0\.0\.0/8,172\.16\.0\.0/12\]"',
          '    HOME_NET: "[10.10.10.10/32,10.10.10.20/32]"  # TFG')

# 2. Estadísticas cada 60 s (no 8 s): bastan para vigilar los descartes.
sustituir(r"  interval: 8", "  interval: 60  # TFG")

# 3. Sin fast.log: las alertas solo van a eve.json.
i = lines.index("  - fast:")
assert lines[i + 1] == "      enabled: yes"
lines[i + 1] = "      enabled: no  # TFG"

# 4. eve.json solo con alertas (con metadatos de flujo y de aplicación,
#    sin carga útil). Se sustituye toda la lista types del eve-log.
ini = lines.index("  - eve-log:")
t = next(i for i in range(ini, len(lines)) if lines[i] == "      types:")
fin = next(i for i in range(t + 1, len(lines)) if re.match(r"  - [a-z-]+:", lines[i]))
lines[t:fin] = [
    "      # TFG: solo alertas. El resto de tipos (flow, dns, http, tls, anomaly…)",
    "      # no llega al sistema: Wazuh no genera alertas con ellos.",
    "      types:",
    "        - alert:",
    "            metadata:",
    "              app-layer: true",
    "              flow: true",
    "              rule:",
    "                metadata: true",
    "                raw: false",
    "            tagged-packets: yes",
    "",
]

# 5. Captura AF_PACKET en la NIC de tfg-lab, con 2 hilos (el tráfico es escaso).
i = lines.index("af-packet:") + 1
assert lines[i] == "  - interface: eth0"
lines[i] = "  - interface: enp0s8  # TFG"
assert lines[i + 2] == "    #threads: auto"
lines[i + 2] = "    threads: 2  # TFG"

open(dst, "w", encoding="utf-8").write("\n".join(lines))
print("suricata.yaml generado")
