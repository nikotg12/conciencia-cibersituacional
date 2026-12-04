#!/usr/bin/env bash
# Registro de fallos de los temporizadores. Lo lanza tfg-osint-fallo@.service
# (OnFailure= de cada servicio tfg-osint-*), como tfg-middleware.
#
# Uso: registrar_fallo.sh <unidad>      p. ej., tfg-osint-otx.service
#
# Añade una línea JSON a /opt/tfg/middleware/datos/registro/fallos.jsonl con la hora UTC, la
# unidad, el resultado y el código de salida (de `systemctl show`). El detalle del error está en
# el diario: `journalctl -u <unidad>` (como root) y en el `.meta.json` del colector, si llegó a
# escribirlo. Este fichero no entra en el manifiesto de datos OSINT: es un registro operativo.
set -euo pipefail

readonly REGISTRO="/opt/tfg/middleware/datos/registro/fallos.jsonl"
unidad="${1:-}"
# Solo nombres de las unidades propias: así el valor va al JSON sin necesidad de escaparlo.
if [[ ! "$unidad" =~ ^tfg-osint-[a-z-]+\.service$ ]]; then
  echo "Unidad no admitida: ${unidad@Q}" >&2
  exit 2
fi

campo() { systemctl show --value -p "$1" "$unidad" 2>/dev/null | tr -cd '[:alnum:] :._+-' || true; }
resultado=$(campo Result)
estado=$(campo ExecMainStatus)
inicio=$(campo ExecMainStartTimestamp)
fin=$(campo ExecMainExitTimestamp)

printf '{"registrado":"%s","unidad":"%s","resultado":"%s","codigo_salida":"%s","inicio":"%s","fin":"%s"}\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$unidad" "$resultado" "$estado" "$inicio" "$fin" >> "$REGISTRO"
echo "Fallo de $unidad registrado en $REGISTRO (resultado=$resultado, código=$estado)"
