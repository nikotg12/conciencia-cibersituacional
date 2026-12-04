#!/usr/bin/env bash
# Instala las unidades de systemd del middleware en el SOC. Ejecutar como root, tras
# `bash scripts/desplegar.sh` desde el anfitrión:
#
#   sudo bash /opt/tfg/middleware/scripts/instalar_temporizadores.sh            # instala, NO activa
#   sudo bash /opt/tfg/middleware/scripts/instalar_temporizadores.sh --activar  # además, activa los temporizadores
#   sudo bash /opt/tfg/middleware/scripts/instalar_temporizadores.sh --desactivar
#
# Copia middleware/systemd/*.service y *.timer a /etc/systemd/system (0644, root), crea
# datos/registro/ (tfg-middleware 0750), comprueba las unidades con `systemd-analyze verify` y
# recarga systemd. Por defecto los temporizadores no se activan.
set -euo pipefail

readonly ORIGEN="/opt/tfg/middleware/systemd"
readonly DESTINO="/etc/systemd/system"
readonly REGISTRO="/opt/tfg/middleware/datos/registro"
# Recogidas, más el ciclo de alertas y correlación (60 s) y la carga de indicadores (cada hora).
readonly TEMPORIZADORES=(tfg-osint-threatfox.timer tfg-osint-otx.timer tfg-osint-cisa-rss.timer
                        tfg-middleware-ciclo.timer tfg-middleware-carga.timer)

[[ $EUID -eq 0 ]] || { echo "Ejecutar como root" >&2; exit 1; }
modo="${1:-instalar}"

if [[ "$modo" == "--desactivar" ]]; then
  systemctl disable --now "${TEMPORIZADORES[@]}"
  systemctl list-timers 'tfg-*' --all --no-pager
  exit 0
fi

install -d -o tfg-middleware -g tfg-middleware -m 0750 "$REGISTRO"
for f in "$ORIGEN"/*.service "$ORIGEN"/*.timer; do
  install -o root -g root -m 0644 "$f" "$DESTINO/$(basename "$f")"
done
systemctl daemon-reload
# verify avisa también de unidades ajenas que estén mal; solo se mira lo nuestro.
systemd-analyze verify "$DESTINO"/tfg-osint-threatfox.service "$DESTINO"/tfg-osint-otx.service \
  "$DESTINO"/tfg-osint-cisa-rss.service "$DESTINO"/tfg-middleware-ciclo.service "$DESTINO"/tfg-middleware-carga.service \
  tfg-osint-fallo@tfg-osint-otx.service.service "${TEMPORIZADORES[@]/#/$DESTINO/}" \
  2>&1 | grep -E 'tfg-(osint|middleware)' || echo "systemd-analyze verify: sin avisos en las unidades tfg-*"

if [[ "$modo" == "--activar" ]]; then
  systemctl enable --now "${TEMPORIZADORES[@]}"
fi
systemctl list-timers 'tfg-*' --all --no-pager
