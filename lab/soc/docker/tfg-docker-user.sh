#!/bin/sh
# TFG — reglas de la cadena DOCKER-USER en tfg-soc (/usr/local/sbin/tfg-docker-user.sh).
#
# Docker activa net.ipv4.ip_forward para sus redes. Para que el SOC siga sin
# encaminar entre tfg-lab (enp0s8) y la NAT (enp0s3), DOCKER-USER, que Docker
# evalúa antes que sus propias reglas, solo deja pasar:
#   - desde tfg-lab: conexiones dirigidas a 10.10.10.10 y redirigidas (DNAT) a un
#     puerto publicado de un contenedor (1514/1515 del gestor de Wazuh);
#   - hacia tfg-lab: solo las respuestas de esas conexiones.
# Todo lo demás que entre o salga por enp0s8 en FORWARD se descarta (y se registra).
# Se ejecuta antes de que arranque Docker (tfg-docker-user.service); Docker no
# vacía DOCKER-USER, solo la crea si no existe.
set -eu

LAB=enp0s8
SOC_LAB_IP=10.10.10.10

iptables -w -N DOCKER-USER 2>/dev/null || true
iptables -w -F DOCKER-USER

iptables -w -A DOCKER-USER -i "$LAB" -m conntrack --ctstate DNAT --ctorigdst "$SOC_LAB_IP" -j RETURN
iptables -w -A DOCKER-USER -i "$LAB" -m limit --limit 10/min -j LOG --log-prefix "TFG-FWD-DROP-IN: "
iptables -w -A DOCKER-USER -i "$LAB" -j DROP
iptables -w -A DOCKER-USER -o "$LAB" -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
iptables -w -A DOCKER-USER -o "$LAB" -m limit --limit 10/min -j LOG --log-prefix "TFG-FWD-DROP-OUT: "
iptables -w -A DOCKER-USER -o "$LAB" -j DROP
iptables -w -A DOCKER-USER -j RETURN
