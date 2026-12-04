#!/usr/bin/env bash
# Guarda la clave de API de una fuente OSINT en un fichero que solo puede leer tfg-middleware.
#
# Uso (como root, en el SOC):
#   sudo bash guardar_clave.sh threatfox|otx|tfg_middleware|tfg_middleware_ro
# Si hay terminal, pide la clave sin mostrarla; si no, la lee de la entrada estándar (una línea).
#
# Destino: /opt/tfg/middleware/secretos/<fuente>_clave
#   - directorio root:tfg-middleware 0750 (el middleware lo atraviesa, pero no escribe);
#   - fichero root:tfg-middleware 0440, sin salto de línea final: lo lee el grupo (solo tiene a
#     tfg-middleware), pero el middleware no puede cambiarle los permisos ni reescribirlo.
# La clave nunca se escribe en pantalla ni en el registro: solo su longitud si no tiene el formato
# esperado. El fichero se escribe en un temporal y se mueve al final (no queda a medias).
set -euo pipefail
umask 077

readonly USUARIO="tfg-middleware"
readonly DIRECTORIO="/opt/tfg/middleware/secretos"

registro() { printf '%s [%s] %s\n' "$(date -u +%FT%TZ)" "$1" "$2" >&2; }

if [[ $# -ne 1 ]]; then
    registro ERROR "Uso: $0 threatfox|otx|tfg_middleware|tfg_middleware_ro"
    exit 2
fi

# Formato esperado de cada clave (comprobado con las claves reales: ThreatFox, 48 hexadecimales;
# OTX, 64 hexadecimales). Si no encaja, se detiene: suele ser un error al pegarla.
case "$1" in
    threatfox) PATRON='^[0-9a-f]{48}$' ;;
    otx)       PATRON='^[0-9a-f]{64}$' ;;
    # Contraseña de Elasticsearch de tfg_middleware (reglas de tfg-usuarios.sh).
    tfg_middleware) PATRON='^[A-Za-z0-9][A-Za-z0-9.+-]{11,63}$' ;;
    # Contraseña de tfg_middleware_ro (indexador de Wazuh, solo lectura), mismas reglas.
    tfg_middleware_ro) PATRON='^[A-Za-z0-9][A-Za-z0-9.+-]{11,63}$' ;;
    *) registro ERROR "Fuente desconocida: $1 (threatfox|otx|tfg_middleware|tfg_middleware_ro)"; exit 2 ;;
esac
readonly FUENTE="$1"
readonly DESTINO="${DIRECTORIO}/${FUENTE}_clave"

if [[ $EUID -ne 0 ]]; then
    registro ERROR "Hay que ejecutarlo como root (sudo)"
    exit 2
fi
if ! getent passwd "$USUARIO" >/dev/null; then
    registro ERROR "No existe el usuario ${USUARIO}"
    exit 2
fi

if [[ -t 0 ]]; then
    read -r -s -p "Clave de ${FUENTE} (no se muestra): " CLAVE
    echo >&2
else
    IFS= read -r CLAVE || true
fi
# Quita espacios y retornos de carro que se cuelan al pegar.
CLAVE="${CLAVE//[[:space:]]/}"

if [[ ! "$CLAVE" =~ $PATRON ]]; then
    registro ERROR "La clave no tiene el formato esperado (${#CLAVE} caracteres); no se guarda nada"
    unset CLAVE
    exit 1
fi

install -d -o root -g "$USUARIO" -m 0750 "$DIRECTORIO"
TEMPORAL="$(mktemp "${DIRECTORIO}/.${FUENTE}_clave.XXXXXX")"
trap 'rm -f "$TEMPORAL"' EXIT
printf '%s' "$CLAVE" > "$TEMPORAL"
unset CLAVE
chown "root:${USUARIO}" "$TEMPORAL"
chmod 0440 "$TEMPORAL"
mv -f "$TEMPORAL" "$DESTINO"
trap - EXIT
registro INFO "Clave de ${FUENTE} guardada en ${DESTINO} ($(stat -c '%U:%G %a %s' "$DESTINO") bytes)"
