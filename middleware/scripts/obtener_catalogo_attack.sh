#!/usr/bin/env bash
# Descarga y verifica el catálogo MITRE ATT&CK Enterprise 19.2 (STIX 2.1 oficial).
#
# El STIX (53,8 MB) no se guarda en el repositorio: este guion lo obtiene de la URL oficial
# y comprueba su SHA256. Si el resumen no coincide, borra lo descargado y termina con error,
# sin dejar ningún fichero a medias en el destino.
#
# Uso (como root, en el SOC):
#   sudo bash obtener_catalogo_attack.sh [directorio_destino]
# Por defecto: /opt/tfg/middleware/datos/attack
#
# Si el fichero ya existe en el destino, solo lo verifica (no descarga nada).
set -euo pipefail

readonly VERSION="19.2"
readonly FICHERO="enterprise-attack-${VERSION}.json"
readonly URL="https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/${FICHERO}"
readonly SHA256_ESPERADO="dc1639caa5501d720e280cf1cbd8fbe009884a0c9b3e6e9ed9d0c25166c3d8f4"
readonly GRUPO="tfg-middleware"   # grupo del usuario propio del middleware (lectura)

DESTINO="${1:-/opt/tfg/middleware/datos/attack}"
RUTA="${DESTINO}/${FICHERO}"

registro() { printf '%s [%s] %s\n' "$(date -u +%FT%TZ)" "$1" "$2" >&2; }

# Devuelve 0 si el fichero dado tiene el SHA256 esperado.
verificar() {
    local calculado
    calculado="$(sha256sum "$1" | cut -d' ' -f1)"
    if [[ "$calculado" == "$SHA256_ESPERADO" ]]; then
        registro INFO "SHA256 correcto: ${calculado} ($1)"
        return 0
    fi
    registro ERROR "SHA256 incorrecto en $1: esperado ${SHA256_ESPERADO}, calculado ${calculado}"
    return 1
}

if [[ ! -d "$DESTINO" ]]; then
    registro ERROR "No existe el directorio de destino: ${DESTINO}"
    exit 2
fi

if [[ -e "$RUTA" ]]; then
    registro INFO "Ya existe ${RUTA}; solo se verifica"
    verificar "$RUTA" || exit 1
    exit 0
fi

# Descarga a un temporal del mismo directorio, para que el «mv» final sea atómico.
TEMPORAL="$(mktemp "${DESTINO}/.${FICHERO}.XXXXXX")"
trap 'rm -f "$TEMPORAL"' EXIT

registro INFO "Descargando ${URL}"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
     --retry 3 --output "$TEMPORAL" "$URL"

if ! verificar "$TEMPORAL"; then
    registro ERROR "Se descarta la descarga; no se escribe nada en ${DESTINO}"
    exit 1
fi

# Propietario root y lectura para el grupo del middleware, si existe.
if getent group "$GRUPO" >/dev/null; then
    chown "root:${GRUPO}" "$TEMPORAL"
fi
chmod 0640 "$TEMPORAL"
mv "$TEMPORAL" "$RUTA"
trap - EXIT
registro INFO "Catálogo ATT&CK ${VERSION} guardado en ${RUTA}"
