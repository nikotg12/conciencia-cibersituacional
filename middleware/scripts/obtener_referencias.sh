#!/usr/bin/env bash
# Descarga y congela las referencias (geolocalización y cota superior de la precisión).
#
#   - DB-IP IP to Country Lite 2026-11 (CSV, CC BY 4.0), comprobado con el SHA1 que publica DB-IP;
#   - registros de direcciones de uso especial de IANA (IPv4 e IPv6);
#   - rangos de CDN: Cloudflare (API), Amazon (ip-ranges.json, de donde sale CloudFront) y Fastly;
#   - lista Tranco 94P72 (1 millón de dominios, creada el 2026-11-07) y sus metadatos.
#
# Las referencias no van al repositorio. Se descargan una sola vez («congelar») y desde entonces
# solo se verifican contra MANIFIESTO.sha256, cuyo propio SHA256 se fija abajo.
#
# Uso (como root, en el SOC):
#   sudo bash obtener_referencias.sh congelar  [directorio]   # el directorio no debe existir
#   sudo bash obtener_referencias.sh verificar [directorio]
# Por defecto: /opt/tfg/middleware/datos/referencias
set -euo pipefail
umask 027

# User-Agent genérico del middleware (el mismo en todos los colectores; sin datos personales).
readonly AGENTE="tfg-middleware/0.1 (TFG academico, recogida OSINT)"
readonly GRUPO="tfg-middleware"
readonly DBIP_MES="2026-11"
readonly DBIP_SHA1="e2061015c43ec91c94a12191a6a613279eb94c0c"   # publicado en db-ip.com
readonly TRANCO_ID="94P72"
# SHA256 de MANIFIESTO.sha256 tras congelar (2026-11-08). Vacío = aún no congelado.
readonly MANIFIESTO_SHA256="3404b4af3fa82cf33766c67c1ef9fcd241892c3b3b3a7876723f0cb776d13f53"

# fichero|URL, en el orden en que se descargan.
readonly FUENTES=(
    "dbip-country-lite-${DBIP_MES}.csv.gz|https://download.db-ip.com/free/dbip-country-lite-${DBIP_MES}.csv.gz"
    "iana-ipv4-special-registry-1.csv|https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv"
    "iana-ipv6-special-registry-1.csv|https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv"
    "cloudflare-ips.json|https://api.cloudflare.com/client/v4/ips"
    "aws-ip-ranges.json|https://ip-ranges.amazonaws.com/ip-ranges.json"
    "fastly-public-ip-list.json|https://api.fastly.com/public-ip-list"
    "tranco-${TRANCO_ID}.json|https://tranco-list.eu/api/lists/id/${TRANCO_ID}"
    "tranco-${TRANCO_ID}-1000000.csv|https://tranco-list.eu/download/${TRANCO_ID}/1000000"
)

registro() { printf '%s [%s] %s\n' "$(date -u +%FT%TZ)" "$1" "$2" >&2; }

# Valor de una cabecera HTTP (sin distinguir mayúsculas) en un fichero de cabeceras de curl.
cabecera() { awk -v c="$1" 'tolower($1)==tolower(c)":" {sub(/^[^:]*:[ \t]*/,""); sub(/\r$/,""); v=$0} END{print v}' "$2"; }

congelar() {
    local destino="$1"
    if [[ -e "$destino" ]]; then
        registro ERROR "Ya existe ${destino}: las referencias se congelan una sola vez (usar «verificar»)"
        exit 1
    fi
    local padre temporal
    padre="$(dirname "$destino")"
    temporal="$(mktemp -d "${padre}/.referencias.XXXXXX")"
    trap 'rm -rf "$temporal"' EXIT

    printf 'fichero\turl\tdescargado_utc\tlast_modified\tetag\n' > "${temporal}/FUENTES.tsv"
    local entrada fichero url cabeceras
    for entrada in "${FUENTES[@]}"; do
        fichero="${entrada%%|*}"
        url="${entrada#*|}"
        cabeceras="${temporal}/.cabeceras"
        registro INFO "Descargando ${url}"
        curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 \
             --max-time 600 --user-agent "$AGENTE" --dump-header "$cabeceras" \
             --output "${temporal}/${fichero}" "$url"
        printf '%s\t%s\t%s\t%s\t%s\n' "$fichero" "$url" "$(date -u +%FT%TZ)" \
            "$(cabecera last-modified "$cabeceras")" "$(cabecera etag "$cabeceras")" >> "${temporal}/FUENTES.tsv"
        rm -f "$cabeceras"
    done

    # DB-IP publica MD5 y SHA1 de cada versión, calculados sobre el CSV descomprimido (no sobre el
    # .gz; comprobado el 2026-11-08): si no coincide, no se congela nada.
    local sha1
    gzip -t "${temporal}/dbip-country-lite-${DBIP_MES}.csv.gz"
    sha1="$(gzip -dc "${temporal}/dbip-country-lite-${DBIP_MES}.csv.gz" | sha1sum | cut -d' ' -f1)"
    if [[ "$sha1" != "$DBIP_SHA1" ]]; then
        registro ERROR "SHA1 de DB-IP (CSV descomprimido) incorrecto: esperado ${DBIP_SHA1}, calculado ${sha1}"
        exit 1
    fi
    registro INFO "SHA1 de DB-IP (CSV descomprimido) correcto (${sha1})"

    (cd "$temporal" && find . -type f ! -name MANIFIESTO.sha256 -printf '%P\0' \
        | LC_ALL=C sort -z | xargs -0 sha256sum > MANIFIESTO.sha256)
    chown -R "root:${GRUPO}" "$temporal"
    find "$temporal" -type d -exec chmod 0750 {} +
    find "$temporal" -type f -exec chmod 0640 {} +
    mv "$temporal" "$destino"
    trap - EXIT
    registro INFO "Referencias congeladas en ${destino}: $(($(wc -l < "${destino}/MANIFIESTO.sha256"))) ficheros"
    registro INFO "SHA256 de MANIFIESTO.sha256: $(sha256sum "${destino}/MANIFIESTO.sha256" | cut -d' ' -f1)"
}

verificar() {
    local destino="$1" calculado
    if [[ -z "$MANIFIESTO_SHA256" ]]; then
        registro ERROR "Aún no se ha fijado MANIFIESTO_SHA256 en este guion"
        exit 1
    fi
    calculado="$(sha256sum "${destino}/MANIFIESTO.sha256" | cut -d' ' -f1)"
    if [[ "$calculado" != "$MANIFIESTO_SHA256" ]]; then
        registro ERROR "SHA256 del manifiesto incorrecto: esperado ${MANIFIESTO_SHA256}, calculado ${calculado}"
        exit 1
    fi
    (cd "$destino" && sha256sum --quiet --strict -c MANIFIESTO.sha256)
    # Ningún fichero fuera del manifiesto.
    local listados presentes
    listados="$(cut -c67- "${destino}/MANIFIESTO.sha256" | LC_ALL=C sort)"
    presentes="$(cd "$destino" && find . -type f ! -name MANIFIESTO.sha256 -printf '%P\n' | LC_ALL=C sort)"
    if [[ "$listados" != "$presentes" ]]; then
        registro ERROR "Hay ficheros que no están en el manifiesto (o faltan)"
        exit 1
    fi
    registro INFO "Referencias correctas en ${destino} (manifiesto ${calculado})"
}

if [[ $EUID -ne 0 ]]; then
    registro ERROR "Hay que ejecutarlo como root (sudo)"
    exit 2
fi
MODO="${1:-}"
DESTINO="${2:-/opt/tfg/middleware/datos/referencias}"
case "$MODO" in
    congelar)  congelar "$DESTINO" ;;
    verificar) verificar "$DESTINO" ;;
    *) registro ERROR "Uso: $0 congelar|verificar [directorio]"; exit 2 ;;
esac
