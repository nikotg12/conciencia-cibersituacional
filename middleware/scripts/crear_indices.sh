#!/usr/bin/env bash
# Crea los índices propios del middleware en Elasticsearch a partir de los mapeos de
# /opt/tfg/middleware/indices/*.json (el nombre del fichero es el del índice).
#
# Uso, en el SOC:
#   sudo bash /opt/tfg/middleware/scripts/crear_indices.sh
#
# Repetible: un índice que ya existe no se toca (para cambiar su mapeo habría que borrarlo antes
# a mano, como elastic, y volver a cargarlo). Usa el superusuario elastic, cuya contraseña lee
# del fichero de secretos sin ponerla en la línea de órdenes.
set -euo pipefail

readonly URL="https://127.0.0.1:9200"
readonly CA="/opt/tfg/elastic/certs/ca.crt"
readonly CLAVE="/opt/tfg/elastic/secretos/elastic_password"
readonly MAPEOS="/opt/tfg/middleware/indices"

[[ $EUID -eq 0 ]] || { echo "Hay que ejecutarlo con sudo." >&2; exit 1; }
shopt -s nullglob
ficheros=("$MAPEOS"/tfg-*.json)
(( ${#ficheros[@]} > 0 )) || { echo "No hay mapeos en $MAPEOS." >&2; exit 1; }

P=$(<"$CLAVE")
# curl con la credencial por un descriptor (-K), nunca en los argumentos.
es() { curl -sS --cacert "$CA" -K <(printf 'user = "elastic:%s"\n' "$P") "$@"; }

errores=0
for f in "${ficheros[@]}"; do
    indice=$(basename "$f" .json)
    codigo=$(es -o /dev/null -w '%{http_code}' -I "$URL/$indice")
    if [[ $codigo == 200 ]]; then
        echo "$indice: ya existe; no se toca."
        continue
    elif [[ $codigo != 404 ]]; then
        echo "$indice: HTTP $codigo al comprobarlo." >&2; errores=$((errores + 1)); continue
    fi
    respuesta=$(es -X PUT "$URL/$indice" -H 'Content-Type: application/json' --data-binary "@$f" -w '\n%{http_code}')
    codigo=${respuesta##*$'\n'}
    if [[ $codigo == 200 ]]; then
        echo "$indice: creado."
    else
        echo "$indice: error HTTP $codigo: ${respuesta%$'\n'*}" >&2; errores=$((errores + 1))
    fi
done

es "$URL/_cat/indices/tfg-*?v&h=index,health,pri,rep,docs.count&s=index"
unset P
exit $(( errores > 0 ))
