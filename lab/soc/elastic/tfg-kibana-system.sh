#!/usr/bin/env bash
# TFG — fija la contraseña del usuario interno kibana_system en Elasticsearch.
#
# Se ejecuta una vez, con Elasticsearch en marcha y antes de arrancar Kibana. Las
# credenciales llegan a curl por un descriptor de fichero y la contraseña nueva por la
# entrada estándar: ninguna aparece en la línea de órdenes. Se verifica el certificado de
# la API con la CA propia.
#
# Uso (en el SOC):  sudo bash /opt/tfg/elastic/tfg-kibana-system.sh
set -euo pipefail

DIR=${TFG_ELASTIC_DIR:-/opt/tfg/elastic}
URL=https://127.0.0.1:9200

[[ $EUID -eq 0 ]] || { echo "Hay que ejecutarlo con sudo." >&2; exit 1; }

P_ELASTIC=$(<"$DIR/secretos/elastic_password")
P_KIBANA=$(<"$DIR/secretos/kibana_system_password")

# -f: un 4xx o 5xx termina con error y no se da por buena la orden
curl -sS -f --cacert "$DIR/certs/ca.crt" \
    -K <(printf 'user = "elastic:%s"\n' "$P_ELASTIC") \
    -H 'Content-Type: application/json' \
    -X POST "$URL/_security/user/kibana_system/_password" \
    --data-binary @- <<<"{\"password\":\"$P_KIBANA\"}" >/dev/null

# Comprobación: kibana_system ya puede autenticarse con la contraseña nueva
curl -sS -f --cacert "$DIR/certs/ca.crt" \
    -K <(printf 'user = "kibana_system:%s"\n' "$P_KIBANA") \
    "$URL/_security/_authenticate" >/dev/null

echo "Hecho: contraseña de kibana_system fijada y comprobada."
