#!/usr/bin/env bash
# Importa o exporta los objetos de Kibana del TFG (vistas de datos, mapa, visualizaciones,
# búsquedas y panel) con el superusuario elastic, cuya contraseña lee del fichero de secretos sin
# ponerla en la línea de órdenes.
#
# Uso, en el SOC:
#   sudo bash /opt/tfg/middleware/scripts/kibana.sh importar [fichero]   # por defecto, kibana/objetos.ndjson
#   sudo bash /opt/tfg/middleware/scripts/kibana.sh exportar <fichero>   # el panel, todo lo que usa y el mapa plano
#
# Importar es repetible: sobrescribe los objetos con el mismo identificador (tfg-*).
set -euo pipefail

readonly URL="https://10.0.2.15:5601"
readonly CA="/opt/tfg/elastic/certs/ca.crt"
readonly CLAVE="/opt/tfg/elastic/secretos/elastic_password"
readonly POR_DEFECTO="/opt/tfg/middleware/kibana/objetos.ndjson"

[[ $EUID -eq 0 ]] || { echo "Hay que ejecutarlo con sudo." >&2; exit 1; }
accion=${1:-}
P=$(<"$CLAVE")
# curl con la credencial por un descriptor (-K), nunca en los argumentos.
kb() { curl -sS --cacert "$CA" -K <(printf 'user = "elastic:%s"\n' "$P") -H 'kbn-xsrf: tfg' "$@"; }

case $accion in
    importar)
        fichero=${2:-$POR_DEFECTO}
        [[ -r $fichero ]] || { echo "No se puede leer $fichero." >&2; exit 1; }
        respuesta=$(kb -X POST "$URL/api/saved_objects/_import?overwrite=true" -F "file=@$fichero")
        # Resumen: número de objetos importados y errores, si los hay.
        printf '%s' "$respuesta" | python3 -c '
import json, sys
r = json.load(sys.stdin)
print("Importados: %s; correcto: %s" % (r.get("successCount", 0), r.get("success")))
for e in r.get("errors", []):
    print("  ERROR %s %s: %s" % (e.get("type"), e.get("id"), json.dumps(e.get("error"), ensure_ascii=False)))
sys.exit(0 if r.get("success") else 1)'
        ;;
    exportar)
        fichero=${2:?Falta el fichero de salida}
        kb -X POST "$URL/api/saved_objects/_export" -H 'Content-Type: application/json' \
            -d '{"objects": [{"type": "dashboard", "id": "tfg-panel"}, {"type": "map", "id": "tfg-mapa"}],"includeReferencesDeep": true, "excludeExportDetails": true}' \
            -o "$fichero"
        echo "Exportados $(wc -l < "$fichero") objetos a $fichero"
        ;;
    *)
        echo "Uso: $0 importar [fichero] | exportar <fichero>" >&2; exit 1 ;;
esac
unset P
