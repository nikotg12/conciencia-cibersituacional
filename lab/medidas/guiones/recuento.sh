#!/bin/bash
# Recuento de solo lectura para los escenarios de prueba. Uso: bash recuento.sh DESDE [HASTA] (ISO 8601 UTC).
set -u
DESDE="$1"; HASTA="${2:-now}"
P=$(sudo cat /opt/tfg/elastic/secretos/elastic_password)
es() { printf 'user = "elastic:%s"\n' "$P" | curl -s --cacert /opt/tfg/elastic/certs/ca.crt -K - -H 'Content-Type: application/json' "https://127.0.0.1:9200/$1" ${2:+-d "$2"}; echo; }
cd /opt/tfg/wazuh-docker/single-node && set -a && . ./.env && set +a
wz() { printf 'user = "admin:%s"\n' "$INDEXER_PASSWORD" | curl -s --cacert /opt/tfg/middleware/certs/wazuh-root-ca.pem -K - -H 'Content-Type: application/json' "https://wazuh.indexer:9201/$1" ${2:+-d "$2"}; echo; }
echo "=== $(date -u +%FT%TZ)  ventana [$DESDE, $HASTA]"
echo "--- documentos por indice"; es '_cat/indices/tfg-*?h=index,docs.count&s=index'
echo "--- indicadores por metodo"
es 'tfg-indicadores/_search?filter_path=hits.total.value,aggregations.m.buckets' '{"size":0,"track_total_hits":true,"aggs":{"m":{"terms":{"field":"Enriquecimiento.metodo"}}}}'
echo "--- Wazuh: alertas en la ventana por regla"
wz 'wazuh-alerts-4.x-*/_search?filter_path=hits.total.value,aggregations.r.buckets' "{\"size\":0,\"track_total_hits\":true,\"query\":{\"range\":{\"timestamp\":{\"gte\":\"$DESDE\",\"lt\":\"$HASTA\"}}},\"aggs\":{\"r\":{\"terms\":{\"field\":\"rule.id\",\"size\":50},\"aggs\":{\"t\":{\"terms\":{\"field\":\"rule.mitre.id\",\"size\":5}},\"n\":{\"max\":{\"field\":\"rule.level\"}}}}}}"
echo "--- tfg-alertas creadas en la ventana (event.created) por regla"
es 'tfg-alertas/_search?filter_path=hits.total.value,aggregations.r.buckets' "{\"size\":0,\"track_total_hits\":true,\"query\":{\"range\":{\"event.created\":{\"gte\":\"$DESDE\",\"lt\":\"$HASTA\"}}},\"aggs\":{\"r\":{\"terms\":{\"field\":\"rule.id\",\"size\":50}}}}"
echo "--- tfg-correlaciones creadas en la ventana"
es 'tfg-correlaciones/_search?filter_path=hits.total.value,hits.hits._source.threat.enrichments.matched,hits.hits._source.rule.id' "{\"size\":20,\"track_total_hits\":true,\"query\":{\"range\":{\"event.created\":{\"gte\":\"$DESDE\",\"lt\":\"$HASTA\"}}}}"
echo "--- servicios de feeds y carga desde $DESDE"
S=$(date -u -d "$DESDE" '+%Y-%m-%d %H:%M:%S')
for u in tfg-osint-threatfox tfg-osint-otx tfg-osint-cisa-rss tfg-middleware-carga; do
  echo "[$u]"; journalctl -u "$u.service" --since "$S UTC" --no-pager -o short-iso | grep -v -E '^-- ' | tail -8
done
echo "[ciclo] ejecuciones: $(journalctl -u tfg-middleware-ciclo.service --since "$S UTC" --no-pager | grep -c 'Finished tfg')  fallos: $(journalctl -u tfg-middleware-ciclo.service --since "$S UTC" --no-pager | grep -c -i 'failed')"
