#!/bin/bash
# Lista las alertas de tfg-alertas con @timestamp en [DESDE, HASTA] y los tramos evento→Wazuh→índice (solo lectura).
DESDE="$1"; HASTA="$2"
P=$(sudo cat /opt/tfg/elastic/secretos/elastic_password)
printf 'user = "elastic:%s"\n' "$P" | curl -s --cacert /opt/tfg/elastic/certs/ca.crt -K - -H 'Content-Type: application/json' \
  "https://127.0.0.1:9200/tfg-alertas/_search" -d "{\"size\":200,\"sort\":[{\"@timestamp\":\"asc\"}],\"query\":{\"range\":{\"@timestamp\":{\"gte\":\"$DESDE\",\"lte\":\"$HASTA\"}}}}" | python3 -c '
import json,sys,statistics
from datetime import datetime
def t(v): return datetime.fromisoformat(v.replace("Z","+00:00")) if v else None
h=json.load(sys.stdin)["hits"]["hits"]; ew=[]; wi=[]
for d in h:
    s=d["_source"]; e=s.get("event",{}); r=s.get("rule",{}); th=s.get("threat",{})
    tec=[x.get("id") for x in th.get("technique",[])] if isinstance(th.get("technique"),list) else th.get("technique",{}).get("id")
    a,b,c=t(s.get("@timestamp")),t(e.get("created")),t(e.get("ingested"))
    x=(b-a).total_seconds() if a and b else None; y=(c-b).total_seconds() if b and c else None
    if x is not None: ew.append(x)
    if y is not None: wi.append(y)
    obs={k:s[k] for k in ("destination","dns","file") if k in s}
    print(s.get("@timestamp"), r.get("id"), r.get("level"), tec, s.get("Enriquecimiento",{}).get("metodo"), "ev-wz=%s wz-ix=%s"%(x,y), json.dumps(obs)[:120])
for n,v in (("evento->wazuh",ew),("wazuh->indice",wi)):
    if v: print(n, "n=%d mediana=%.1f min=%.1f max=%.1f"%(len(v),statistics.median(v),min(v),max(v)))
'
