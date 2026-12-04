#!/usr/bin/env bash
# TFG — usuarios y roles del sistema (indexador de Wazuh, Elasticsearch y Kibana).
#
#   tfg_middleware_ro  indexador de Wazuh  solo lectura de wazuh-alerts-4.x-*
#   tfg_middleware     Elasticsearch       crea, escribe y lee en tfg-*
#   tfg_analista       Elasticsearch/Kibana  lee tfg-*; solo ver en Kibana
#
# Además desactiva los usuarios internos de Elastic que el diseño no usa, y al final prueba
# cada permiso con el propio usuario: lo que debe funcionar y lo que debe dar 403.
#
# Es repetible: cada ejecución actualiza roles y contraseñas. Las contraseñas se piden sin
# eco y no se guardan en ningún fichero; viajan por la entrada estándar y por un descriptor
# de fichero, nunca por la línea de órdenes. Los usuarios del indexador quedan en su índice
# de seguridad, no en internal_users.yml: si se reconstruye Wazuh, hay que volver a ejecutarlo.
#
# Requisito: «127.0.0.1 wazuh.indexer» en /etc/hosts (el certificado solo vale para ese nombre).
#
# Uso (sesión interactiva):  sudo bash /opt/tfg/usuarios/tfg-usuarios.sh
set -euo pipefail

DIR=${TFG_USUARIOS_DIR:-/opt/tfg/usuarios}
WAZUH=/opt/tfg/wazuh-docker/single-node
ELASTIC=/opt/tfg/elastic
ES_URL=https://127.0.0.1:9200
KB_URL=https://10.0.2.15:5601
WZ_URL=https://wazuh.indexer:9201
ES_CA=$ELASTIC/certs/ca.crt
WZ_CA=$WAZUH/config/wazuh_indexer_ssl_certs/root-ca.pem
INDICE_PRUEBA=tfg-prueba-permisos
# «kibana» es el usuario antiguo de Kibana; Kibana usa kibana_system (2026-11-07)
USUARIOS_SIN_USO=(logstash_system beats_system apm_system remote_monitoring_user kibana)

[[ $EUID -eq 0 ]] || { echo "Hay que ejecutarlo con sudo." >&2; exit 1; }
for f in "$DIR"/rol-tfg_lectura_alertas.json "$DIR"/rol-tfg_middleware_escritura.json \
         "$DIR"/rol-tfg_analista_lectura.json "$ES_CA" "$WZ_CA" "$WAZUH/.env"; do
    [[ -r "$f" ]] || { echo "No encuentro $f" >&2; exit 1; }
done
getent hosts wazuh.indexer | grep -q '^127\.0\.0\.1' || {
    echo "Falta «127.0.0.1 wazuh.indexer» en /etc/hosts." >&2; exit 1; }

# Mismas reglas que en los otros guiones de credenciales
validar() {
    local p=$1
    if (( ${#p} < 12 || ${#p} > 64 )); then echo "  Debe tener entre 12 y 64 caracteres."; return 1; fi
    if [[ ! $p =~ ^[A-Za-z0-9.+-]+$ ]]; then echo "  Solo letras, números y los símbolos . - +"; return 1; fi
    if [[ ! $p =~ [A-Z] || ! $p =~ [a-z] || ! $p =~ [0-9] || ! $p =~ [.+-] ]]; then
        echo "  Necesita al menos una mayúscula, una minúscula, un número y un símbolo (. - +)."; return 1
    fi
    if [[ $p == [.+-]* ]]; then echo "  No puede empezar por un símbolo."; return 1; fi
}

pedir() {
    local desc=$1 p1 p2
    while true; do
        read -rsp "Contraseña de $desc: " p1; echo
        read -rsp "Repítela: " p2; echo
        if [[ "$p1" != "$p2" ]]; then echo "  No coinciden."; continue; fi
        validar "$p1" && break
    done
    printf -v "$2" '%s' "$p1"
}

umask 077
TMP=$(mktemp -d)
SALIDA=$TMP/respuesta
ELASTIC_LISTO=0

# Si algo falla a mitad de las pruebas, el índice de prueba no se queda en Elasticsearch.
limpiar() {
    if (( ELASTIC_LISTO )); then
        peticion es elastic "$P_ELASTIC" DELETE "/$INDICE_PRUEBA?ignore_unavailable=true" >/dev/null || true
    fi
    rm -rf "$TMP"
}
trap limpiar EXIT

# peticion <es|kb|wz> <usuario> <clave> <método> <ruta> [cuerpo]: escribe el código HTTP.
# La respuesta queda en $SALIDA. El cuerpo se pasa por la entrada estándar.
peticion() {
    local srv=$1 usuario=$2 clave=$3 metodo=$4 ruta=$5 base ca
    case $srv in
        es) base=$ES_URL; ca=$ES_CA ;;
        kb) base=$KB_URL; ca=$ES_CA ;;
        wz) base=$WZ_URL; ca=$WZ_CA ;;
    esac
    local opciones=(-s -o "$SALIDA" -w '%{http_code}' --cacert "$ca" -X "$metodo"
                    -H 'Content-Type: application/json' -H 'kbn-xsrf: tfg-usuarios')
    if (( $# >= 6 )); then
        curl "${opciones[@]}" -K <(printf 'user = "%s:%s"\n' "$usuario" "$clave") \
            --data-binary @- "$base$ruta" <<<"$6"
    else
        curl "${opciones[@]}" -K <(printf 'user = "%s:%s"\n' "$usuario" "$clave") "$base$ruta"
    fi
}

# aplicar <descripción> <es|kb|wz> <usuario> <clave> <método> <ruta> [cuerpo]: termina si falla.
aplicar() {
    local desc=$1 codigo; shift
    codigo=$(peticion "$@") || codigo=000
    if [[ $codigo != 2* ]]; then
        echo "ERROR: $desc: HTTP $codigo" >&2
        cut -c1-400 "$SALIDA" >&2 2>/dev/null || true
        exit 1
    fi
    echo "  $desc: HTTP $codigo"
}

FALLOS=0
PRUEBAS=0
# probar <descripción> <código esperado> <es|kb|wz> <usuario> <clave> <método> <ruta> [cuerpo]
probar() {
    local desc=$1 esperado=$2 codigo marca=correcto; shift 2
    codigo=$(peticion "$@") || codigo=000
    PRUEBAS=$((PRUEBAS + 1))
    if [[ $codigo != "$esperado" ]]; then marca=FALLO; FALLOS=$((FALLOS + 1)); fi
    printf '  %-58s esperado %s, obtenido %s  %s\n' "$desc" "$esperado" "$codigo" "$marca"
}

pedir "tfg_middleware_ro (indexador de Wazuh, solo lectura)" P_RO
pedir "tfg_middleware (Elasticsearch, escritura en tfg-*)" P_ESCRITURA
pedir "tfg_analista (Kibana, solo lectura)" P_ANALISTA
if [[ $P_RO == "$P_ESCRITURA" || $P_RO == "$P_ANALISTA" || $P_ESCRITURA == "$P_ANALISTA" ]]; then
    echo "Las tres contraseñas deben ser distintas." >&2; exit 1
fi

P_ELASTIC=$(<"$ELASTIC/secretos/elastic_password")
ELASTIC_LISTO=1
# En un subproceso, para no cargar aquí las otras contraseñas de Wazuh
P_ADMIN=$(set -a; . "$WAZUH/.env"; printf '%s' "$INDEXER_PASSWORD")

echo "Indexador de Wazuh:"
aplicar "rol tfg_lectura_alertas" wz admin "$P_ADMIN" PUT /_plugins/_security/api/roles/tfg_lectura_alertas \
    "$(<"$DIR/rol-tfg_lectura_alertas.json")"
aplicar "usuario tfg_middleware_ro" wz admin "$P_ADMIN" PUT /_plugins/_security/api/internalusers/tfg_middleware_ro \
    "{\"password\":\"$P_RO\",\"description\":\"TFG: middleware, solo lectura de alertas\"}"
aplicar "asignación del rol" wz admin "$P_ADMIN" PUT /_plugins/_security/api/rolesmapping/tfg_lectura_alertas \
    '{"users":["tfg_middleware_ro"]}'

echo "Elasticsearch y Kibana:"
aplicar "rol tfg_middleware_escritura" es elastic "$P_ELASTIC" PUT /_security/role/tfg_middleware_escritura \
    "$(<"$DIR/rol-tfg_middleware_escritura.json")"
aplicar "usuario tfg_middleware" es elastic "$P_ELASTIC" PUT /_security/user/tfg_middleware \
    "{\"password\":\"$P_ESCRITURA\",\"roles\":[\"tfg_middleware_escritura\"],\"full_name\":\"TFG middleware\"}"
# Este rol lleva permisos de Kibana: se crea por la API de Kibana, que es la que los valida
aplicar "rol tfg_analista_lectura" kb elastic "$P_ELASTIC" PUT /api/security/role/tfg_analista_lectura \
    "$(<"$DIR/rol-tfg_analista_lectura.json")"
aplicar "usuario tfg_analista" es elastic "$P_ELASTIC" PUT /_security/user/tfg_analista \
    "{\"password\":\"$P_ANALISTA\",\"roles\":[\"tfg_analista_lectura\"],\"full_name\":\"TFG analista\"}"
for u in "${USUARIOS_SIN_USO[@]}"; do
    aplicar "desactivar $u" es elastic "$P_ELASTIC" PUT "/_security/user/$u/_disable"
done

echo "Pruebas de tfg_middleware_ro (indexador de Wazuh):"
RO=(wz tfg_middleware_ro "$P_RO")
probar "contraseña errónea" 401 wz tfg_middleware_ro Mala.Clave12345 GET '/wazuh-alerts-4.x-*/_search?size=0'
probar "buscar en alertas" 200 "${RO[@]}" GET '/wazuh-alerts-4.x-*/_search?size=1'
ID_SCROLL=
if [[ $(peticion "${RO[@]}" POST '/wazuh-alerts-4.x-*/_search?scroll=1m&size=1' '{"query":{"match_all":{}}}') == 200 ]]; then
    ID_SCROLL=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["_scroll_id"])' "$SALIDA")
fi
probar "continuar un scroll" 200 "${RO[@]}" POST /_search/scroll "{\"scroll\":\"1m\",\"scroll_id\":\"$ID_SCROLL\"}"
probar "cerrar un scroll" 200 "${RO[@]}" DELETE /_search/scroll "{\"scroll_id\":\"$ID_SCROLL\"}"
# Rutas sin efecto aunque el permiso estuviera mal: índice inexistente y documento inexistente
probar "escribir en alertas" 403 "${RO[@]}" POST /wazuh-alerts-4.x-tfg-prueba/_doc '{"prueba":1}'
probar "borrar un índice de alertas" 403 "${RO[@]}" DELETE /wazuh-alerts-4.x-tfg-prueba
probar "leer wazuh-states" 403 "${RO[@]}" GET /wazuh-states-inventory-system-wazuh.manager/_search
probar "leer wazuh-monitoring" 403 "${RO[@]}" GET '/wazuh-monitoring-*/_search'
probar "leer el índice de seguridad" 403 "${RO[@]}" GET /.opendistro_security/_search
probar "API de seguridad" 403 "${RO[@]}" GET /_plugins/_security/api/internalusers

echo "Pruebas de tfg_middleware (Elasticsearch):"
ESC=(es tfg_middleware "$P_ESCRITURA")
probar "contraseña errónea" 401 es tfg_middleware Mala.Clave12345 GET /
probar "crear un índice tfg-*" 200 "${ESC[@]}" PUT "/$INDICE_PRUEBA"
probar "escribir en tfg-*" 201 "${ESC[@]}" POST "/$INDICE_PRUEBA/_doc?refresh=true" '{"prueba":1}'
probar "leer tfg-*" 200 "${ESC[@]}" GET "/$INDICE_PRUEBA/_search"
probar "estado del clúster" 200 "${ESC[@]}" GET /_cluster/health
probar "escribir fuera de tfg-*" 403 "${ESC[@]}" POST /otro-indice/_doc '{"prueba":1}'
probar "borrar un índice tfg-*" 403 "${ESC[@]}" DELETE "/$INDICE_PRUEBA"
probar "leer .kibana" 403 "${ESC[@]}" GET /.kibana/_search
probar "gestionar usuarios" 403 "${ESC[@]}" GET /_security/user
probar "crear una plantilla" 403 "${ESC[@]}" PUT /_index_template/tfg-prueba '{"index_patterns":["tfg-prueba-plantilla-*"]}'

echo "Pruebas de tfg_analista (Elasticsearch):"
ANA=(es tfg_analista "$P_ANALISTA")
probar "contraseña errónea" 401 es tfg_analista Mala.Clave12345 GET /
probar "leer tfg-*" 200 "${ANA[@]}" GET "/$INDICE_PRUEBA/_search"
probar "escribir en tfg-*" 403 "${ANA[@]}" POST "/$INDICE_PRUEBA/_doc" '{"prueba":1}'
probar "crear un índice tfg-*" 403 "${ANA[@]}" PUT /tfg-prueba-analista
probar "leer .kibana" 403 "${ANA[@]}" GET /.kibana/_search

echo "Pruebas de tfg_analista (Kibana):"
ANA_KB=(kb tfg_analista "$P_ANALISTA")
probar "ver paneles" 200 "${ANA_KB[@]}" GET '/api/saved_objects/_find?type=dashboard'
probar "crear un panel" 403 "${ANA_KB[@]}" POST /api/saved_objects/dashboard '{"attributes":{"title":"tfg-prueba-permisos"}}'

# Se consulta el estado: un intento de acceso daría 401 igual, con el usuario activo o no.
echo "Usuarios internos sin uso:"
for u in "${USUARIOS_SIN_USO[@]}"; do
    PRUEBAS=$((PRUEBAS + 1))
    if [[ $(peticion es elastic "$P_ELASTIC" GET "/_security/user/$u") == 200 ]] &&
       python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1]))[sys.argv[2]]; sys.exit(d["enabled"])' "$SALIDA" "$u"; then
        echo "  $u: desactivado  correcto"
    else
        echo "  $u: sigue activo  FALLO"; FALLOS=$((FALLOS + 1))
    fi
done

echo
if (( FALLOS )); then
    echo "RESULTADO: $FALLOS de $PRUEBAS pruebas no dan lo esperado." >&2
    exit 1
fi
echo "RESULTADO: las $PRUEBAS pruebas dan lo esperado."
