#!/usr/bin/env bash
# TFG — genera la CA propia y los certificados de Elasticsearch y Kibana.
#
# La CA es distinta de la de Wazuh. Su clave queda en ca/ (root, 700) y no se monta en
# ningún contenedor. En certs/ quedan ca.crt y, para cada servicio, su certificado y su
# clave, legibles solo por el usuario de los contenedores (UID 1000).
#
# No sobrescribe nada: si ya hay certificados, termina con error.
#
# Uso (en el SOC):  sudo bash /opt/tfg/elastic/tfg-elastic-certs.sh
set -euo pipefail

DIR=${TFG_ELASTIC_DIR:-/opt/tfg/elastic}
IMAGEN=docker.elastic.co/elasticsearch/elasticsearch:9.5.6
DIAS=3650   # como los certificados de Wazuh (10 años)
UID_CONTENEDOR=1000

[[ $EUID -eq 0 ]] || { echo "Hay que ejecutarlo con sudo." >&2; exit 1; }
[[ -f "$DIR/instances.yml" ]] || { echo "No encuentro $DIR/instances.yml" >&2; exit 1; }
if [[ -e "$DIR/ca" || -e "$DIR/certs" ]]; then
    echo "Ya existen $DIR/ca o $DIR/certs: no se sobrescriben." >&2
    exit 1
fi

# Directorio de trabajo privado (contendrá la clave de la CA): solo root y el usuario con el
# que escribe el contenedor. Se borra siempre al terminar, también si algo falla.
umask 077
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cp "$DIR/instances.yml" "$TMP/"
chown -R "$UID_CONTENEDOR:0" "$TMP"

certutil() {
    docker run --rm --user "$UID_CONTENEDOR:0" -v "$TMP:/salida" --entrypoint \
        bin/elasticsearch-certutil "$IMAGEN" "$@" </dev/null
}

echo "Generando la CA..."
certutil ca --silent --pem --days "$DIAS" --out /salida/ca.zip
python3 -I -m zipfile -e "$TMP/ca.zip" "$TMP/ca-extraida"

echo "Generando los certificados..."
cp -r "$TMP/ca-extraida/ca" "$TMP/ca"
chown -R "$UID_CONTENEDOR:0" "$TMP/ca"
certutil cert --silent --pem --days "$DIAS" --in /salida/instances.yml \
    --ca-cert /salida/ca/ca.crt --ca-key /salida/ca/ca.key --out /salida/certs.zip
python3 -I -m zipfile -e "$TMP/certs.zip" "$TMP/certs-extraidos"

# Clave de la CA: solo root y fuera de lo que se monta
install -d -m 700 -o root -g root "$DIR/ca"
install -m 600 -o root -g root "$TMP/ca-extraida/ca/ca.key" "$DIR/ca/ca.key"
install -m 644 -o root -g root "$TMP/ca-extraida/ca/ca.crt" "$DIR/ca/ca.crt"

# Lo que montan los contenedores
install -d -m 755 -o root -g root "$DIR/certs"
install -m 644 -o root -g root "$TMP/ca-extraida/ca/ca.crt" "$DIR/certs/ca.crt"
for servicio in elasticsearch kibana; do
    install -d -m 750 -o "$UID_CONTENEDOR" -g 0 "$DIR/certs/$servicio"
    install -m 644 -o "$UID_CONTENEDOR" -g 0 \
        "$TMP/certs-extraidos/$servicio/$servicio.crt" "$DIR/certs/$servicio/$servicio.crt"
    install -m 600 -o "$UID_CONTENEDOR" -g 0 \
        "$TMP/certs-extraidos/$servicio/$servicio.key" "$DIR/certs/$servicio/$servicio.key"
done

# Comprobación: cada certificado debe estar firmado por la CA que acabamos de crear
for servicio in elasticsearch kibana; do
    openssl verify -CAfile "$DIR/certs/ca.crt" "$DIR/certs/$servicio/$servicio.crt"
done
echo "Hecho: $DIR/ca y $DIR/certs."
