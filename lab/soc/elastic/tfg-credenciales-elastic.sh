#!/usr/bin/env bash
# TFG — credenciales de Elasticsearch y Kibana en tfg-soc.
#
# Pide (sin eco) las contraseñas de elastic y kibana_system, las valida, genera las claves
# de cifrado de Kibana y escribe en secretos/ (root, 700):
#   - elastic_password         600, UID 1000 (ELASTIC_PASSWORD_FILE del contenedor)
#   - kibana_system_password   600, root     (solo para tfg-kibana-system.sh)
#   - kibana.yml               600, UID 1000 (a partir de kibana.yml.plantilla)
# Las contraseñas no pasan por la línea de órdenes de ningún proceso ni por el chat.
#
# Uso (sesión interactiva):  sudo bash /opt/tfg/elastic/tfg-credenciales-elastic.sh
set -euo pipefail

DIR=${TFG_ELASTIC_DIR:-/opt/tfg/elastic}
SECRETOS="$DIR/secretos"
PLANTILLA="$DIR/kibana.yml.plantilla"
UID_CONTENEDOR=1000

# Mismas reglas que en tfg-credenciales.sh (Wazuh): 12–64 caracteres, con mayúscula,
# minúscula, número y símbolo, y un juego de caracteres sin problemas en YAML ni en JSON.
validar() {
    local p=$1
    if (( ${#p} < 12 || ${#p} > 64 )); then echo "  Debe tener entre 12 y 64 caracteres."; return 1; fi
    if [[ ! $p =~ ^[A-Za-z0-9.+-]+$ ]]; then echo "  Solo letras, números y los símbolos . - +"; return 1; fi
    if [[ ! $p =~ [A-Z] || ! $p =~ [a-z] || ! $p =~ [0-9] || ! $p =~ [.+-] ]]; then
        echo "  Necesita al menos una mayúscula, una minúscula, un número y un símbolo (. - +)."; return 1
    fi
    if [[ $p == [.+-]* ]]; then echo "  No puede empezar por un símbolo."; return 1; fi
}

# pedir <descripción> <variable de salida>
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

[[ $EUID -eq 0 ]] || { echo "Hay que ejecutarlo con sudo." >&2; exit 1; }
[[ -f "$PLANTILLA" ]] || { echo "No encuentro $PLANTILLA" >&2; exit 1; }
if [[ -e "$SECRETOS" ]]; then
    echo "Ya existe $SECRETOS: no se sobrescribe." >&2
    exit 1
fi

pedir "elastic (superusuario)" P_ELASTIC
pedir "kibana_system (Kibana → Elasticsearch)" P_KIBANA
if [[ $P_ELASTIC == "$P_KIBANA" ]]; then
    echo "Las dos contraseñas deben ser distintas." >&2; exit 1
fi

# Todo se prepara en un directorio temporal (700) y se mueve al final: si algo falla, no
# queda un secretos/ a medias que impida repetir el guion.
umask 077
TMP=$(mktemp -d "$DIR/.secretos.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
printf '%s' "$P_ELASTIC" > "$TMP/elastic_password"
printf '%s' "$P_KIBANA" > "$TMP/kibana_system_password"
chown "$UID_CONTENEDOR:0" "$TMP/elastic_password"
chmod 600 "$TMP/elastic_password" "$TMP/kibana_system_password"

# Sustituye los marcadores de la plantilla. Los valores van por el entorno de este único
# proceso, no por sus argumentos.
P_KIBANA="$P_KIBANA" \
C1=$(openssl rand -hex 32) C2=$(openssl rand -hex 32) C3=$(openssl rand -hex 32) \
python3 -I - "$PLANTILLA" "$TMP/kibana.yml" <<'PY'
import os, sys
src, dst = sys.argv[1], sys.argv[2]
txt = open(src, encoding="utf-8").read()
for marcador, variable in (("@@KIBANA_PASSWORD@@", "P_KIBANA"), ("@@CLAVE_SEGURIDAD@@", "C1"),
                           ("@@CLAVE_OBJETOS@@", "C2"), ("@@CLAVE_INFORMES@@", "C3")):
    assert marcador in txt, marcador
    txt = txt.replace(marcador, os.environ[variable])
assert "@@" not in txt, "quedan marcadores sin sustituir"
open(dst, "w", encoding="utf-8").write(txt)
PY
chown "$UID_CONTENEDOR:0" "$TMP/kibana.yml"
chmod 600 "$TMP/kibana.yml"
unset P_ELASTIC P_KIBANA

mv -T "$TMP" "$SECRETOS"
trap - EXIT

echo "Hecho: $SECRETOS (permisos 700; ficheros 600)."
