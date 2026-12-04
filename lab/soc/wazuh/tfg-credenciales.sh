#!/usr/bin/env bash
# TFG — credenciales del despliegue de Wazuh en tfg-soc.
#
# Pide (sin eco) las contraseñas de admin, kibanaserver y wazuh-wui, las valida,
# escribe .env (permisos 600) y genera config/wazuh_indexer/internal_users.yml
# con los hashes bcrypt de admin y kibanaserver a partir de la plantilla.
# Las contraseñas no pasan por la línea de órdenes de ningún proceso: los
# hashes se calculan con python3-bcrypt leyendo de la entrada estándar.
#
# Uso (en una sesión interactiva del SOC):  bash tfg-credenciales.sh
set -euo pipefail

DIR=${TFG_WAZUH_DIR:-/opt/tfg/wazuh-docker/single-node}
PLANTILLA="$DIR/internal_users.yml.plantilla"
USUARIOS="$DIR/config/wazuh_indexer/internal_users.yml"
ENVF="$DIR/.env"

# Requisitos: la API de Wazuh admite 8–64 caracteres, con mayúscula, minúscula, número y
# símbolo; aquí se exige un mínimo más alto, 12. Además, juego de caracteres seguro para los
# scripts de los contenedores (bash y YAML sin comillas).
validar() {
    local p=$1
    if (( ${#p} < 12 || ${#p} > 64 )); then echo "  Debe tener entre 12 y 64 caracteres."; return 1; fi
    if [[ ! $p =~ ^[A-Za-z0-9.+-]+$ ]]; then echo "  Solo letras, números y los símbolos . - +"; return 1; fi
    if [[ ! $p =~ [A-Z] || ! $p =~ [a-z] || ! $p =~ [0-9] || ! $p =~ [.+-] ]]; then
        echo "  Necesita al menos una mayúscula, una minúscula, un número y un símbolo (. - +)."; return 1
    fi
    if [[ $p == [.+-]* ]]; then echo "  No puede empezar por un símbolo (YAML)."; return 1; fi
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

hash_bcrypt() {
    python3 -c 'import sys, bcrypt
pw = sys.stdin.buffer.readline().rstrip(b"\n")
print(bcrypt.hashpw(pw, bcrypt.gensalt(12)).decode())' <<<"$1"
}

[[ -f "$PLANTILLA" ]] || { echo "No encuentro $PLANTILLA" >&2; exit 1; }
if [[ -e "$ENVF" ]]; then
    read -rp "$ENVF ya existe. ¿Sobrescribir? (s/N) " r
    [[ $r == [sS] ]] || exit 1
fi

pedir "admin (indexador)" P_ADMIN
pedir "kibanaserver (panel → indexador)" P_KIBANA
pedir "wazuh-wui (API de Wazuh)" P_API
if [[ $P_ADMIN == "$P_KIBANA" || $P_ADMIN == "$P_API" || $P_KIBANA == "$P_API" ]]; then
    echo "Las tres contraseñas deben ser distintas." >&2; exit 1
fi

umask 077
printf "INDEXER_PASSWORD='%s'\nDASHBOARD_PASSWORD='%s'\nAPI_PASSWORD='%s'\n" \
    "$P_ADMIN" "$P_KIBANA" "$P_API" > "$ENVF"
chmod 600 "$ENVF"

H_ADMIN=$(hash_bcrypt "$P_ADMIN")
H_KIBANA=$(hash_bcrypt "$P_KIBANA")
unset P_ADMIN P_KIBANA P_API

# Sustituye los marcadores de la plantilla (el hash se pasa por el entorno, no por argv)
H_ADMIN="$H_ADMIN" H_KIBANA="$H_KIBANA" python3 - "$PLANTILLA" "$USUARIOS" <<'PY'
import os, sys
src, dst = sys.argv[1], sys.argv[2]
txt = open(src, encoding="utf-8").read()
txt = txt.replace("@@HASH_ADMIN@@", os.environ["H_ADMIN"]).replace("@@HASH_KIBANASERVER@@", os.environ["H_KIBANA"])
assert "@@" not in txt
open(dst, "w", encoding="utf-8").write(txt)
PY
# El indexador corre como UID 1000 dentro del contenedor
chmod 600 "$USUARIOS"

echo "Hecho: $ENVF y $USUARIOS (permisos 600)."
