#!/usr/bin/env bash
# Copia el código del middleware del repositorio (anfitrión, Git Bash) a /opt/tfg/middleware del SOC.
#
# Uso, desde la carpeta middleware/ del repositorio:
#   TFG_CLAVE_SSH=~/.ssh/<clave> TFG_SOC_USUARIO=<usuario> bash scripts/desplegar.sh
#
# Sustituye src/, tests/, tablas/, indices/ y kibana/ por completo (para no dejar ficheros antiguos) y deja todo como
# root:tfg-middleware, directorios 0750 y ficheros 0640 (los .sh de scripts/, 0750).
# No toca .venv/ ni datos/.
set -euo pipefail

# Clave SSH y usuario del SOC (el puerto 2222 del anfitrión llega al 22 del SOC por la NAT).
readonly CLAVE="${TFG_CLAVE_SSH:?Falta TFG_CLAVE_SSH (clave SSH del SOC)}"
readonly USUARIO="${TFG_SOC_USUARIO:?Falta TFG_SOC_USUARIO (usuario del SOC)}"
readonly DESTINO="/opt/tfg/middleware"
SSH=(ssh -i "$CLAVE" -o IdentitiesOnly=yes -o BatchMode=yes -p 2222 "$USUARIO@127.0.0.1")

cd "$(dirname "$0")/.."
tar --exclude='__pycache__' --exclude='*.pyc' --exclude='.pytest_cache' \
    -cf - pyproject.toml requirements-dev.txt README.md scripts src tests tablas systemd indices kibana \
  | "${SSH[@]}" "set -euo pipefail
      T=\$(mktemp -d)
      tar -C \"\$T\" -xf -
      sudo rm -rf $DESTINO/src $DESTINO/tests $DESTINO/tablas $DESTINO/systemd $DESTINO/indices $DESTINO/kibana
      sudo cp -r --no-preserve=ownership \"\$T\"/. $DESTINO/
      rm -rf \"\$T\"
      sudo chown -R root:tfg-middleware $DESTINO/pyproject.toml $DESTINO/requirements-dev.txt $DESTINO/README.md $DESTINO/scripts $DESTINO/src $DESTINO/tests $DESTINO/tablas $DESTINO/systemd $DESTINO/indices $DESTINO/kibana
      sudo find $DESTINO/pyproject.toml $DESTINO/requirements-dev.txt $DESTINO/README.md $DESTINO/scripts $DESTINO/src $DESTINO/tests $DESTINO/tablas $DESTINO/systemd $DESTINO/indices $DESTINO/kibana -type d -exec chmod 0750 {} +
      sudo find $DESTINO/pyproject.toml $DESTINO/requirements-dev.txt $DESTINO/README.md $DESTINO/scripts $DESTINO/src $DESTINO/tests $DESTINO/tablas $DESTINO/systemd $DESTINO/indices $DESTINO/kibana -type f -exec chmod 0640 {} +
      sudo find $DESTINO/scripts -type f -name '*.sh' -exec chmod 0750 {} +
      echo \"Desplegado en $DESTINO: \$(sudo find $DESTINO/src $DESTINO/tests -type f | wc -l) ficheros en src/ y tests/\""
