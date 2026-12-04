#!/usr/bin/env bash
# Sube al SOC los avisos AA de CISA descargados a mano y genera su avisos.csv.
#
# Uso, en el anfitrión (Git Bash), desde la carpeta middleware/ del repositorio:
#   TFG_CLAVE_SSH=~/.ssh/<clave> TFG_SOC_USUARIO=<usuario> bash scripts/subir_cisa.sh <carpeta>
#
# La carpeta debe contener solo:
#   - aaNN-NNNx.html   página de cada aviso («Guardar como… → Página web, solo HTML»);
#   - el STIX JSON de cada aviso, con el nombre con que lo guarda el navegador.
#
# Qué hace:
# 1. descargas.tsv: fichero, hora de descarga (la del fichero, en UTC) y SHA256 en el anfitrión;
# 2. copia todo a /opt/tfg/middleware/datos/entrada/cisa/<sello>/ (root:tfg-middleware, 0750/0640:
#    el middleware lo lee, pero no lo cambia); nunca sobrescribe una carpeta anterior;
# 3. genera avisos.csv como tfg-middleware (python -m tfg_middleware.colectores.cisa csv), que
#    comprueba de nuevo cada SHA256, y lo muestra para revisarlo.
set -euo pipefail

# Clave SSH y usuario del SOC (el puerto 2222 del anfitrión llega al 22 del SOC por la NAT).
readonly CLAVE="${TFG_CLAVE_SSH:?Falta TFG_CLAVE_SSH (clave SSH del SOC)}"
readonly USUARIO="${TFG_SOC_USUARIO:?Falta TFG_SOC_USUARIO (usuario del SOC)}"
readonly ENTRADA="/opt/tfg/middleware/datos/entrada/cisa"
SSH=(ssh -i "$CLAVE" -o IdentitiesOnly=yes -o BatchMode=yes -p 2222 "$USUARIO@127.0.0.1")

carpeta="${1:?Uso: bash scripts/subir_cisa.sh <carpeta con los avisos>}"
[[ -d "$carpeta" ]] || { echo "No existe la carpeta $carpeta" >&2; exit 1; }
cd "$carpeta"

shopt -s nullglob nocaseglob
ficheros=(*.html *.json)
shopt -u nocaseglob
(( ${#ficheros[@]} > 0 )) || { echo "No hay .html ni .json en $carpeta" >&2; exit 1; }
# Mismo criterio que el CSV (entrada.py): sin ruta, espacios ni «..»; «#()» los usa CISA en algún STIX.
readonly NOMBRE_VALIDO='^[A-Za-z0-9][A-Za-z0-9._#()-]*$'
for f in "${ficheros[@]}"; do
  [[ "$f" =~ $NOMBRE_VALIDO && "$f" != *..* ]] || { echo "Nombre no admitido (letras, cifras y . _ - # ( )): $f" >&2; exit 1; }
done
for f in *; do
  [[ -f "$f" && "$f" != descargas.tsv ]] || continue
  [[ " ${ficheros[*]} " == *" $f "* ]] || { echo "Fichero inesperado en la carpeta: $f" >&2; exit 1; }
done

# 1. Hora de descarga y SHA256 en el anfitrión
: > descargas.tsv
for f in "${ficheros[@]}"; do
  printf '%s\t%s\t%s\n' "$f" "$(date -u -d "@$(stat -c %Y "$f")" +%Y-%m-%dT%H:%M:%SZ)" \
    "$(sha256sum "$f" | cut -c1-64)" >> descargas.tsv
done
echo "descargas.tsv: ${#ficheros[@]} ficheros"

# 2 y 3. Copia al SOC y CSV
sello="$(date -u +%Y%m%dT%H%M%SZ)"
tar -cf - descargas.tsv "${ficheros[@]}" | "${SSH[@]}" "set -euo pipefail
  T=\$(mktemp -d); tar -C \"\$T\" -xf -
  D=$ENTRADA/$sello
  sudo install -d -o root -g tfg-middleware -m 0750 /opt/tfg/middleware/datos/entrada $ENTRADA
  if sudo test -e \"\$D\"; then echo \"Ya existe \$D\" >&2; rm -rf \"\$T\"; exit 1; fi
  sudo install -d -o root -g tfg-middleware -m 0750 \"\$D\"
  sudo install -o root -g tfg-middleware -m 0640 \"\$T\"/* \"\$D\"/
  rm -rf \"\$T\"
  sudo sh -c \"cd /opt/tfg/middleware && sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src \
    .venv/bin/python -m tfg_middleware.colectores.cisa csv --carpeta \$D\" | sudo tee \"\$D/avisos.csv\" >/dev/null
  sudo chown root:tfg-middleware \"\$D/avisos.csv\"; sudo chmod 0640 \"\$D/avisos.csv\"
  if [ \"\$(sudo cat \"\$D/avisos.csv\" | wc -l)\" -le 1 ]; then echo \"avisos.csv vacío: revisa los errores de arriba\" >&2; exit 1; fi
  echo \"Subido a \$D:\"; sudo ls -l \"\$D\"; echo; sudo cat \"\$D/avisos.csv\""
echo
echo "Revisa avisos.csv. Para procesar, en el SOC:"
echo "  sudo sh -c \"cd /opt/tfg/middleware && sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m tfg_middleware.colectores.cisa procesar --carpeta $ENTRADA/$sello\""
