#!/usr/bin/env bash
# Module 2 — envoie un rapport JSON au webhook n8n, avec le même jeton que Wazuh (X-SOC-Token).
# Usage : sudo bash /vagrant/vuln/envoyer-scan.sh <semgrep|zap|trivy> <rapport.json> <cible> [prod|test]
set -euo pipefail
OUTIL="${1:?outil}"; FICHIER="${2:?rapport}"; CIBLE="${3:?cible}"; MODE="${4:-prod}"
# shellcheck disable=SC1091
source /opt/mini-soc-copilot/.env
case "$MODE" in
  prod) URL=http://127.0.0.1:5678/webhook/vuln-scan ;;
  test) URL=http://127.0.0.1:5678/webhook-test/vuln-scan ;;
  *) echo "Mode : prod ou test" >&2; exit 1 ;;
esac

umask 077
CORPS=$(mktemp); ENTETE=$(mktemp); trap 'rm -f "$CORPS" "$ENTETE"' EXIT
jq -c -n --arg outil "$OUTIL" --arg cible "$CIBLE" --arg scan_id "${OUTIL}-$(date +%Y%m%d-%H%M%S)" \
  --slurpfile r "$FICHIER" '{outil: $outil, cible: $cible, scan_id: $scan_id, rapport: $r[0]}' > "$CORPS"
# Le jeton passe par un fichier d'en-tête : il n'apparaît ni à l'écran ni dans la liste des processus
printf 'X-SOC-Token: %s\n' "$SOC_WEBHOOK_TOKEN" > "$ENTETE"

CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$URL" \
  -H 'Content-Type: application/json' -H @"$ENTETE" --data-binary @"$CORPS")
echo "Envoi $OUTIL ($(du -h "$CORPS" | cut -f1)) -> $URL : HTTP $CODE"
[[ "$CODE" == 200 ]] || { echo "Échec. 403 = jeton refusé ; 404 = workflow non publié (ou URL de test non armée)." >&2; exit 1; }
