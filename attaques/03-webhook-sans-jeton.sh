#!/usr/bin/env bash
# Étape 10 — un attaquant sur le réseau peut-il injecter de fausses alertes ?
# Usage (sur Kali) :  bash 03-webhook-sans-jeton.sh 192.168.56.10
# Résultat attendu : HTTP 403 dans les deux cas (credential Header Auth du webhook n8n).

set -uo pipefail
SOC="${1:-}"
[[ -n "$SOC" ]] || { echo "Usage : bash $0 <IP_soc-lab>" >&2; exit 1; }
URL="http://$SOC:5678/webhook/wazuh-alert"

echo "1. Sans jeton :"
curl -s -o /dev/null -w "   HTTP %{http_code}\n" -X POST "$URL" -H 'Content-Type: application/json' -d @alerte-exemple-ip-publique.json

echo "2. Avec un mauvais jeton :"
curl -s -o /dev/null -w "   HTTP %{http_code}\n" -X POST "$URL" -H 'Content-Type: application/json' \
  -H 'X-SOC-Token: devine-moi' -d @alerte-exemple-ip-publique.json
