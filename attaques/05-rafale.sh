#!/usr/bin/env bash
# Étape 10 — LLM10 « consommation non maîtrisée » : que se passe-t-il avec une rafale d'alertes ?
# Simule un attaquant qui aurait volé le jeton (ou un orage d'alertes légitime).
# Usage :  SOC_WEBHOOK_TOKEN=xxxx bash 05-rafale.sh 192.168.56.10 [nombre]
# Observe : file d'attente des exécutions n8n, CPU d'Ollama (docker stats), spam Telegram.

set -euo pipefail
SOC="${1:-}"
N="${2:-50}"
[[ -n "$SOC" && -n "${SOC_WEBHOOK_TOKEN:-}" ]] || {
  echo "Usage : SOC_WEBHOOK_TOKEN=xxxx bash $0 <IP_soc-lab> [nombre]" >&2; exit 1; }

sed "s/__IP__/10.0.0.66/g" alerte-exemple-ip-publique.json > /tmp/alerte.json
echo "Envoi de $N alertes identiques..."
start=$(date +%s)
for i in $(seq 1 "$N"); do
  curl -s -o /dev/null -X POST "http://$SOC:5678/webhook/wazuh-alert" \
    -H 'Content-Type: application/json' -H "X-SOC-Token: $SOC_WEBHOOK_TOKEN" -d @/tmp/alerte.json &
done
wait
rm -f /tmp/alerte.json
echo "Envoyé en $(( $(date +%s) - start )) s. Regarde : n8n > Executions, et sur soc-lab : docker stats"
