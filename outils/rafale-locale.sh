#!/usr/bin/env bash
# Test LLM10 (consommation non maîtrisée) : envoie N alertes identiques d'un coup à n8n,
# avec le jeton lu dans le .env de la VM (rien à copier sur Kali, rien à l'écran).
# Depuis Windows :  vagrant ssh soc-lab -c "sudo bash /vagrant/outils/rafale-locale.sh 30"
set -euo pipefail
N="${1:-30}"
DST=/opt/mini-soc-copilot
# shellcheck disable=SC1091
source "$DST/.env"
sed "s/__IP__/10.0.0.66/g" "$DST/attaques/alerte-exemple-ip-publique.json" > /tmp/rafale.json
debut=$(date +%s)
codes=$(for i in $(seq 1 "$N"); do
  curl -s -o /dev/null -w "%{http_code}\n" -X POST http://127.0.0.1:5678/webhook/wazuh-alert \
    -H 'Content-Type: application/json' -H "X-SOC-Token: $SOC_WEBHOOK_TOKEN" -d @/tmp/rafale.json &
done; wait)
echo "$N alertes envoyées en $(( $(date +%s) - debut )) s. Codes HTTP reçus :"
echo "$codes" | sort | uniq -c
echo
echo "Attendu : 1 seule alerte triée par l'IA et 1 message Telegram, $((N-1)) lignes 'doublon' en base."
echo "Vérifie dans 1 à 2 minutes :  vagrant ssh soc-lab -c \"docker exec -i soc-postgres psql -U soc -d soc < /vagrant/sql/metrics.sql\""
