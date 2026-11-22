#!/usr/bin/env bash
# Cherche dans les alertes Wazuh les connexions SSH réussies sur la victime (dernières 200 alertes de l'agent).
# Depuis Windows :  vagrant ssh soc-lab -c "sudo bash /vagrant/outils/chercher-connexions.sh"
set -euo pipefail
F=/var/ossec/logs/alerts/alerts.json
echo "Alertes de connexion / authentification sur 'victime' (heure, règle, niveau, description) :"
grep '"name":"victime"' "$F" | tail -n 200 \
  | jq -r 'select(.rule.groups | index("authentication_success")) | "\(.timestamp[11:19])  règle \(.rule.id)  niveau \(.rule.level)  \(.rule.description)"' \
  | tail -n 20
echo
echo "Seuil d'envoi vers n8n : niveau >= 7. Toute ligne de niveau inférieur n'atteint jamais le SOC Copilot."
