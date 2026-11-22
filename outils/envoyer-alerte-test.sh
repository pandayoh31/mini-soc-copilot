#!/usr/bin/env bash
# Envoie une alerte d'exemple à n8n EN PASSANT PAR le vrai script d'intégration Wazuh,
# avec le jeton lu dans le .env de la VM (il n'apparaît jamais à l'écran).
# Depuis Windows :
#   vagrant ssh soc-lab -c "sudo bash /vagrant/outils/envoyer-alerte-test.sh test"          -> URL de test n8n
#   vagrant ssh soc-lab -c "sudo bash /vagrant/outils/envoyer-alerte-test.sh prod"          -> URL de production
#   vagrant ssh soc-lab -c "sudo bash /vagrant/outils/envoyer-alerte-test.sh prod 1.2.3.4"  -> avec une IP publique
set -euo pipefail
MODE="${1:-test}"
IP="${2:-192.168.56.105}"
DST=/opt/mini-soc-copilot
# shellcheck disable=SC1091
source "$DST/.env"
case "$MODE" in
  test) URL=http://127.0.0.1:5678/webhook-test/wazuh-alert ;;
  prod) URL=http://127.0.0.1:5678/webhook/wazuh-alert ;;
  *) echo "Mode : test ou prod" >&2; exit 1 ;;
esac
sed "s/__IP__/$IP/g" "$DST/attaques/alerte-exemple-ip-publique.json" > /tmp/alerte-test.json
/var/ossec/framework/python/bin/python3 /var/ossec/integrations/custom-n8n.py /tmp/alerte-test.json "$SOC_WEBHOOK_TOKEN" "$URL" || true
echo "Dernière ligne du journal d'intégration :"
tail -n 1 /var/ossec/logs/integrations.log
