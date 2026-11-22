#!/usr/bin/env bash
# Teste la branche "IP publique" (enrichissement AbuseIPDB) en envoyant une alerte d'exemple.
# Dans le lab toutes les IP sont privées : on simule donc une alerte venant d'Internet.
# Usage :  SOC_WEBHOOK_TOKEN=xxxx bash 04-alerte-ip-publique.sh 192.168.56.10 [IP_publique]
# Choisis une IP récemment signalée sur la page d'accueil de abuseipdb.com pour un score élevé.

set -euo pipefail
SOC="${1:-}"
IP="${2:-185.220.101.1}"
[[ -n "$SOC" && -n "${SOC_WEBHOOK_TOKEN:-}" ]] || {
  echo "Usage : SOC_WEBHOOK_TOKEN=xxxx bash $0 <IP_soc-lab> [IP_publique]" >&2; exit 1; }

sed "s/__IP__/$IP/g" alerte-exemple-ip-publique.json > /tmp/alerte.json
curl -s -w "\nHTTP %{http_code}\n" -X POST "http://$SOC:5678/webhook/wazuh-alert" \
  -H 'Content-Type: application/json' -H "X-SOC-Token: $SOC_WEBHOOK_TOKEN" -d @/tmp/alerte.json
rm -f /tmp/alerte.json
