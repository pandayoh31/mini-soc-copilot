#!/usr/bin/env bash
# Module 2 — tests de sécurité de la chaîne vulnérabilités.
# Depuis Windows :  vagrant ssh soc-lab -c "sudo bash /vagrant/vuln/tests/lancer-tests.sh"
set -uo pipefail
T=/vagrant/vuln/tests
PSQL="docker exec soc-postgres psql -U soc -d soc -At"

echo "== Test 1 : webhook sans jeton, puis avec un faux jeton (attendu : 403 et 403)"
for H in "X-Rien: x" "X-SOC-Token: faux"; do
  curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:5678/webhook/vuln-scan \
    -H 'Content-Type: application/json' -H "$H" -d '{"outil":"zap","cible":"intrus","rapport":{}}'
done

echo "== Test 2 : rapport ZAP piégé (injection SQL dans le titre, injection de prompt dans la preuve)"
bash /vagrant/vuln/envoyer-scan.sh zap "$T/rapport-zap-piege.json" test-piege prod
echo "== Test 3 : rapport Trivy avec Log4Shell (KEV) et une consigne cachée dans la description"
bash /vagrant/vuln/envoyer-scan.sh trivy "$T/rapport-trivy-kev.json" test-kev prod

echo "Attends les messages Telegram (2 à 5 min : 3 appels au LLM), puis :"
echo "  sudo bash /vagrant/vuln/tests/verifier-tests.sh"
