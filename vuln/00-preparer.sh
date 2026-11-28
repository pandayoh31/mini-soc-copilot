#!/usr/bin/env bash
# Module 2 — prépare soc-lab : Juice Shop (cible), code source de Juice Shop, images des scanners.
# Depuis Windows :  vagrant ssh soc-lab -c "sudo bash /vagrant/vuln/00-preparer.sh"
# Rejouable. Compter 10 à 15 min la première fois (environ 4 Go d'images).
set -euo pipefail
ICI=/vagrant/vuln
SRC=/opt/juice-shop-src
# shellcheck disable=SC1091
source "$ICI/versions.env"

echo "== 1/4 Paquets"
apt-get install -y -qq git jq >/dev/null

echo "== 2/4 Juice Shop (cible DAST), sur 192.168.56.10:3000 uniquement"
docker compose -f "$ICI/docker-compose.vuln.yml" --env-file "$ICI/versions.env" up -d

echo "== 3/4 Code source de Juice Shop (cible SAST), branche master = dernière version publiée"
if [[ ! -d "$SRC/.git" ]]; then
  git clone --depth 1 https://github.com/juice-shop/juice-shop.git "$SRC"
fi
echo "Version du code : $(jq -r .version "$SRC/package.json")"

echo "== 4/4 Images des scanners"
docker pull -q "$SEMGREP_IMAGE"
docker pull -q "$ZAP_IMAGE"
docker pull -q "$TRIVY_IMAGE"

mkdir -p "$ICI/resultats"
echo
echo "Prêt. Juice Shop : http://192.168.56.10:3000 (attendre ~30 s au premier démarrage)"
docker exec juice-shop node -e "console.log('Version de l image : ' + require('/juice-shop/package.json').version)" 2>/dev/null || true
echo "Si les deux versions diffèrent, le SAST et le DAST ne portent pas sur le même code : le noter."
