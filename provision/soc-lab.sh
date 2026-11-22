#!/usr/bin/env bash
# Provisioning de soc-lab (lancé par Vagrant en root). Rejouable : chaque étape vérifie si elle est déjà faite.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

SRC=/vagrant                       # dossier du projet sur Windows, partagé dans la VM
DST=/opt/mini-soc-copilot          # copie de travail dans la VM (les secrets restent ici)
WAZUH_VERSION=4.14
MODEL=qwen2.5:7b

step() { echo; echo "===== $* ====="; }

step "0/7 Disque : utiliser tout l'espace du disque virtuel"
# Les box Ubuntu n'allouent qu'une partie du disque (LVM) à la racine : on étend si de l'espace reste libre.
if command -v vgs >/dev/null && [[ "$(vgs --noheadings -o vg_free --units g --nosuffix 2>/dev/null | head -1 | tr -d ' ' | cut -d. -f1)" -gt 1 ]]; then
  LV=$(findmnt -n -o SOURCE /)
  lvextend -r -l +100%FREE "$LV"
fi
df -h /

step "1/7 Paquets de base"
apt-get update -qq
apt-get install -y -qq curl jq rsync openssl ca-certificates gnupg >/dev/null

step "2/7 Copie du projet dans $DST"
mkdir -p "$DST"
rsync -a --delete --exclude '.env' --exclude '.vagrant' --exclude 'provision' "$SRC"/ "$DST"/
# Si un fichier a été ouvert sous Windows, on retire les fins de ligne CRLF
find "$DST" -type f \( -name '*.sh' -o -name '*.py' -o -name '*.sql' -o -name '*.yml' -o -name '*.js' \) -exec sed -i 's/\r$//' {} +

step "3/7 Secrets (.env) — générés une seule fois, ne quittent pas la VM"
if [[ ! -f "$DST/.env" ]]; then
  cat > "$DST/.env" <<ENV
POSTGRES_PASSWORD=$(openssl rand -hex 24)
SOC_HMAC_SECRET=$(openssl rand -hex 32)
SOC_PUBLIC_URL=http://192.168.56.10:5678
SOC_WEBHOOK_TOKEN=$(openssl rand -hex 32)
ENV
  chmod 600 "$DST/.env"
  echo ".env créé"
else
  echo ".env déjà présent, conservé"
fi
# shellcheck disable=SC1091
source "$DST/.env"

step "4/7 Wazuh $WAZUH_VERSION tout-en-un (10 à 20 min)"
if [[ ! -d /var/ossec ]]; then
  cd /root
  curl -sO "https://packages.wazuh.com/${WAZUH_VERSION}/wazuh-install.sh"
  bash ./wazuh-install.sh -a
  tar -O -xf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt > /root/wazuh-passwords.txt
  chmod 600 /root/wazuh-passwords.txt
  # Recommandation Wazuh : bloquer les mises à jour automatiques des composants
  sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list && apt-get update -qq
else
  echo "Wazuh déjà installé"
fi

step "5/7 Docker"
if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sh
fi
usermod -aG docker vagrant

step "6/7 Stack n8n + Postgres + Ollama, modèle $MODEL"
cd "$DST"
docker image prune -f >/dev/null || true
docker compose up -d
sleep 8   # laisse Ollama démarrer
docker exec soc-ollama ollama list | grep -q "${MODEL%%:*}" || docker exec soc-ollama ollama pull "$MODEL"

step "7/7 Intégration Wazuh -> n8n"
install -o root -g wazuh -m 750 "$DST/wazuh/custom-n8n.py" /var/ossec/integrations/custom-n8n.py
install -o root -g wazuh -m 750 /var/ossec/integrations/slack /var/ossec/integrations/custom-n8n
if ! grep -q '<name>custom-n8n</name>' /var/ossec/etc/ossec.conf; then
  sed "s/REMPLACE_PAR_SOC_WEBHOOK_TOKEN/${SOC_WEBHOOK_TOKEN}/" "$DST/wazuh/ossec-integration.xml" \
    | sed '/^<!--/,/-->$/d' > /tmp/integration.xml
  # insère le bloc juste avant la DERNIÈRE balise </ossec_config>
  last=$(grep -n '</ossec_config>' /var/ossec/etc/ossec.conf | tail -1 | cut -d: -f1)
  sed -i "$((last-1))r /tmp/integration.xml" /var/ossec/etc/ossec.conf
  rm -f /tmp/integration.xml
  systemctl restart wazuh-manager
  echo "Intégration ajoutée à ossec.conf"
else
  echo "Intégration déjà présente"
fi

cat <<MSG

==================================================================
 soc-lab prêt.
   Dashboard Wazuh : https://192.168.56.10   (utilisateur admin)
   n8n             : http://192.168.56.10:5678
 Mots de passe et secrets (à lire toi-même, jamais à coller dans un chat) :
   vagrant ssh soc-lab -c "sudo cat /root/wazuh-passwords.txt | grep -A1 \"'admin'\""
   vagrant ssh soc-lab -c "sudo cat $DST/.env"
==================================================================
MSG
