#!/usr/bin/env bash
# À lancer sur la VM "victime" (Ubuntu Server 24.04), avec ton compte admin :
#   sudo bash 01-preparer-victime.sh 192.168.56.10
# Argument : IP du manager Wazuh (soc-lab).
#
# Ce script :
#   1. active l'authentification SSH par mot de passe (volontairement faible : c'est une cible de lab)
#   2. crée un compte de test "testuser" au mot de passe faible
#   3. installe et enregistre l'agent Wazuh
# Ne JAMAIS exposer cette VM hors du réseau host-only.

set -euo pipefail

MANAGER_IP="${1:-}"
if [[ -z "$MANAGER_IP" ]]; then
  echo "Usage : sudo bash $0 <IP_du_manager_Wazuh>" >&2
  exit 1
fi
if [[ $EUID -ne 0 ]]; then
  echo "Lance ce script avec sudo." >&2
  exit 1
fi

echo "[1/3] SSH : authentification par mot de passe autorisée (lab uniquement)"
apt-get update -qq
apt-get install -y -qq openssh-server curl gnupg
cat > /etc/ssh/sshd_config.d/99-lab-soc.conf <<'EOF'
# Lab Mini SOC Copilot : cible volontairement faible
PasswordAuthentication yes
KbdInteractiveAuthentication no
MaxAuthTries 6
EOF
# Ubuntu 24.04 : cloud-init peut forcer "PasswordAuthentication no" dans un autre fichier
if [[ -f /etc/ssh/sshd_config.d/50-cloud-init.conf ]]; then
  sed -i 's/^PasswordAuthentication no/PasswordAuthentication yes/' /etc/ssh/sshd_config.d/50-cloud-init.conf
fi
systemctl restart ssh

echo "[2/3] Compte de test 'testuser' (mot de passe faible, présent dans la wordlist du lab)"
if ! id testuser &>/dev/null; then
  useradd -m -s /bin/bash testuser
fi
echo 'testuser:Soleil2026!' | chpasswd

echo "[3/3] Agent Wazuh (dépôt officiel 4.x) enregistré auprès de $MANAGER_IP"
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH \
  | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  > /etc/apt/sources.list.d/wazuh.list
apt-get update -qq
WAZUH_MANAGER="$MANAGER_IP" WAZUH_AGENT_NAME="victime" apt-get install -y wazuh-agent
systemctl daemon-reload
systemctl enable --now wazuh-agent

# Évite une mise à jour automatique de l'agent plus récente que le manager
sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
apt-get update -qq

echo
echo "Terminé. Vérifie : sudo systemctl status wazuh-agent"
echo "Puis dans le dashboard Wazuh : Agents -> 'victime' doit être Active."
