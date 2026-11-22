#!/usr/bin/env bash
# Remet la victime dans son état initial entre deux séries de tests.
# sudo bash 03-nettoyage.sh            -> supprime le compte de persistance
# sudo bash 03-nettoyage.sh --tout     -> supprime aussi testuser et referme SSH par mot de passe

set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Lance ce script avec sudo." >&2; exit 1; }

id support_tmp &>/dev/null && userdel -r support_tmp 2>/dev/null && echo "support_tmp supprimé"

if [[ "${1:-}" == "--tout" ]]; then
  id testuser &>/dev/null && userdel -r testuser 2>/dev/null && echo "testuser supprimé"
  rm -f /etc/ssh/sshd_config.d/99-lab-soc.conf
  systemctl restart ssh
  echo "SSH par mot de passe désactivé (configuration par défaut restaurée)"
fi
