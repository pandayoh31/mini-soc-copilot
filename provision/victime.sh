#!/usr/bin/env bash
# Provisioning de la victime (lancé par Vagrant en root).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

sed 's/\r$//' /vagrant/victime/01-preparer-victime.sh > /tmp/prep.sh
bash /tmp/prep.sh 192.168.56.10

# Le compte vagrant a le mot de passe public "vagrant" : on le verrouille pour que
# la seule faiblesse volontaire du lab reste testuser (Vagrant continue d'entrer par clé SSH).
passwd -l vagrant

mkdir -p /home/vagrant/victime
for f in /vagrant/victime/*.sh; do sed 's/\r$//' "$f" > "/home/vagrant/victime/$(basename "$f")"; done
chown -R vagrant:vagrant /home/vagrant/victime
echo "Victime prête : 192.168.56.20, agent Wazuh 'victime' enregistré auprès de 192.168.56.10"
