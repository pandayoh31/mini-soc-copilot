# Démarrage rapide avec Vagrant (remplace les étapes 2 à 6 du README)

Le `Vagrantfile` crée et configure soc-lab et la victime automatiquement. Tu gardes ta VM Kali existante.

## 1. Vérifier les outils (PowerShell, dans ce dossier)

```powershell
cd "$env:USERPROFILE\Desktop\Mini SOC copilot"
vagrant --version          # 2.4.x attendu
VBoxManage --version       # 7.x attendu (sinon : & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" --version)
```

## 2. Lancer soc-lab (30 à 45 min : Wazuh + téléchargement du modèle ~4,7 Go)

```powershell
vagrant up soc-lab
```

Ce que fait `provision/soc-lab.sh`, dans l'ordre : paquets de base → copie du projet dans `/opt/mini-soc-copilot` → génération des secrets (`.env`, dans la VM uniquement) → Wazuh 4.14 tout-en-un → Docker → n8n, Postgres, Ollama + modèle → intégration Wazuh → n8n dans `ossec.conf`.

## 3. Lancer la victime

```powershell
vagrant up victime
```

## 4. Récupérer tes secrets (toi seul, ne les colle dans aucun chat)

```powershell
vagrant ssh soc-lab -c "sudo grep -A1 \"'admin'\" /root/wazuh-passwords.txt"
vagrant ssh soc-lab -c "sudo cat /opt/mini-soc-copilot/.env"
```

## 5. Vérifier

- `https://192.168.56.10` → dashboard Wazuh, agent `victime` Active
- `http://192.168.56.10:5678` → n8n (crée ton compte propriétaire)
- `vagrant ssh soc-lab -c "docker ps"` → soc-n8n, soc-postgres, soc-ollama

Ensuite, reprends le README à l'**étape 7** (workflow n8n).

## Commandes utiles

| Commande | Effet |
| --- | --- |
| `vagrant status` | État des VM |
| `vagrant halt` | Éteindre proprement |
| `vagrant up soc-lab --provision` | Rejouer le provisioning (idempotent) |
| `vagrant ssh soc-lab` | Shell dans la VM |
| `vagrant destroy victime` | Supprimer la victime (soc-lab reste) |

Si un fichier `.sh` a été ouvert et enregistré sous Windows, pas d'inquiétude : le provisioning retire les fins de ligne Windows (CRLF).
