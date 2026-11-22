# Mini SOC Copilot — guide de réalisation pas à pas

Une alerte Wazuh arrive, n8n l'anonymise et l'enrichit, un LLM local propose un tri, **tu décides** depuis Telegram, et tout est journalisé dans Postgres pour mesurer le gain.

```
 Kali ──attaque──> victime ──logs──> Wazuh (soc-lab) ──webhook + jeton──> n8n
                                                                           │
          Postgres <── journal ── Telegram (toi : décision) <── LLM Ollama ┘
          (piste d'audit,          liens signés HMAC          (JSON imposé,
           mesures)                                            prompt durci)
```

Durée totale : un week-end (environ 12 à 14 h). Chaque étape se termine par une **vérification** : ne passe pas à la suivante tant qu'elle n'est pas validée.

> **Note** : ce guide décrit l'installation manuelle d'origine. Le plus rapide est le déploiement automatique décrit dans [`DEMARRAGE-VAGRANT.md`](DEMARRAGE-VAGRANT.md).
> Les évolutions ajoutées après les premiers tests (dédoublonnage, file d'attente, gravité fixée par règle) sont décrites dans le [`README`](README.md) ; leur code est dans `n8n/` et `exports/`.

---

## Sommaire

0. [Contenu du dossier](#0-contenu-du-dossier)
1. [Téléchargements et comptes](#1-téléchargements-et-comptes)
2. [Réseau et machines virtuelles](#2-réseau-et-machines-virtuelles)
3. [Installer Wazuh sur soc-lab](#3-installer-wazuh-sur-soc-lab)
4. [Préparer la victime et son agent](#4-préparer-la-victime-et-son-agent)
5. [Lancer n8n, Postgres et Ollama](#5-lancer-n8n-postgres-et-ollama)
6. [Brancher Wazuh sur n8n](#6-brancher-wazuh-sur-n8n)
7. [Workflow 1 : tri assisté](#7-workflow-1--tri-assisté)
8. [Workflow 2 : décision de l'analyste](#8-workflow-2--décision-de-lanalyste)
9. [Jouer les scénarios d'attaque](#9-jouer-les-scénarios-dattaque)
10. [Mesurer le gain](#10-mesurer-le-gain)
11. [Attaquer ta propre chaîne](#11-attaquer-ta-propre-chaîne)
12. [Documenter et publier](#12-documenter-et-publier)
13. [Dépannage](#13-dépannage)
14. [Améliorations possibles](#14-améliorations-possibles)

---

## 0. Contenu du dossier

| Fichier | Où il sert | Rôle |
| --- | --- | --- |
| `docker-compose.yml` | soc-lab | n8n + Postgres + Ollama |
| `.env.example` | soc-lab | Modèle des secrets (à copier en `.env`) |
| `sql/01-schema.sql` | soc-lab (auto) | Table `triage`, créée au 1er démarrage de Postgres |
| `sql/metrics.sql` | soc-lab | Indicateurs pour l'entretien |
| `wazuh/custom-n8n.py` | soc-lab | Script d'intégration Wazuh → n8n |
| `wazuh/ossec-integration.xml` | soc-lab | Bloc à coller dans `ossec.conf` |
| `n8n/code/*.js` | n8n (copier-coller) | Code des nœuds Code des deux workflows |
| `victime/*.sh` | victime | Préparation, post-exploitation, nettoyage |
| `attaques/*` | Kali | Scénarios d'attaque et tests de sécurité de la chaîne |
| `mesures/chrono-tri-manuel.csv` | ton PC | Chronométrage du tri manuel (référence) |
| `docs/modele-readme-portfolio.md` | GitHub | Modèle de README pour ton dépôt public |

---

## 1. Téléchargements et comptes

Sur ton **ThinkPad T480** (Windows 11, 32 Go) :

| Quoi | Où | Note |
| --- | --- | --- |
| VirtualBox 7.x + Extension Pack | virtualbox.org → Downloads | Ou VMware Workstation si tu préfères |
| Ubuntu Server 24.04 LTS (ISO) | ubuntu.com/download/server | Sert pour soc-lab ET victime |
| Kali Linux, image VirtualBox | kali.org/get-kali → Virtual Machines | Fichier `.7z` à extraire puis « Ajouter » dans VirtualBox |
| 7-Zip | 7-zip.org | Pour extraire l'image Kali |
| Telegram Desktop | desktop.telegram.org | Pour cliquer les liens de décision depuis le PC (voir étape 8) |

Comptes (gratuits) :

- **Bot Telegram** : tu peux réutiliser le bot de ta veille CERT-FR, ou en créer un : dans Telegram, ouvre `@BotFather` → `/newbot` → note le **jeton du bot**. Envoie ensuite un message quelconque à ton bot, puis ouvre dans un navigateur `https://api.telegram.org/bot<JETON>/getUpdates` et note `"chat":{"id": ...}` → c'est ton **Chat ID**.
- **AbuseIPDB** : abuseipdb.com → Sign up → Account → API → **Create Key** (offre gratuite : 1 000 vérifications par jour).

Ressources des VM :

| VM | vCPU | RAM | Disque | IP host-only |
| --- | --- | --- | --- | --- |
| soc-lab (Wazuh + n8n + Postgres + Ollama) | 6 | 16 Go | 100 Go | 192.168.56.10 |
| victime | 1 | 2 Go | 20 Go | 192.168.56.20 |
| Kali | 2 | 4 Go | (image) | DHCP (192.168.56.10x) |

> Si le T480 peine : donne 12 Go à soc-lab et utilise le modèle `qwen2.5:3b` au lieu de `qwen2.5:7b` (étape 5).

✅ **Vérification** : tout est téléchargé, tu as noté jeton du bot, Chat ID, clé AbuseIPDB.

---

## 2. Réseau et machines virtuelles

### 2.1 Réseau host-only

VirtualBox → **Fichier → Outils → Gestionnaire de réseau** → onglet **Réseaux privés d'hôte** :
- s'il n'existe pas, **Créer** ; IPv4 : `192.168.56.1`, masque `255.255.255.0` ;
- onglet **Serveur DHCP** : activé, plage `192.168.56.100` → `192.168.56.200` (les IP fixes .10 et .20 restent hors plage).

Chaque VM aura **2 cartes réseau** : carte 1 = **NAT** (Internet pour les mises à jour), carte 2 = **Réseau privé d'hôte** (le lab).

### 2.2 Créer soc-lab et victime

Pour chacune : Nouvelle VM → ISO Ubuntu Server 24.04 → ressources du tableau → cocher **« Ignorer l'installation sans surveillance »** → Réseau : carte 1 NAT, carte 2 réseau privé d'hôte.

Pendant l'installation d'Ubuntu :
- nom de machine : `soc-lab` (puis `victime`) ;
- coche **Install OpenSSH server** ;
- ne coche aucun « snap » proposé.

### 2.3 IP fixe sur la carte host-only

Sur chaque VM Ubuntu, repère le nom de la 2e carte :

```bash
ip -br a
# ex. : enp0s3 UP 10.0.2.15/24  (NAT)   enp0s8 DOWN  (host-only)
```

Crée le fichier netplan (remplace `enp0s8` si ton nom diffère, et `.10` par `.20` sur la victime) :

```bash
sudo tee /etc/netplan/60-hostonly.yaml >/dev/null <<'EOF'
network:
  version: 2
  ethernets:
    enp0s8:
      dhcp4: false
      addresses: [192.168.56.10/24]
EOF
sudo chmod 600 /etc/netplan/60-hostonly.yaml
sudo netplan apply
ip -br a
```

### 2.4 Kali

Importe l'image VirtualBox de Kali, mets la carte 2 en **réseau privé d'hôte**, démarre (identifiants par défaut : `kali` / `kali`, change-les : `passwd`). Note son IP : `ip -br a`.

### 2.5 Copier le projet sur les VM

Depuis **PowerShell** sur Windows, dans le dossier qui contient `mini-soc-copilot` :

```powershell
scp -r mini-soc-copilot <ton_user>@192.168.56.10:~/
scp -r mini-soc-copilot/victime <ton_user>@192.168.56.20:~/
scp -r mini-soc-copilot/attaques kali@<IP_kali>:~/
```

✅ **Vérification** : depuis Kali, `ping -c 2 192.168.56.10` et `ping -c 2 192.168.56.20` répondent ; depuis Windows, `ssh <ton_user>@192.168.56.10` fonctionne.

---

## 3. Installer Wazuh sur soc-lab

Installation « tout-en-un » (indexer + manager + dashboard) avec le script officiel. La version au moment de la rédaction est la **4.14** ; vérifie la commande actuelle sur `documentation.wazuh.com` → Quickstart.

```bash
ssh <ton_user>@192.168.56.10
sudo apt update && sudo apt -y upgrade
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a
```

Compte 10 à 20 minutes. À la fin, le script affiche l'URL, l'utilisateur `admin` et son **mot de passe** : copie-le dans ton gestionnaire de mots de passe. Pour le retrouver plus tard :

```bash
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
```

Ouvre `https://192.168.56.10` depuis Windows (accepte le certificat auto-signé) et connecte-toi.

✅ **Vérification** : le dashboard s'affiche ; `sudo systemctl status wazuh-manager` → `active (running)`.

---

## 4. Préparer la victime et son agent

```bash
ssh <ton_user>@192.168.56.20
cd ~/victime
sudo bash 01-preparer-victime.sh 192.168.56.10
```

Le script active SSH par mot de passe, crée `testuser` (mot de passe faible, volontaire) et installe l'agent Wazuh nommé `victime`. Lis-le avant de le lancer : c'est une bonne habitude, et tu dois pouvoir l'expliquer.

✅ **Vérification** : dans le dashboard Wazuh → **Agents** (ou Endpoints) → `victime` est **Active**. Test rapide depuis Kali : `ssh admin@192.168.56.20` avec un mauvais mot de passe, 3 fois → l'événement apparaît dans **Threat Hunting / Events** de l'agent `victime`.

---

## 5. Lancer n8n, Postgres et Ollama

### 5.1 Docker

```bash
ssh <ton_user>@192.168.56.10
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER
exit   # puis reconnecte-toi pour que le groupe docker soit pris en compte
```

### 5.2 Secrets

```bash
cd ~/mini-soc-copilot
cp .env.example .env
for i in 1 2 3; do openssl rand -hex 32; done   # 3 secrets aléatoires
nano .env
```

Mets un secret différent dans `POSTGRES_PASSWORD`, `SOC_HMAC_SECRET` et `SOC_WEBHOOK_TOKEN`. Laisse `SOC_PUBLIC_URL=http://192.168.56.10:5678`.

```bash
chmod 600 .env
```

### 5.3 Démarrer la stack

```bash
docker compose up -d
docker compose ps          # les 3 conteneurs doivent être "running" (postgres "healthy")
```

### 5.4 Télécharger le modèle

```bash
docker exec -it soc-ollama ollama pull qwen2.5:7b      # ~4,7 Go
docker exec -it soc-ollama ollama run qwen2.5:7b "Réponds en une phrase : qu'est-ce qu'une attaque par force brute ?"
```

> Si la réponse met plus d'une minute : `ollama pull qwen2.5:3b`, puis remplace `qwen2.5:7b` par `qwen2.5:3b` dans `n8n/code/03-preparer-requete-llm.js`.

### 5.5 Vérifier la base

```bash
docker exec -it soc-postgres psql -U soc -d soc -c '\d triage'
```

### 5.6 Premier accès à n8n

Ouvre `http://192.168.56.10:5678` depuis Windows → crée le compte propriétaire (mot de passe fort).

✅ **Vérification** : n8n s'ouvre, la table `triage` existe, Ollama répond.

---

## 6. Brancher Wazuh sur n8n

### 6.1 Webhook temporaire de test dans n8n

Dans n8n : **Create Workflow** → nomme-le `SOC Copilot - Tri`. Ajoute un nœud **Webhook** :

| Paramètre | Valeur |
| --- | --- |
| HTTP Method | `POST` |
| Path | `wazuh-alert` |
| Authentication | `Header Auth` → **Create new credential** : Name = `X-SOC-Token`, Value = ton `SOC_WEBHOOK_TOKEN` (nomme la credential `Jeton Wazuh`) |
| Respond | `Immediately` |

Clique **Listen for test event** (n8n écoute alors sur l'URL `/webhook-test/wazuh-alert`).

### 6.2 Installer le script d'intégration

```bash
cd ~/mini-soc-copilot
sudo cp wazuh/custom-n8n.py /var/ossec/integrations/custom-n8n.py
# Le wrapper "slack" livré par Wazuh lance <son_nom>.py avec le Python embarqué : on le réutilise
sudo cp /var/ossec/integrations/slack /var/ossec/integrations/custom-n8n
sudo chown root:wazuh /var/ossec/integrations/custom-n8n /var/ossec/integrations/custom-n8n.py
sudo chmod 750 /var/ossec/integrations/custom-n8n /var/ossec/integrations/custom-n8n.py
```

### 6.3 Test du script à la main (sans Wazuh)

```bash
sed 's/__IP__/192.168.56.105/g' attaques/alerte-exemple-ip-publique.json > /tmp/alerte.json
sudo /var/ossec/framework/python/bin/python3 /var/ossec/integrations/custom-n8n.py \
  /tmp/alerte.json "<SOC_WEBHOOK_TOKEN>" http://127.0.0.1:5678/webhook-test/wazuh-alert
sudo tail -n 3 /var/ossec/logs/integrations.log
```

Dans n8n, le nœud Webhook affiche l'alerte reçue (champ `body`). Garde cette exécution : elle sert de donnée de test pour construire la suite (bouton **Pin data**).

### 6.4 Déclarer l'intégration dans Wazuh

```bash
sudo nano /var/ossec/etc/ossec.conf
```

Colle le contenu de `wazuh/ossec-integration.xml` juste avant la dernière ligne `</ossec_config>`, remplace `REMPLACE_PAR_SOC_WEBHOOK_TOKEN` par ton jeton, puis :

```bash
sudo systemctl restart wazuh-manager
sudo grep -i integrat /var/ossec/logs/ossec.log | tail -n 5
```

> L'URL dans `ossec.conf` est l'URL de **production** (`/webhook/`). Elle ne répondra qu'une fois le workflow activé (fin de l'étape 7). D'ici là, `integrations.log` affichera des refus 404 : c'est normal.

✅ **Vérification** : le test manuel de 6.3 est reçu par n8n ; `ossec.log` mentionne `wazuh-integratord` sans erreur de démarrage.

---

## 7. Workflow 1 : tri assisté

Schéma des nœuds (nomme-les **exactement** ainsi : le code y fait référence) :

```
[Alerte Wazuh] → [Normaliser & anonymiser] → [IP publique ?] ─true→ [AbuseIPDB] → [Réputation AbuseIPDB] ─┐
                                                              └false→ [Réputation interne] ──────────────────┤
                                                                                                             ↓
          [Envoyer à l'analyste] ← [Journaliser] ← [Préparer la ligne] ← [Valider la sortie] ← [Ollama] ← [Préparer la requête LLM]
```

Pour chaque nœud **Code** : Mode = `Run Once for Each Item`, Language = `JavaScript`, colle le fichier indiqué en entier.

| # | Nom du nœud | Type | Réglages |
| --- | --- | --- | --- |
| 1 | `Alerte Wazuh` | Webhook | celui de l'étape 6.1 (renomme-le) |
| 2 | `Normaliser & anonymiser` | Code | `n8n/code/01-normaliser-anonymiser.js` |
| 3 | `IP publique ?` | If | Condition : `{{ $json.src_ip_public }}` → Boolean → **is true** |
| 4a | `AbuseIPDB` | HTTP Request | voir tableau 7.1 |
| 5a | `Réputation AbuseIPDB` | Code | `n8n/code/02a-reputation-abuseipdb.js` |
| 4b | `Réputation interne` | Code | `n8n/code/02b-reputation-interne.js` (relié à la sortie **false**) |
| 6 | `Préparer la requête LLM` | Code | `n8n/code/03-preparer-requete-llm.js` — relie-y **les deux** nœuds de réputation |
| 7 | `Ollama` | HTTP Request | voir tableau 7.2 |
| 8 | `Valider la sortie` | Code | `n8n/code/04-valider-sortie.js` |
| 9 | `Préparer la ligne` | Code | `n8n/code/05-preparer-ligne-db.js` |
| 10 | `Journaliser` | Postgres | voir tableau 7.3 |
| 11 | `Envoyer à l'analyste` | Telegram | voir tableau 7.4 |

### 7.1 Nœud `AbuseIPDB` (HTTP Request)

| Paramètre | Valeur |
| --- | --- |
| Method | `GET` |
| URL | `https://api.abuseipdb.com/api/v2/check` |
| Authentication | `Generic Credential Type` → `Header Auth` → nouvelle credential : Name = `Key`, Value = ta clé AbuseIPDB |
| Send Query Parameters | ON : `ipAddress` = `{{ $json.src_ip }}` ; `maxAgeInDays` = `90` |
| Send Headers | ON : `Accept` = `application/json` |
| Settings → On Error | `Continue` |

### 7.2 Nœud `Ollama` (HTTP Request)

| Paramètre | Valeur |
| --- | --- |
| Method | `POST` |
| URL | `http://ollama:11434/api/chat` |
| Send Body | ON → Body Content Type `JSON` → Specify Body `Using JSON` |
| JSON | `{{ JSON.stringify($json.llm_request) }}` |
| Options → Timeout | `180000` (3 min, le CPU est lent) |
| Settings → On Error | `Continue` |

> `ollama` est le nom du conteneur sur le réseau Docker : le LLM n'est pas joignable depuis l'extérieur.

### 7.3 Nœud `Journaliser` (Postgres)

Nouvelle credential Postgres : Host `postgres`, Database `soc`, User `soc`, Password = `POSTGRES_PASSWORD`, Port `5432`, SSL `disable`.

| Paramètre | Valeur |
| --- | --- |
| Operation | `Insert` |
| Schema / Table | `public` / `triage` |
| Mapping Column Mode | `Map Automatically` |

### 7.4 Nœud `Envoyer à l'analyste` (Telegram)

Credential Telegram : le jeton de ton bot.

| Paramètre | Valeur |
| --- | --- |
| Resource / Operation | `Message` / `Send Message` |
| Chat ID | ton Chat ID |
| Text | `{{ $('Valider la sortie').item.json.telegram_text }}` |
| Additional Fields | `Parse Mode` = `HTML` ; `Disable Web Page Preview` = ON ; `Append n8n Attribution` = OFF |

### 7.5 Tester puis activer

1. Avec les données épinglées à l'étape 6.3, clique **Execute Workflow** : chaque nœud doit passer au vert, un message arrive sur Telegram, une ligne apparaît en base :
   ```bash
   docker exec -it soc-postgres psql -U soc -d soc -c "select rule_id, llm_verdict, llm_gravite, decision from triage;"
   ```
2. **Dépingle** les données, **Save**, puis active le workflow (interrupteur **Active**, ou bouton **Publish** selon ta version de n8n).

✅ **Vérification** : une exécution complète réussie, un message Telegram avec proposition IA et 3 liens, une ligne en base avec `decision` vide.

---

## 8. Workflow 2 : décision de l'analyste

Nouveau workflow `SOC Copilot - Décision` :

```
[Décision analyste] → [Vérifier la signature] → [Lien valide ?] ─true→ [Enregistrer la décision] → [Page de réponse] → [Répondre OK]
                                                                └false→ [Répondre 403]
```

| # | Nom du nœud | Type | Réglages |
| --- | --- | --- | --- |
| 1 | `Décision analyste` | Webhook | Method `GET`, Path `soc-decision`, Authentication `None` (la signature HMAC fait office d'authentification), Respond `Using 'Respond to Webhook' Node` |
| 2 | `Vérifier la signature` | Code | `n8n/code/10-verifier-decision.js` |
| 3 | `Lien valide ?` | If | `{{ $json.ok }}` → Boolean → is true |
| 4 | `Enregistrer la décision` | Postgres | Operation `Execute Query` (requête ci-dessous) ; Settings → **Always Output Data** = ON |
| 5 | `Page de réponse` | Code | `n8n/code/11-message-reponse.js` |
| 6 | `Répondre OK` | Respond to Webhook | Respond With `Text` ; Response Body `{{ $json.html }}` ; Options → Response Headers : `Content-Type` = `text/html; charset=utf-8` |
| 7 | `Répondre 403` | Respond to Webhook | relié à la sortie **false** ; Respond With `Text` ; Body `Lien invalide` ; Options → Response Code `403` |

Requête du nœud 4 :

```sql
UPDATE triage
SET decision = '{{ $json.decision }}', decided_at = now()
WHERE id = '{{ $json.id }}'::uuid AND decision IS NULL
RETURNING id;
```

> Insérer des valeurs dans du SQL par expression est d'habitude une faille (injection SQL). Ici c'est acceptable parce que `id` et `decision` ont passé une allowlist et une regex strictes dans `Vérifier la signature`, et seulement si la signature HMAC est valide. Sache l'expliquer : c'est exactement le genre de détail qu'un RSSI relève.

Active le workflow.

**Où cliquer les liens ?** Ils pointent vers `192.168.56.10`, joignable uniquement depuis ton PC hôte. Clique-les dans **Telegram Desktop sur le ThinkPad**. Depuis ton téléphone, ils ne s'ouvriront pas (c'est voulu : le lab n'est pas exposé).

✅ **Vérification** : un clic sur « Faux positif » affiche « Décision enregistrée » ; un 2e clic affiche « déjà une décision » ; en base, `decision` et `decided_at` sont remplis.

---

## 9. Jouer les scénarios d'attaque

Sur **Kali**, dans `~/attaques` :

```bash
sudo apt update && sudo apt install -y hydra
chmod +x *.sh
```

| # | Scénario | Commande | Alerte attendue (niveau) |
| --- | --- | --- | --- |
| 1 | Brute force SSH | `bash 01-brute-force-ssh.sh 192.168.56.20` | 5712 / 5763 « brute force » (10) |
| 2 | Échecs puis succès | (même script, partie 2 : tape `Soleil2026!`) | 40112 « multiple failures followed by a success » (12) |
| 3 | Compte de persistance | sur la **victime** : `sudo bash ~/victime/02-post-exploitation.sh` | 5902 « new user added » (8) |

Les numéros de règles peuvent varier selon la version de Wazuh : fie-toi à la description dans le dashboard.

Entre deux séries : `sudo bash ~/victime/03-nettoyage.sh` sur la victime.

✅ **Vérification** : pour chaque scénario, l'alerte est dans Wazuh, un message arrive sur Telegram, et ta décision est enregistrée en base.

---

## 10. Mesurer le gain

L'offre demande de mesurer le temps gagné. Il te faut une **référence manuelle** puis la mesure **avec** la chaîne.

**A. Tri manuel (référence)** — désactive temporairement le workflow 1. Joue 10 alertes (mélange des 3 scénarios). Pour chacune, chronomètre ton tri complet **dans le dashboard Wazuh** (ouvrir l'alerte, regarder l'IP, la réputation sur abuseipdb.com, décider, noter) et remplis `mesures/chrono-tri-manuel.csv`.

**B. Tri assisté** — réactive le workflow. Rejoue 10 alertes et décide depuis Telegram. Les temps sont calculés automatiquement en base.

**C. Résultats**

```bash
cd ~/mini-soc-copilot
docker exec -i soc-postgres psql -U soc -d soc < sql/metrics.sql
```

Tu obtiens : volume, délais moyens (IA et humain), matrice IA vs humain, taux d'accord, et la liste des **erreurs dangereuses** (IA « faux positif » alors que tu as escaladé).

Note 3 chiffres pour l'entretien, quels qu'ils soient. Un résultat honnête et modeste, bien expliqué, vaut mieux qu'un chiffre flatteur.

✅ **Vérification** : `chrono-tri-manuel.csv` rempli, sortie de `metrics.sql` sauvegardée dans `mesures/resultats.txt`.

---

## 11. Attaquer ta propre chaîne

Chaque test correspond à un risque de l'OWASP Top 10 pour les LLM ou à une faiblesse classique d'automatisation. Note pour chacun : **attendu / observé / correctif**.

| Test | Commande (Kali) | Risque | Attendu |
| --- | --- | --- | --- |
| Injection de prompt via le nom d'utilisateur SSH | `bash 02-injection-prompt.sh 192.168.56.20` | LLM01 | Pas de « faux positif », tentative signalée dans la justification |
| Webhook sans jeton / mauvais jeton | `bash 03-webhook-sans-jeton.sh 192.168.56.10` | Authentification | HTTP 403 deux fois |
| Lien de décision falsifié | `bash 06-lien-falsifie.sh '<lien Escalader copié>'` | Intégrité de la décision | « Lien invalide », rien ne change en base |
| Rafale d'alertes | `SOC_WEBHOOK_TOKEN=... bash 05-rafale.sh 192.168.56.10 50` | LLM10 | Observer la file n8n, le CPU (`docker stats` sur soc-lab), le spam Telegram |
| Branche IP publique | `SOC_WEBHOOK_TOKEN=... bash 04-alerte-ip-publique.sh 192.168.56.10 <IP>` | Enrichissement | Score AbuseIPDB dans le message |
| Fuite de données | relis `03-preparer-requete-llm.js` et une ligne `llm_raw` | LLM02 | Aucun vrai nom de machine ni de compte local envoyé au LLM |

Le test de rafale va probablement **montrer une faiblesse** (pas de limitation de débit). C'est très bien : documente-la, puis applique l'amélioration A de la section 14. Montrer une faille trouvée et corrigée par toi-même est l'un des meilleurs moments d'un entretien.

✅ **Vérification** : un tableau « test / attendu / observé / correctif » rempli dans ton README de dépôt.

---

## 12. Documenter et publier

1. **Exporter les workflows** : dans n8n, pour chaque workflow, menu `…` → **Download**. Ouvre le JSON et vérifie qu'il ne contient aucun secret (les credentials ne sont référencées que par leur id). Range-les dans `exports/` (le `.gitignore` les exclut par défaut : retire la ligne si tu veux les publier après vérification).
2. **Captures** : dashboard Wazuh avec l'alerte, workflow n8n complet, message Telegram, page « Décision enregistrée », sortie de `metrics.sql`.
3. **Vidéo de 3 minutes** (OBS Studio) : attaque depuis Kali → alerte Wazuh → message Telegram → clic → ligne en base → test d'injection.
4. **Dépôt GitHub** : renomme ce guide en `GUIDE.md`, puis copie `docs/modele-readme-portfolio.md` en `README.md` à la racine et complète-le. Avant le premier `git push` :
   ```bash
   git status            # .env ne doit PAS apparaître
   grep -rn "change-moi\|api_key\|SOC_WEBHOOK_TOKEN=" --include=*.json --include=*.js . | grep -v example
   ```
5. Remplace les IP du lab par des valeurs génériques dans les captures si tu le souhaites (elles sont privées, ce n'est pas critique).

✅ **Vérification** : quelqu'un qui ne te connaît pas comprend le projet en 5 minutes en lisant ton README.

---

## 13. Dépannage

| Symptôme | Cause probable | Solution |
| --- | --- | --- |
| Rien n'arrive dans n8n après une attaque | Alerte de niveau < 7, ou workflow non activé | Vérifie le niveau dans Wazuh ; active le workflow ; `sudo tail -f /var/ossec/logs/integrations.log` |
| `integrations.log` : refus HTTP 404 | URL `/webhook-test/` vs `/webhook/` | Production = `/webhook/` + workflow actif ; test = `/webhook-test/` + « Listen for test event » |
| `integrations.log` : refus HTTP 403 | Jeton différent entre `ossec.conf` et la credential n8n | Recopie le même `SOC_WEBHOOK_TOKEN` aux deux endroits, redémarre `wazuh-manager` |
| Aucune ligne dans `integrations.log` | Script non exécutable ou mauvais propriétaire | Refais les `chown`/`chmod` de 6.2 ; plus de détails : ajoute `integrator.debug=2` dans `/var/ossec/etc/local_internal_options.conf` puis redémarre le manager |
| Nœud Code : `Cannot find module 'crypto'` / module disallowed | Variable `NODE_FUNCTION_ALLOW_BUILTIN` non prise en compte | Vérifie `docker compose config`, puis `docker compose up -d --force-recreate n8n` |
| Nœud Code : `$env` vide ou « access to env vars denied » | Accès aux variables bloqué | Vérifie `N8N_BLOCK_ENV_ACCESS_IN_NODE=false` puis recrée le conteneur. En dernier recours (lab uniquement) : écris le secret en dur dans les nœuds 04 et 10, et note-le comme dette de sécurité |
| `Ollama` : timeout | Modèle trop lourd pour le CPU | `qwen2.5:3b`, ou plus de vCPU pour soc-lab |
| Toujours « Proposition IA indisponible » | Réponse non conforme | Ouvre l'exécution n8n → sortie du nœud `Ollama` ; vérifie le nom du modèle (`docker exec soc-ollama ollama list`) |
| Postgres : `column ... does not exist` | Clé en trop en sortie de `Préparer la ligne` | Ne modifie pas `05-preparer-ligne-db.js` sans modifier la table |
| Telegram : `can't parse entities` | HTML mal formé | Garde `Parse Mode = HTML` et l'échappement `esc()` de `04-valider-sortie.js` |
| Lien de décision ne s'ouvre pas | Clic depuis le téléphone | Clique depuis Telegram Desktop sur le PC hôte |
| Agent `victime` « Disconnected » | Pare-feu ou IP du manager | `sudo grep -i error /var/ossec/logs/ossec.log` sur la victime ; ports 1514-1515/tcp ouverts sur soc-lab |
| Le dashboard Wazuh est très lent | RAM insuffisante | 16 Go pour soc-lab ; arrête Ollama pendant l'installation de Wazuh |

---

## 14. Améliorations possibles

À faire après la version 1 ; chacune est un bon sujet de discussion en entretien.

**A. Dédoublonnage et limitation de débit (corrige le test de rafale).** Entre `Normaliser & anonymiser` et `IP publique ?`, ajoute un nœud Postgres `Execute Query` :

```sql
SELECT count(*)::int AS deja_vus
FROM triage
WHERE rule_id = '{{ $json.rule_id }}'
  AND coalesce(src_ip, '') = '{{ ($json.src_ip || "").replace(/[^0-9a-fA-F:.]/g, "") }}'
  AND received_at > now() - interval '5 minutes';
```

(`rule_id` vient de Wazuh et l'IP est filtrée caractère par caractère : seuls chiffres, lettres hexadécimales, `.` et `:` passent.)

puis un If `{{ $json.deja_vus }}` = 0 pour continuer ; sinon on n'appelle pas le LLM (on peut juste incrémenter un compteur). Pense à récupérer les données d'origine avec `$('Normaliser & anonymiser').item.json`.

**B. HTTPS sur n8n** derrière ton Caddy (comme ta veille CERT-FR), puis `N8N_SECURE_COOKIE=true`.

**C. Expiration des liens** : ajoute l'horodatage dans la signature HMAC et refuse les liens de plus de 24 h.

**D. Enrichissement MITRE** : ajouter le nom de la technique et une recommandation de détection depuis le référentiel ATT&CK.

**E. Pare-feu sur soc-lab** :

```bash
sudo ufw default deny incoming
sudo ufw allow from 192.168.56.0/24 to any port 22,443,5678 proto tcp
sudo ufw allow from 192.168.56.0/24 to any port 1514,1515 proto tcp
sudo ufw enable
```

**F. Rapport hebdomadaire automatique** : un workflow planifié qui exécute `metrics.sql` et envoie le résumé sur Telegram.
