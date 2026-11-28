# Mesure du gain : tri manuel vs tri assisté

Objectif : répondre chiffres à l'appui à la ligne de l'offre « mesurer le temps économisé, le délai de tri et le délai de correction ».
Durée : 2 à 3 h. Le délai de correction est mesuré dans le module 2 (vulnérabilités).

## Ce qu'on mesure

| Indicateur | Source | Définition |
| --- | --- | --- |
| Temps analyste, tri manuel | `chrono.ps1`, mode `manuel` | De l'ouverture de l'alerte dans le dashboard Wazuh à la décision |
| Temps analyste, tri assisté | `chrono.ps1`, mode `assiste` | De l'ouverture du message Telegram au clic sur un lien de décision |
| Délai de tri de bout en bout | table `triage` (`metrics.sql`, section 2) | `decided_at - received_at` : attente du LLM incluse |
| Accord IA / analyste | table `triage` (`metrics.sql`, section 4) | 9 décisions de plus dans l'échantillon |

Le chrono mesure **le temps passé par l'analyste**. Le délai en base mesure **le délai subi par l'alerte** (attente du LLM comprise, environ 94 s sur CPU). Les deux comptent et ne se confondent pas : c'est la première chose à dire en entretien.

## Biais à contrôler (et à annoncer)

- **Effet d'apprentissage.** Les scénarios sont identiques d'une manche à l'autre : à la 2e manche, tu connais déjà la réponse. On fait donc le tri **assisté en premier** et le tri **manuel en second**. L'apprentissage avantage le manuel : le gain mesuré est une **borne basse**, pas un chiffre flatteur.
- **Même périmètre.** Dans les deux manches, tu tries les 3 premières alertes **non dédoublonnées** de chaque scénario : 3 scénarios × 3 alertes = 9 alertes par manche.
- **Même niveau d'exigence.** En manuel comme en assisté, une décision n'est prise qu'après avoir vérifié au moins la règle, l'IP source et s'il y a eu une connexion réussie depuis cette IP.

## Préparation (10 min)

1. Démarre le lab (`vagrant up soc-lab`, puis `vagrant up victime`) et ta VM Kali.
2. Vérifie que les 2 workflows n8n sont **publiés** et que Telegram reçoit une alerte de test :
   `vagrant ssh soc-lab -c "sudo bash /vagrant/outils/envoyer-alerte-test.sh prod"`
3. Prends une décision sur l'alerte de test, pour partir d'une base propre.
4. Ouvre un PowerShell dans le dossier du projet. Tu lanceras le chrono avec :
   `powershell -ExecutionPolicy Bypass -File mesures\chrono.ps1 -Mode assiste`

## Manche A : tri assisté (45 min)

1. Lance `chrono.ps1 -Mode assiste`.
2. Rejoue le scénario 1 (brute force SSH depuis Kali : `attaques/01-brute-force-ssh.sh`).
3. Pour chacune des 3 premières alertes reçues sur Telegram :
   - dans le chrono, choisis le scénario et la règle, puis appuie sur **Entrée** au moment où tu ouvres le message ;
   - lis le message, vérifie ce que tu juges nécessaire (dashboard Wazuh si besoin), clique sur un lien de décision ;
   - appuie sur **Entrée** quand la page « Décision enregistrée » s'affiche, puis saisis la décision et l'identifiant (le code en bas du message).
4. Fais la même chose pour le scénario 2 (échecs puis succès) et le scénario 3 (création d'utilisateur sur la victime).
5. Nettoie la victime (`victime/03-nettoyage.sh`).

## Manche B : tri manuel (45 min)

1. **Coupe les notifications Telegram** et ne regarde pas les messages : la chaîne IA tourne toujours, tu l'ignores.
2. Lance `chrono.ps1 -Mode manuel`.
3. Rejoue les 3 scénarios dans le même ordre.
4. Pour chacune des 3 premières alertes de chaque scénario, dans le dashboard Wazuh (Threat Hunting) :
   - **Entrée** au moment où tu ouvres l'événement ;
   - lis la règle, le niveau, la technique MITRE et le `full_log` ; cherche les autres événements de la même IP sur les 15 dernières minutes ; vérifie s'il y a eu une connexion réussie (règle 5715 ou 40112) ;
   - **Entrée** quand ta décision est prise, puis saisis-la (pas d'identifiant en mode manuel).
5. Nettoie la victime.

## Résultats (15 min)

```powershell
vagrant ssh soc-lab -c "sudo bash /vagrant/outils/charger-chrono.sh"
vagrant ssh soc-lab -c "docker exec -i soc-postgres psql -U soc -d soc < /vagrant/sql/metrics.sql"
```

La section 7 affiche le temps moyen et médian par mode, puis le gain par alerte. Les sections 2 et 4 se mettent à jour avec les 9 nouvelles décisions.

Ajoute ensuite au tableau « Résultats » du README (exemple, à remplacer par tes chiffres) :

```markdown
| Temps analyste par alerte, tri manuel vs tri assisté | 95 s vs 30 s (médianes), soit −68 %, sur 9 + 9 alertes |
| Délai de tri de bout en bout (réception → décision) | 2 min 10 s en moyenne, dont ~94 s d'attente du LLM |
| Accord strict IA + règle / analyste | xx % sur yy décisions |
```

Et remplace dans « Limites » la phrase sur l'accord par :

```markdown
- Gain mesuré par un seul analyste (moi), sur 18 tris chronométrés ; manche assistée jouée en premier pour que l'effet d'apprentissage joue contre l'IA (borne basse).
```

## Ce que tu diras en entretien

« J'ai chronométré 9 alertes triées à la main dans Wazuh et 9 triées avec la proposition de l'IA. Le temps d'analyste passe de X à Y secondes par alerte. En revanche, le délai de bout en bout reste dominé par les 94 s du LLM sur CPU : le gain porte sur le temps humain, pas encore sur la latence. J'ai fait la manche assistée en premier pour que l'apprentissage joue contre l'IA. »
