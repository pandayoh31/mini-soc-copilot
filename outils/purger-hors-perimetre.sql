-- Supprime les findings ZAP sur des sites hors périmètre (le scan zap-full du 28/11 a suivi des liens
-- vers facebook.com et owasp.org). Ce ne sont pas des vulnérabilités de la cible : on ne les trie pas, on les retire.
-- vagrant ssh soc-lab -c "docker exec -i soc-postgres psql -U soc -d soc < /vagrant/outils/purger-hors-perimetre.sql"
DELETE FROM vuln
WHERE outil = 'zap'
  AND emplacement NOT LIKE 'http://juice-shop:3000%'
  AND emplacement NOT LIKE 'http://192.168.56.10:3000%'
RETURNING left(titre, 50) AS titre_supprime, emplacement;
