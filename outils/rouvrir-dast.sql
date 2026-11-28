-- Annule les clôtures automatiques des findings DAST : l'absence d'un finding dans un scan ZAP veut dire
-- « pas retrouvé cette fois », pas « corrigé » (couverture variable de l'exploration).
-- vagrant ssh soc-lab -c "docker exec -i soc-postgres psql -U soc -d soc < /vagrant/outils/rouvrir-dast.sql"
UPDATE vuln SET corrige_at = NULL
WHERE outil = 'zap' AND corrige_at IS NOT NULL
RETURNING left(titre, 50) AS rouvert, cible, decision;
