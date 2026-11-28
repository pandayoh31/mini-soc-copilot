-- Remet en attente les findings dont l'IA a échoué ET que tu n'as pas encore décidés.
-- Il suffit ensuite de renvoyer le même rapport (pas besoin de rescanner) : ils repartent vers le LLM.
-- vagrant ssh soc-lab -c "docker exec -i soc-postgres psql -U soc -d soc < /vagrant/outils/relancer-tri-ia-vuln.sql"
UPDATE vuln
SET proposed_at = NULL, mode_tri = NULL, llm_status = NULL, verdict_final = NULL, regle_appliquee = NULL  -- llm_raw gardé pour le diagnostic
WHERE mode_tri = 'ia' AND llm_status = 'invalide' AND decision IS NULL
RETURNING left(id::text, 8) AS id, coalesce(cve, regle) AS remis_en_attente;
