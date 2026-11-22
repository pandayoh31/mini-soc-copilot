-- Marque (sans les supprimer) les alertes en échec de la rafale du 22/11/2026,
-- pour les exclure des mesures tout en gardant la trace de l'incident.
UPDATE triage SET llm_status = 'invalide_rafale_221126' WHERE llm_status = 'invalide';
SELECT llm_status, count(*) FROM triage GROUP BY 1 ORDER BY 1;
