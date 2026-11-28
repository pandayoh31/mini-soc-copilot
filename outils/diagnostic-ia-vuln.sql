-- Pourquoi l'IA était-elle indisponible ? llm_raw garde la réponse brute d'Ollama, ou le message d'erreur.
-- vagrant ssh soc-lab -c "docker exec -i soc-postgres psql -U soc -d soc < /vagrant/outils/diagnostic-ia-vuln.sql"
SELECT left(id::text, 8) AS id, coalesce(cve, regle) AS finding, llm_status,
       left(coalesce(nullif(llm_raw, ''), '(vide)'), 120) AS reponse_ou_erreur
FROM vuln
WHERE mode_tri = 'ia'
ORDER BY proposed_at;
