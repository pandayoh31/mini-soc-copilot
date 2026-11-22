-- Mini SOC Copilot — indicateurs à présenter en entretien
-- Lancer depuis soc-lab :  docker exec -i soc-postgres psql -U soc -d soc < sql/metrics.sql

\echo '=== 1. Volume traité, par statut ==='
-- ok = triée par l'IA ; doublon = écartée sans appel au LLM ; invalide* = échec du LLM
SELECT llm_status AS statut, count(*) AS nb, count(decision) AS decidees
FROM triage
GROUP BY 1
ORDER BY 2 DESC;

\echo '=== 2. Délais moyens (secondes) ==='
SELECT round(avg(extract(epoch FROM proposed_at - received_at))::numeric, 1) AS ia_propose_en_s,
       round(avg(extract(epoch FROM decided_at - proposed_at))::numeric, 1) AS humain_decide_en_s,
       round(avg(extract(epoch FROM decided_at - received_at))::numeric, 1) AS total_en_s
FROM triage
WHERE decided_at IS NOT NULL;

\echo '=== 3. Matrice verdict final vs décision humaine (alertes triées après l étape A) ==='
SELECT verdict_final, decision AS decision_humaine, count(*) AS nb
FROM triage
WHERE decision IS NOT NULL AND verdict_final IS NOT NULL
GROUP BY 1, 2
ORDER BY 1, 2;

\echo '=== 4. Taux d accord STRICT avec l humain : IA brute vs IA + règle (%) ==='
-- Correspondance stricte : faux_positif_probable <-> faux_positif ; a_investiguer <-> vrai_positif_benin ;
--                          incident_probable <-> escalade.  (L'ancienne règle comptait "a_investiguer -> escalade"
--                          comme un accord : c'était trop flatteur.)
SELECT count(*) AS alertes_decidees,
       round(100.0 * avg(CASE WHEN (llm_verdict, decision) IN (('faux_positif_probable','faux_positif'),
                ('a_investiguer','vrai_positif_benin'), ('incident_probable','escalade')) THEN 1 ELSE 0 END), 1) AS accord_ia_brute_pct,
       round(100.0 * avg(CASE WHEN (verdict_final, decision) IN (('faux_positif_probable','faux_positif'),
                ('a_investiguer','vrai_positif_benin'), ('incident_probable','escalade')) THEN 1 ELSE 0 END), 1) AS accord_ia_plus_regle_pct
FROM triage
WHERE decision IS NOT NULL AND verdict_final IS NOT NULL;

\echo '=== 4b. Corrections faites par la règle (IA relevée) ==='
SELECT rule_id, llm_verdict AS avis_ia, verdict_final, count(*) AS nb
FROM triage
WHERE verdict_final IS NOT NULL AND verdict_final <> coalesce(llm_verdict, '')
GROUP BY 1, 2, 3
ORDER BY nb DESC;

\echo '=== 5. Erreurs dangereuses : IA dit faux positif, humain escalade ==='
SELECT id, rule_desc, llm_justification
FROM triage
WHERE llm_verdict = 'faux_positif_probable' AND decision = 'escalade';

\echo '=== 6. Les 10 dernières alertes ==='
SELECT to_char(received_at, 'DD/MM HH24:MI:SS') AS recue, rule_id, left(rule_desc, 30) AS regle,
       llm_status AS statut, gravite_finale AS gravite, llm_verdict AS avis_ia, verdict_final, decision
FROM triage
ORDER BY received_at DESC
LIMIT 10;
