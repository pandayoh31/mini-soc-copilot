-- Mini SOC Copilot — module 2 : indicateurs de gestion des vulnérabilités
-- docker exec -i soc-postgres psql -U soc -d soc < /vagrant/sql/metrics-vuln.sql

\echo '=== 1. Findings par outil, ouverts et corrigés ==='
SELECT outil, categorie, cible, count(*) AS total,
       count(*) FILTER (WHERE corrige_at IS NULL) AS ouverts,
       count(*) FILTER (WHERE corrige_at IS NOT NULL) AS corriges
FROM vuln GROUP BY 1, 2, 3 ORDER BY 1, 3;

\echo '=== 2. Gravité finale x verdict (findings ouverts) ==='
SELECT gravite_finale, verdict_final, mode_tri, count(*) AS nb
FROM vuln WHERE corrige_at IS NULL
GROUP BY 1, 2, 3
ORDER BY array_position(ARRAY['critique','haute','moyenne','faible'], gravite_finale), 2;

\echo '=== 3. Enrichissement (findings avec CVE) ==='
SELECT count(*) AS avec_cve,
       count(*) FILTER (WHERE kev) AS dans_kev,
       count(*) FILTER (WHERE epss >= 0.5) AS epss_50_pct_ou_plus,
       count(*) FILTER (WHERE epss >= 0.1) AS epss_10_pct_ou_plus,
       count(*) FILTER (WHERE cvss >= 9) AS cvss_9_ou_plus,
       count(*) FILTER (WHERE cvss >= 9 AND NOT coalesce(kev, false) AND coalesce(epss, 0) < 0.1) AS cvss_critique_mais_peu_exploite
FROM vuln WHERE cve IS NOT NULL;

\echo '=== 4. Délais (minutes) : proposition, tri, correction ==='
-- délai de tri = 1re détection -> décision humaine ; délai de correction = 1re détection -> 1er scan qui ne la voit plus
SELECT categorie,
       round(avg(extract(epoch FROM proposed_at - detected_at)) / 60, 1) AS proposition_min,
       round(avg(extract(epoch FROM decided_at - detected_at)) FILTER (WHERE decided_at IS NOT NULL) / 60, 1) AS tri_min,
       round(avg(extract(epoch FROM corrige_at - detected_at)) FILTER (WHERE decision = 'a_corriger' AND corrige_at IS NOT NULL) / 60, 1) AS correction_min,
       count(*) FILTER (WHERE decision = 'a_corriger' AND corrige_at IS NOT NULL) AS nb_corriges
FROM vuln GROUP BY 1 ORDER BY 1;

\echo '=== 5. Accord IA / analyste (findings triés par l IA et décidés) ==='
-- faux_positif_probable <-> faux_positif ; a_corriger ou corriger_en_urgence <-> a_corriger.
-- risque_accepte est une décision métier, sans équivalent IA : compté à part.
SELECT count(*) AS decides,
       count(*) FILTER (WHERE decision = 'risque_accepte') AS risque_accepte,
       round(100.0 * avg(CASE WHEN (llm_verdict = 'faux_positif_probable' AND decision = 'faux_positif')
              OR (llm_verdict IN ('a_corriger','corriger_en_urgence') AND decision = 'a_corriger') THEN 1 ELSE 0 END)
             FILTER (WHERE decision <> 'risque_accepte'), 1) AS accord_ia_brute_pct,
       round(100.0 * avg(CASE WHEN (verdict_final = 'faux_positif_probable' AND decision = 'faux_positif')
              OR (verdict_final IN ('a_corriger','corriger_en_urgence') AND decision = 'a_corriger') THEN 1 ELSE 0 END)
             FILTER (WHERE decision <> 'risque_accepte'), 1) AS accord_ia_plus_regle_pct
FROM vuln WHERE mode_tri = 'ia' AND llm_status = 'ok' AND decision IS NOT NULL;

\echo '=== 5b. Corrections faites par la règle (IA relevée) ==='
SELECT outil, llm_verdict AS avis_ia, verdict_final, left(regle_appliquee, 70) AS raison, count(*) AS nb
FROM vuln WHERE mode_tri = 'ia' AND verdict_final <> coalesce(llm_verdict, '')
GROUP BY 1, 2, 3, 4 ORDER BY nb DESC;

\echo '=== 6. Findings ouverts, les plus graves d abord ==='
SELECT left(id::text, 8) AS id, outil, gravite_finale AS gravite, verdict_final, coalesce(decision, '-') AS decision,
       CASE WHEN kev THEN 'KEV' ELSE '' END AS kev, epss, cvss, left(titre, 50) AS titre, left(emplacement, 40) AS emplacement
FROM vuln WHERE corrige_at IS NULL
ORDER BY array_position(ARRAY['critique','haute','moyenne','faible'], gravite_finale), coalesce(epss, 0) DESC
LIMIT 25;
