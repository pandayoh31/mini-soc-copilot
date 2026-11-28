-- Requêtes des nœuds Postgres du workflow « SOC - vulnérabilités » (Operation : Execute Query).
-- Réglage commun : Options > Query Batching = Independently (une requête par item).
--
-- Pourquoi du base64 : titres, descriptions et preuves viennent d'un rapport de scan, donc de données
-- NON fiables (une page web scannée par ZAP peut contenir  '); DROP TABLE vuln; --  ). La ligne entière
-- arrive encodée en base64, filtrée sur l'alphabet base64, et c'est Postgres qui la décode en JSON :
-- aucune valeur ne peut sortir de la chaîne littérale.

-- ===== Nœud « Enregistrer » =====
-- Nouveau finding : insertion. Finding déjà connu : mise à jour de la date de dernière vue,
-- et réouverture s'il avait été marqué corrigé (régression).
INSERT INTO vuln
SELECT * FROM jsonb_populate_record(NULL::vuln,
  convert_from(decode('{{ String($json.b64).replace(/[^A-Za-z0-9+\/=]/g, "") }}', 'base64'), 'UTF8')::jsonb)
ON CONFLICT (empreinte) DO UPDATE
  SET last_seen_at = EXCLUDED.last_seen_at,
      dernier_scan = EXCLUDED.dernier_scan,
      occurrences  = EXCLUDED.occurrences,
      preuve       = EXCLUDED.preuve,
      corrige_at   = NULL
RETURNING *, (xmax = 0) AS nouveau;

-- ===== Nœud « Clôturer les corrigés » =====
-- Un finding encore ouvert pour cet outil et cette cible, absent du scan qui vient d'arriver, est corrigé.
UPDATE vuln
SET corrige_at = now()
WHERE outil = '{{ ["semgrep", "zap", "trivy"].includes($json.outil) ? $json.outil : "aucun" }}'
  AND cible = '{{ String($json.cible).replace(/[^A-Za-z0-9._:\/-]/g, "") }}'
  AND corrige_at IS NULL
  AND NOT (empreinte = ANY (string_to_array('{{ String($json.empreintes).replace(/[^0-9a-f,]/g, "") }}', ',')))
RETURNING id, titre, decision, detected_at, corrige_at;

-- ===== Nœuds « Mettre à jour (IA) » et « Mettre à jour (règle) » =====
UPDATE vuln v
SET kev = d.kev, kev_date_ajout = d.kev_date_ajout, kev_ransomware = d.kev_ransomware,
    epss = d.epss, epss_percentile = d.epss_percentile, nvd = d.nvd, cvss = coalesce(d.cvss, v.cvss),
    mode_tri = d.mode_tri, proposed_at = d.proposed_at, llm_model = d.llm_model, llm_status = d.llm_status,
    llm_gravite = d.llm_gravite, llm_verdict = d.llm_verdict, llm_justification = d.llm_justification,
    llm_actions = d.llm_actions, llm_raw = d.llm_raw, gravite_regle = d.gravite_regle,
    gravite_finale = d.gravite_finale, verdict_final = d.verdict_final, regle_appliquee = d.regle_appliquee
FROM jsonb_populate_record(NULL::vuln,
  convert_from(decode('{{ String($json.b64_update).replace(/[^A-Za-z0-9+\/=]/g, "") }}', 'base64'), 'UTF8')::jsonb) d
WHERE v.id = d.id
RETURNING v.id;

-- ===== Workflow 4, nœud « Enregistrer la décision » =====
UPDATE vuln
SET decision = '{{ $json.decision }}', decided_at = now()
WHERE id = '{{ $json.id }}'::uuid AND decision IS NULL
RETURNING id;
