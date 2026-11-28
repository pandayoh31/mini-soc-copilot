// Workflow 3 — Nœud Code « Verdict par règle »  —  Mode : Run Once for Each Item
// Findings au-delà des N premiers : pas d'appel au LLM (on protège la file d'attente), verdict par la règle,
// pas de message individuel. Ils restent en base et peuvent être repris à la main.

const NIV = ['faible', 'moyenne', 'haute', 'critique'];
const g = NIV.includes($json.gravite_regle) ? $json.gravite_regle : 'moyenne';
const verdict = $json.plancher !== 'faux_positif_probable'
  ? $json.plancher
  : (['haute', 'critique'].includes(g) ? 'a_corriger' : 'non_trie');

const upd = {
  id: $json.id,
  kev: $json.kev, kev_date_ajout: $json.kev_date_ajout, kev_ransomware: $json.kev_ransomware,
  epss: $json.epss, epss_percentile: $json.epss_percentile, nvd: null, cvss: $json.cvss,
  mode_tri: 'regle', proposed_at: new Date().toISOString(),
  llm_model: null, llm_status: null, llm_gravite: null, llm_verdict: null, llm_justification: null, llm_actions: null, llm_raw: null,
  gravite_regle: g, gravite_finale: g, verdict_final: verdict,
  regle_appliquee: `rang ${$json.rang}/${$json.total_a_trier}, hors des findings envoyés à l'IA : tri par la règle${($json.raisons_regle || []).length ? ` (${$json.raisons_regle.join(', ')})` : ''}`.slice(0, 400),
};

return {
  json: {
    id: $json.id, titre: $json.titre, outil: $json.outil, gravite_finale: g, verdict_final: verdict, kev: $json.kev,
    b64_update: Buffer.from(JSON.stringify(upd), 'utf8').toString('base64'),
  },
};
