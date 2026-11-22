// Nœud Code « Préparer la ligne »  —  Mode : Run Once for Each Item
// Produit EXACTEMENT les colonnes de la table triage (le nœud Postgres suivant les mappe automatiquement).
// Les colonnes JSONB sont passées en texte JSON : Postgres les convertit.

const j = $json;
const llm = j.llm || {};

return {
  json: {
    id: j.alert_id,
    received_at: j.received_at,
    proposed_at: j.proposed_at,
    rule_id: j.rule_id,
    rule_level: j.rule_level,
    rule_desc: j.rule_desc,
    mitre_ids: (j.mitre_ids || []).join(','),
    src_ip: j.src_ip,
    agent_alias: j.agent_alias,
    reputation: JSON.stringify(j.reputation || {}),
    llm_model: j.llm_model,
    llm_status: j.llm_status,
    llm_gravite: llm.gravite || null,
    llm_verdict: llm.verdict || null,
    llm_mitre: llm.mitre || null,
    llm_justification: llm.justification || null,
    llm_actions: JSON.stringify(llm.actions || []),
    llm_raw: j.llm_raw,
    gravite_finale: j.gravite_finale,
    verdict_final: j.verdict_final,
    regle_appliquee: j.regle_appliquee,
    alert_json: JSON.stringify(j.alert_raw || {}),
  },
};
