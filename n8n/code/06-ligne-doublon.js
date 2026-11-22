// Nœud Code « Ligne doublon »  —  Mode : Run Once for Each Item
// Branche false du If « Nouvelle alerte ? » : même règle, même IP, même machine il y a moins de 5 minutes.
// On n'appelle pas le LLM et on n'envoie pas de Telegram, mais on GARDE une trace en base (piste d'audit).

const j = $('Normaliser & anonymiser').item.json;

return {
  json: {
    id: j.alert_id,
    received_at: j.received_at,
    rule_id: j.rule_id,
    rule_level: j.rule_level,
    rule_desc: j.rule_desc,
    mitre_ids: (j.mitre_ids || []).join(','),
    src_ip: j.src_ip,
    agent_alias: j.agent_alias,
    llm_status: 'doublon',
    alert_json: JSON.stringify(j.alert_raw || {}),
  },
};
