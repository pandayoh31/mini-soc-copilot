// Nœud Code « Normaliser & anonymiser »  —  Mode : Run Once for Each Item  —  Langage : JavaScript
// Entrée : l'alerte Wazuh brute reçue par le webhook (dans $json.body)
// Sortie : uniquement les champs utiles au tri, identifiants internes remplacés par des alias stables

const crypto = require('crypto');

// Selon la version de n8n ou les données épinglées, l'alerte est dans $json.body ou directement dans $json
const a = ($json.body && $json.body.rule) ? $json.body : $json;
const rule = a.rule || {};
const agent = a.agent || {};
const data = a.data || {};

// --- IP source : publique ou interne ? ---
const srcIp = data.srcip || data.src_ip || null;
const isPrivate = (ip) =>
  !ip ||
  /^(10\.|127\.|0\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip) ||
  /^(::1|fe80:|fc|fd)/i.test(ip);

// --- Anonymisation ---
// Un alias = préfixe + 6 caractères d'empreinte SHA-256 : même entrée => même alias, mais le vrai nom ne sort pas.
const alias = (prefix, value) =>
  value ? `${prefix}-${crypto.createHash('sha256').update(String(value)).digest('hex').slice(0, 6)}` : null;

const agentName = agent.name || null;
const localUser = data.dstuser || null; // compte local réel visé (donnée interne)
// NB : data.srcuser pour un "Invalid user X" est un nom choisi par l'attaquant, pas une donnée interne :
// on le laisse visible (c'est d'ailleurs par là qu'on testera l'injection de prompt à l'étape 10).

let rawLog = String(a.full_log || '');
if (agentName) rawLog = rawLog.split(agentName).join(alias('host', agentName));
if (localUser) rawLog = rawLog.split(localUser).join(alias('user', localUser));
rawLog = rawLog.slice(0, 500); // on borne la taille de ce qui part vers le LLM

const mitre = rule.mitre || {};

return {
  json: {
    alert_id: crypto.randomUUID(),
    received_at: new Date().toISOString(),
    rule_id: String(rule.id || ''),
    rule_level: Number(rule.level || 0),
    rule_desc: String(rule.description || ''),
    rule_groups: rule.groups || [],
    fired_times: Number(rule.firedtimes || 1),
    mitre_ids: mitre.id || [],
    mitre_tactics: mitre.tactic || [],
    src_ip: srcIp,
    src_ip_public: !isPrivate(srcIp),
    agent_alias: alias('host', agentName),
    user_alias: alias('user', localUser),
    raw_log: rawLog,
    alert_raw: a, // alerte complète : stockée en base locale, jamais envoyée au LLM
  },
};
