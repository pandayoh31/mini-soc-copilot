// Nœud Code « Valider la sortie »  —  Mode : Run Once for Each Item
// Placé après le nœud HTTP Request « Ollama » (réglé sur On Error : Continue).
// 1. Vérifie que la réponse du LLM respecte le schéma ; sinon => "à trier manuellement".
// 2. Signe trois liens de décision (HMAC) pour Telegram.
// 3. Prépare le message Telegram (HTML échappé).

const crypto = require('crypto');
const base = $('Préparer la requête LLM').item.json;

// ---------- 1. Validation stricte ----------
const GRAVITES = ['faible', 'moyenne', 'haute', 'critique'];
const VERDICTS = ['faux_positif_probable', 'a_investiguer', 'incident_probable'];

const rawContent = ($json && $json.message && $json.message.content) || '';
let llm = null;
let status = 'ok';
try {
  const p = JSON.parse(rawContent);
  if (!GRAVITES.includes(p.gravite)) throw new Error('gravite');
  if (!VERDICTS.includes(p.verdict)) throw new Error('verdict');
  if (typeof p.justification !== 'string' || !p.justification.trim()) throw new Error('justification');
  llm = {
    gravite: p.gravite,
    verdict: p.verdict,
    mitre: /^T\d{4}(\.\d{3})?$/.test(String(p.mitre)) ? p.mitre : 'inconnu',
    justification: p.justification.slice(0, 400),
    actions: Array.isArray(p.actions) ? p.actions.slice(0, 3).map((x) => String(x).slice(0, 150)) : [],
  };
} catch (e) {
  status = 'invalide';
}

// ---------- 1b. Règles fixes : la gravité vient du niveau Wazuh, l'IA ne peut qu'aggraver ----------
// Constat du 22/11 : l'IA notait la même règle tantôt "faible", tantôt "haute", et proposait
// "a_investiguer" pour un brute force RÉUSSI (40112, niveau 12). On retire donc à l'IA le droit
// de minimiser : la règle fixe un plancher, l'IA peut proposer plus grave, jamais moins.
const lvl = Number(base.rule_level || 0);
const graviteFinale = lvl >= 12 ? 'critique' : lvl >= 10 ? 'haute' : lvl >= 7 ? 'moyenne' : 'faible';
const ORDRE = { faux_positif_probable: 0, a_investiguer: 1, incident_probable: 2 };
const plancher = lvl >= 12 ? 'incident_probable' : lvl >= 10 ? 'a_investiguer' : 'faux_positif_probable';

let verdictFinal;
let regleAppliquee;
if (status === 'ok') {
  if (ORDRE[llm.verdict] >= ORDRE[plancher]) {
    verdictFinal = llm.verdict;
    regleAppliquee = 'proposition IA conservée';
  } else {
    verdictFinal = plancher;
    regleAppliquee = `IA (${llm.verdict}) relevée à ${plancher} : niveau Wazuh ${lvl}`;
  }
} else {
  verdictFinal = plancher === 'faux_positif_probable' ? 'a_investiguer' : plancher;
  regleAppliquee = 'IA indisponible : verdict par la règle';
}

// MITRE : si l'IA répond "inconnu", on reprend l'identifiant que Wazuh a déjà posé sur la règle
const mitreWazuh = (base.mitre_ids || [])[0] || 'inconnu';
const mitreFinal = status === 'ok' && llm.mitre !== 'inconnu' ? llm.mitre : mitreWazuh;

// ---------- 2. Liens de décision signés ----------
const secret = $env.SOC_HMAC_SECRET;   // si $env est bloqué : voir README, section Dépannage
const publicUrl = $env.SOC_PUBLIC_URL; // ex. http://192.168.56.10:5678
if (!secret || !publicUrl) throw new Error('SOC_HMAC_SECRET ou SOC_PUBLIC_URL absent : vérifie le .env et docker-compose.yml');

const sign = (decision) =>
  crypto.createHmac('sha256', secret).update(`${base.alert_id}:${decision}`).digest('hex').slice(0, 32);
const link = (decision) =>
  `${publicUrl}/webhook/soc-decision?id=${base.alert_id}&d=${decision}&t=${sign(decision)}`;

// ---------- 3. Message Telegram ----------
const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const rep = base.reputation || {};
const repText = rep.source === 'AbuseIPDB'
  ? `AbuseIPDB ${rep.score ?? '?'}/100, ${rep.signalements ?? '?'} signalements, ${rep.pays ?? '?'}`
  : rep.note || 'n/a';

const lines = [
  `<b>Alerte Wazuh niveau ${esc(base.rule_level)}</b> — règle ${esc(base.rule_id)}`,
  esc(base.rule_desc),
  `Machine : ${esc(base.agent_alias)} | IP source : ${esc(base.src_ip || 'n/a')}`,
  `Réputation : ${esc(repText)}`,
  '',
];
lines.push(
  `<b>Gravité</b> : ${esc(graviteFinale)} (règle, niveau Wazuh ${esc(lvl)})`,
  `<b>Verdict proposé</b> : ${esc(verdictFinal)} | MITRE ${esc(mitreFinal)}`,
  `<i>${esc(regleAppliquee)}</i>`,
  '',
);
if (status === 'ok') {
  lines.push(
    `<b>Analyse IA</b> (${esc(base.llm_model)}) — avis brut : ${esc(llm.verdict)}, gravité ${esc(llm.gravite)}`,
    `<i>${esc(llm.justification)}</i>`,
    ...llm.actions.map((a) => `• ${esc(a)}`),
  );
} else {
  lines.push('<b>Analyse IA indisponible</b> : sortie invalide ou LLM injoignable. À trier manuellement.');
}
lines.push(
  '',
  '<b>Ta décision :</b>',
  // les & des URL sont échappés en &amp; : obligatoire en mode HTML de Telegram
  `<a href="${esc(link('faux_positif'))}">Faux positif</a>  |  <a href="${esc(link('vrai_positif_benin'))}">Vrai positif bénin</a>  |  <a href="${esc(link('escalade'))}">Escalader</a>`,
  `<code>${esc(base.alert_id)}</code>`,
);

return {
  json: {
    ...base,
    llm_status: status,
    llm,
    llm_raw: String(rawContent || ($json.error && $json.error.message) || '').slice(0, 2000),
    proposed_at: new Date().toISOString(),
    gravite_finale: graviteFinale,
    verdict_final: verdictFinal,
    regle_appliquee: regleAppliquee,
    mitre_final: mitreFinal,
    telegram_text: lines.join('\n'),
  },
};
