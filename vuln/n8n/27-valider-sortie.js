// Workflow 3 — Nœud Code « Valider la sortie »  —  Mode : Run Once for Each Item
// Placé après « Ollama » (On Error : Continue ; Batching : 1 requête à la fois).
// 1. Valide le JSON du LLM.  2. Applique le plancher fixé par la règle.  3. Signe 3 liens de décision (HMAC).
// 4. Prépare le message Telegram et la ligne de mise à jour (b64_update).

const crypto = require('crypto');
const base = $('Préparer la requête LLM').item.json;

// ---------- 1. Validation stricte ----------
const NIV = ['faible', 'moyenne', 'haute', 'critique'];
const VER = ['faux_positif_probable', 'a_corriger', 'corriger_en_urgence'];
const rawContent = ($json && $json.message && $json.message.content) || '';
let llm = null;
let status = 'ok';
try {
  const p = JSON.parse(rawContent);
  if (!NIV.includes(p.gravite)) throw new Error('gravite');
  if (!VER.includes(p.verdict)) throw new Error('verdict');
  if (typeof p.justification !== 'string' || !p.justification.trim()) throw new Error('justification');
  llm = {
    gravite: p.gravite,
    verdict: p.verdict,
    cwe: /^CWE-\d+$/.test(String(p.cwe)) ? p.cwe : 'inconnu',
    justification: p.justification.slice(0, 400),
    actions: Array.isArray(p.actions) ? p.actions.slice(0, 3).map((x) => String(x).slice(0, 150)) : [],
  };
} catch (e) {
  status = 'invalide';
}

// ---------- 2. Plancher : la règle fixe le minimum, l'IA peut aggraver, jamais minimiser ----------
// Même principe que pour les alertes Wazuh. KEV => corriger_en_urgence, quoi que dise le LLM
// (et quoi que contienne le rapport : une preuve ZAP piégée ne peut pas faire descendre le verdict).
const plancher = VER.includes(base.plancher) ? base.plancher : 'faux_positif_probable';
const graviteFinale = NIV.includes(base.gravite_regle) ? base.gravite_regle : 'moyenne';
let verdictFinal;
let regleAppliquee;
if (status === 'ok') {
  if (VER.indexOf(llm.verdict) >= VER.indexOf(plancher)) {
    verdictFinal = llm.verdict;
    regleAppliquee = 'proposition IA conservée';
  } else {
    verdictFinal = plancher;
    regleAppliquee = `IA (${llm.verdict}) relevée à ${plancher} : ${(base.raisons_regle || []).join(', ')}`;
  }
} else {
  verdictFinal = plancher === 'faux_positif_probable' ? 'a_corriger' : plancher;
  regleAppliquee = 'IA indisponible : verdict par la règle';
}
if (base.kev_disponible === false) regleAppliquee += ' | catalogue KEV indisponible : vérifier à la main';

// ---------- 2 bis. Plafond : une urgence doit s'appuyer sur des faits ----------
// Constat du 28/11 : le LLM classait TOUTES les CVE critiques en « corriger_en_urgence », sans KEV
// ni EPSS notable, et justifiait parfois par un fait faux (« exploitée activement (KEV) »).
// Le plancher l'empêche de minimiser ; ce plafond l'empêche d'exagérer. Les deux reposent sur
// des données vérifiables (KEV, EPSS), jamais sur le texte du modèle.
const EPSS_URGENCE = 0.1;
const epss = base.epss == null ? null : Number(base.epss);
const urgenceEtayee = base.kev === true || (epss != null && epss >= EPSS_URGENCE);
const verifiable = Boolean(base.cve) && base.kev_disponible !== false; // sans CVE ou sans KEV : pas de données pour juger
const alertes = [];
if (verdictFinal === 'corriger_en_urgence' && !urgenceEtayee) {
  if (verifiable) {
    verdictFinal = 'a_corriger';
    alertes.push(`urgence non étayée (ni KEV, ni EPSS ≥ ${EPSS_URGENCE * 100} %) : ramenée à a_corriger`);
  } else {
    alertes.push('urgence non vérifiable (pas de CVE, donc ni KEV ni EPSS) : à confirmer par l\'analyste');
  }
}

// ---------- 2 ter. Affirmations du LLM contredites par les données ----------
if (llm) {
  const j = llm.justification;
  if (base.kev === false && /\bKEV\b|exploit\p{L}*\s+activement|activement\s+exploit/iu.test(j)) {
    alertes.push('le LLM affirme une exploitation active, mais la CVE n\'est pas dans KEV');
  }
  if (epss != null && epss < EPSS_URGENCE && /(probabilit\p{L}*\s+(d'exploitation\s+)?(élevée|forte|haute|importante))|(forte|haute)\s+probabilit/iu.test(j)) {
    alertes.push(`le LLM affirme une forte probabilité d'exploitation, mais EPSS = ${(epss * 100).toFixed(1)} %`);
  }
}
if (alertes.length) regleAppliquee += ` | ${alertes.join(' | ')}`;

// ---------- 3. Liens de décision signés ----------
// Le préfixe "vuln:" sépare les domaines : un lien signé pour une vulnérabilité ne vaut rien sur
// le webhook des alertes, et inversement.
const secret = $env.SOC_HMAC_SECRET;
const publicUrl = $env.SOC_PUBLIC_URL;
if (!secret || !publicUrl) throw new Error('SOC_HMAC_SECRET ou SOC_PUBLIC_URL absent : vérifie le .env et docker-compose.yml');
const sign = (d) => crypto.createHmac('sha256', secret).update(`vuln:${base.id}:${d}`).digest('hex').slice(0, 32);
const link = (d) => `${publicUrl}/webhook/vuln-decision?id=${base.id}&d=${d}&t=${sign(d)}`;

// ---------- 4. Message Telegram ----------
const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const enrich = [];
if (base.cve) enrich.push(esc(base.cve));
if (base.cvss != null) enrich.push(`CVSS ${esc(base.cvss)}`);
if (base.epss != null) enrich.push(`EPSS ${esc((Number(base.epss) * 100).toFixed(1))} %`);
if (base.kev) enrich.push(`<b>CISA KEV</b> (${esc(base.kev_date_ajout)})`);
else if (base.cve) enrich.push(base.kev_disponible ? 'pas dans KEV' : 'KEV indisponible');

const lines = [
  `<b>Vulnérabilité ${esc(base.categorie)}</b> (${esc(base.outil)}) — ${esc(base.titre)}`,
  `Emplacement : ${esc(base.emplacement)}${Number(base.occurrences) > 1 ? ` (${esc(base.occurrences)} occurrences)` : ''}`,
  `Règle outil : ${esc(base.regle)} | ${esc(base.cwe || 'CWE n/a')} | sévérité outil ${esc(base.severite_outil)}, confiance ${esc(base.confiance)}`,
];
if (enrich.length) lines.push(`Enrichissement : ${enrich.join(' | ')}`);
if (base.version_corrigee) lines.push(`Version corrigée : ${esc(base.version_corrigee)}`);
lines.push(
  '',
  `<b>Gravité</b> : ${esc(graviteFinale)} (règle) | <b>Verdict proposé</b> : ${esc(verdictFinal)}`,
  `<i>${esc(regleAppliquee)}</i>`,
  ...alertes.map((a) => `<b>Attention</b> : ${esc(a)}`),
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
  `<b>Ta décision</b> (${esc(base.rang)}/${esc(base.total_a_trier)}) :`,
  `<a href="${esc(link('faux_positif'))}">Faux positif</a>  |  <a href="${esc(link('risque_accepte'))}">Risque accepté</a>  |  <a href="${esc(link('a_corriger'))}">À corriger</a>`,
  `<code>${esc(base.id)}</code>`,
);

const upd = {
  id: base.id,
  kev: base.kev, kev_date_ajout: base.kev_date_ajout, kev_ransomware: base.kev_ransomware,
  epss: base.epss, epss_percentile: base.epss_percentile, nvd: base.nvd || null, cvss: base.cvss,
  mode_tri: 'ia', proposed_at: new Date().toISOString(),
  llm_model: base.llm_model, llm_status: status,
  llm_gravite: llm ? llm.gravite : null, llm_verdict: llm ? llm.verdict : null,
  llm_justification: llm ? llm.justification : null, llm_actions: llm ? llm.actions : [],
  llm_raw: String(rawContent || ($json.error && $json.error.message) || '').slice(0, 2000),
  gravite_regle: base.gravite_regle, gravite_finale: graviteFinale,
  verdict_final: verdictFinal, regle_appliquee: regleAppliquee.slice(0, 400),
};

return {
  json: {
    id: base.id,
    verdict_final: verdictFinal,
    gravite_finale: graviteFinale,
    telegram_text: lines.join('\n').slice(0, 4000),
    b64_update: Buffer.from(JSON.stringify(upd), 'utf8').toString('base64'),
  },
};
