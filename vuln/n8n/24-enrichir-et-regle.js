// Workflow 3 — Nœud Code « Enrichir & règle »  —  Mode : Run Once for All Items
// Placé après les nœuds HTTP « KEV CISA » puis « EPSS » (tous deux réglés sur On Error : Continue).
// 1. Ajoute à chaque finding : présence dans CISA KEV, score EPSS.
// 2. Calcule la gravité par règle et le PLANCHER de verdict : l'IA pourra aggraver, jamais descendre dessous.
// 3. Classe les findings et n'envoie au LLM que les N plus prioritaires (le reste est trié par la règle).

const N_LLM = 8; // ~94 s par appel sur CPU : 8 findings ≈ 13 min, pendant lesquels les alertes Wazuh attendent en file

const p = $('Prioriser').first().json;
const kevJson = $('KEV CISA').first().json || {};
const kevList = Array.isArray(kevJson.vulnerabilities) ? kevJson.vulnerabilities : [];
const kevDispo = kevList.length > 0;
const kev = new Map(kevList.map((v) => [v.cveID, v]));
const epssJson = $input.first().json || {};
const epss = new Map((epssJson.data || []).map((d) => [d.cve, { epss: Number(d.epss), pct: Number(d.percentile) }]));

const NIV = ['faible', 'moyenne', 'haute', 'critique'];
const VER = ['faux_positif_probable', 'a_corriger', 'corriger_en_urgence'];
const maxN = (a, b) => NIV[Math.max(NIV.indexOf(a), NIV.indexOf(b))];
const maxV = (a, b) => VER[Math.max(VER.indexOf(a), VER.indexOf(b))];
const deCvss = (s) => (s >= 9 ? 'critique' : s >= 7 ? 'haute' : s >= 4 ? 'moyenne' : 'faible');

const out = (p.a_trier || []).map((r) => {
  const k = r.cve ? kev.get(r.cve) : null;
  const e = r.cve ? epss.get(r.cve) : null;
  const raisons = [];
  let g = NIV.includes(r.severite_outil) ? r.severite_outil : 'faible';
  let plancher = 'faux_positif_probable';

  if (r.cvss != null) {
    g = maxN(g, deCvss(Number(r.cvss)));
    if (Number(r.cvss) >= 9) { plancher = maxV(plancher, 'a_corriger'); raisons.push(`CVSS ${r.cvss}`); }
  }
  if (e && e.epss >= 0.5) { g = maxN(g, 'haute'); plancher = maxV(plancher, 'a_corriger'); raisons.push(`EPSS ${(e.epss * 100).toFixed(1)} %`); }
  else if (e && e.epss >= 0.1) { g = maxN(g, 'moyenne'); raisons.push(`EPSS ${(e.epss * 100).toFixed(1)} %`); }
  if (r.outil === 'zap' && r.severite_outil === 'haute' && ['haute', 'confirmée'].includes(r.confiance)) {
    plancher = maxV(plancher, 'a_corriger'); raisons.push('DAST risque élevé, confiance haute');
  }
  if (k) { g = 'critique'; plancher = 'corriger_en_urgence'; raisons.push(`CISA KEV depuis le ${k.dateAdded}`); }

  // Priorité par paliers, du plus au moins probable d'être exploité (constat du 28/11 : classer d'abord
  // par gravité envoyait au LLM 6 CVE à CVSS >= 9 mais EPSS < 10 %, et laissait de côté la seule CVE
  // à EPSS 20,6 %). Palier : KEV > EPSS >= 50 % > EPSS >= 10 % > le reste ; dans un palier, l'EPSS
  // puis la gravité départagent.
  const pe = e ? e.epss : 0;
  const palier = k ? 3 : pe >= 0.5 ? 2 : pe >= 0.1 ? 1 : 0;
  const priorite = palier * 10000 + Math.round(pe * 1000) + NIV.indexOf(g) * 100 + Math.min(Number(r.occurrences) || 1, 20);
  return {
    ...r,
    // KEV inconnu (catalogue injoignable) = null, jamais false : « pas dans KEV » serait une affirmation fausse
    kev: r.cve && kevDispo ? Boolean(k) : null,
    kev_date_ajout: k ? k.dateAdded : null,
    kev_ransomware: k ? k.knownRansomwareCampaignUse : null,
    kev_action: k ? String(k.requiredAction || '').slice(0, 200) : null,
    kev_disponible: kevDispo,
    epss: e ? e.epss : null,
    epss_percentile: e ? e.pct : null,
    gravite_regle: g,
    plancher,
    raisons_regle: raisons,
    priorite,
  };
});

out.sort((a, b) => b.priorite - a.priorite);
return out.map((f, i) => ({ json: { ...f, pour_llm: i < N_LLM, rang: i + 1, total_a_trier: out.length } }));
