// Workflow 3 — Nœud Code « Lire NVD »  —  Mode : Run Once for Each Item
// Placé après le nœud HTTP « NVD » (On Error : Continue ; 1 requête toutes les 6,5 s, limite NVD sans clé).
// Garde du retour NVD : score CVSS, vecteur, CWE, date, description courte. Comble le CVSS si Trivy n'en avait pas.

const base = $('Enrichir & règle').item.json;
const v = ($json.vulnerabilities && $json.vulnerabilities[0] && $json.vulnerabilities[0].cve) || null;

let nvd = { disponible: false };
let cvss = base.cvss;
let g = base.gravite_regle;
let plancher = base.plancher;
const raisons = [...(base.raisons_regle || [])];

if (v) {
  const m = v.metrics || {};
  const met = (m.cvssMetricV31 || m.cvssMetricV30 || m.cvssMetricV40 || [])[0];
  const d = (met && met.cvssData) || {};
  const desc = (v.descriptions || []).find((x) => x.lang === 'en');
  nvd = {
    disponible: true,
    score: d.baseScore ?? null,
    vecteur: d.vectorString || null,
    publie: v.published || null,
    cwe: [...new Set((v.weaknesses || []).flatMap((w) => (w.description || []).map((x) => x.value)))].join(','),
    description: desc ? String(desc.value).slice(0, 300) : null,
  };
  if (cvss == null && nvd.score != null) {
    cvss = Number(nvd.score);
    const NIV = ['faible', 'moyenne', 'haute', 'critique'];
    const deCvss = (s) => (s >= 9 ? 'critique' : s >= 7 ? 'haute' : s >= 4 ? 'moyenne' : 'faible');
    g = NIV[Math.max(NIV.indexOf(g), NIV.indexOf(deCvss(cvss)))];
    if (cvss >= 9 && plancher === 'faux_positif_probable') { plancher = 'a_corriger'; raisons.push(`CVSS NVD ${cvss}`); }
  }
}

return { json: { ...base, nvd, cvss, gravite_regle: g, plancher, raisons_regle: raisons } };
