// Workflow 3 — Nœud Code « Normaliser les résultats »  —  Mode : Run Once for All Items
// Entrée : { outil: semgrep|zap|trivy, cible, scan_id, rapport: <JSON brut de l'outil> } (dans $json.body)
// Sortie : un item par finding, au format de la table vuln, + `b64` (la ligne encodée pour la requête SQL).
//
// Sécurité : un rapport de scan est une donnée NON fiable. La preuve ZAP vient des réponses de la cible,
// la description Trivy d'une base externe. Tout est borné en taille, et rien n'est jamais concaténé tel
// quel dans du SQL : la ligne part en base64 (alphabet [A-Za-z0-9+/=], impossible de sortir des guillemets).

const crypto = require('crypto');

const OUTILS = { semgrep: 'SAST', zap: 'DAST', trivy: 'SCA' };
// Périmètre DAST : seuls ces hôtes sont des cibles autorisées. Le 28/11, l'explorateur AJAX de ZAP a suivi
// des liens sortants : le rapport contenait des alertes sur facebook.com et owasp.org, hors périmètre.
// Elles sont écartées ici (défense en profondeur ; la vraie barrière est le réseau Docker sans sortie Internet).
const HOTES_AUTORISES = ['juice-shop', '192.168.56.10', 'localhost'];
let horsPerimetre = 0;
const NIV = ['faible', 'moyenne', 'haute', 'critique'];
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const cut = (s, n) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const noHtml = (s) => String(s ?? '').replace(/<[^>]*>/g, ' ');
const cwes = (v) => [...new Set(String(Array.isArray(v) ? v.join(' ') : v ?? '').match(/CWE-\d+/g) || [])].join(',');
const now = new Date().toISOString();

const sevSemgrep = (s) => ({ CRITICAL: 'critique', ERROR: 'haute', HIGH: 'haute', WARNING: 'moyenne', MEDIUM: 'moyenne' }[String(s).toUpperCase()] || 'faible');
const sevZap = (r) => ({ 3: 'haute', 2: 'moyenne', 1: 'faible' }[Number(r)] || null); // 0 = informatif : ignoré
const confZap = (c) => ({ 0: 'faux positif (ZAP)', 1: 'faible', 2: 'moyenne', 3: 'haute', 4: 'confirmée' }[Number(c)] || 'inconnue');
const sevTrivy = (s) => ({ CRITICAL: 'critique', HIGH: 'haute', MEDIUM: 'moyenne' }[String(s).toUpperCase()] || 'faible');

const out = [];
for (const it of $input.all()) {
  const b = it.json.body && it.json.body.outil ? it.json.body : it.json;
  const outil = String(b.outil || '').toLowerCase();
  if (!OUTILS[outil]) throw new Error(`outil inconnu : ${cut(outil, 20)} (attendu : semgrep, zap, trivy)`);
  const cible = String(b.cible || '').replace(/[^A-Za-z0-9._:\/-]/g, '').slice(0, 80) || 'inconnue';
  const scanId = String(b.scan_id || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 64) || `${outil}-${Date.now()}`;
  let r = b.rapport || {};
  if (typeof r === 'string') r = JSON.parse(r);

  const findings = new Map(); // empreinte -> finding (regroupe les occurrences)
  const add = (cle, f) => {
    const empreinte = sha([outil, cible, cle].join('|'));
    const prev = findings.get(empreinte);
    if (prev) {
      prev.occurrences += 1;
      if (prev._lignes && f._lignes) prev._lignes.push(...f._lignes);
      return;
    }
    findings.set(empreinte, { empreinte, occurrences: 1, ...f });
  };

  if (outil === 'semgrep') {
    for (const x of r.results || []) {
      const md = (x.extra && x.extra.metadata) || {};
      add(`${x.check_id}|${x.path}`, {
        regle: cut(x.check_id, 200),
        titre: cut((x.extra && x.extra.message) || x.check_id, 200),
        _fichier: cut(x.path, 200),
        _lignes: [x.start && x.start.line].filter(Boolean),
        cwe: cwes(md.cwe),
        severite_outil: sevSemgrep(x.extra && x.extra.severity),
        confiance: cut(md.confidence || 'inconnue', 20).toLowerCase(),
        description: cut(x.extra && x.extra.message, 400),
        // En version gratuite, Semgrep renvoie "requires login" à la place du code : on ne garde que le vrai code
        preuve: /requires login/i.test((x.extra && x.extra.lines) || '') ? null : cut(x.extra && x.extra.lines, 300),
        reference: cut([].concat(md.references || [])[0], 300) || null,
      });
    }
  } else if (outil === 'zap') {
    for (const site of [].concat(r.site || [])) {
      const hote = String(site['@host'] || '').toLowerCase();
      if (!HOTES_AUTORISES.includes(hote)) { horsPerimetre += (site.alerts || []).length; continue; }
      for (const a of site.alerts || []) {
        const sev = sevZap(a.riskcode);
        if (!sev) continue;
        const inst = (a.instances || []).slice(0, 3)
          .map((i) => `${i.method || ''} ${i.uri || ''}${i.param ? ` param=${i.param}` : ''}${i.evidence ? ` preuve=${i.evidence}` : ''}`);
        add(`${a.pluginid}|${a.alertRef || ''}|${site['@name'] || ''}`, {
          regle: cut(`zap-${a.pluginid}${a.alertRef && a.alertRef !== a.pluginid ? `-${a.alertRef}` : ''}`, 60),
          titre: cut(a.alert || a.name, 200),
          emplacement: cut(`${site['@name'] || ''} (${a.count || (a.instances || []).length} URL)`, 200),
          cwe: Number(a.cweid) > 0 ? `CWE-${Number(a.cweid)}` : '',
          severite_outil: sev,
          confiance: confZap(a.confidence),
          description: cut(noHtml(a.desc), 400),
          preuve: cut(inst.join(' | '), 300),
          correctif_outil: cut(noHtml(a.solution), 300),
          reference: cut(noHtml(a.reference).split(/\s+/).find((u) => /^https?:/.test(u)), 300) || null,
        });
      }
    }
  } else if (outil === 'trivy') {
    for (const res of r.Results || []) {
      for (const v of res.Vulnerabilities || []) {
        const cvss = v.CVSS || {};
        const score = (cvss.nvd && (cvss.nvd.V3Score || cvss.nvd.V40Score)) || (cvss.ghsa && (cvss.ghsa.V3Score || cvss.ghsa.V40Score)) || null;
        add(`${v.VulnerabilityID}|${v.PkgName}|${v.InstalledVersion}`, {
          regle: cut(v.VulnerabilityID, 60),
          titre: cut(v.Title || v.VulnerabilityID, 200),
          emplacement: cut(`${res.Target} : ${v.PkgName} ${v.InstalledVersion}`, 200),
          cwe: cwes(v.CweIDs),
          cve: /^CVE-\d{4}-\d{4,}$/.test(v.VulnerabilityID) ? v.VulnerabilityID : null,
          paquet: cut(v.PkgName, 100),
          version_installee: cut(v.InstalledVersion, 60),
          version_corrigee: cut(v.FixedVersion, 100) || null,
          severite_outil: sevTrivy(v.Severity),
          cvss: score ? Math.round(Number(score) * 10) / 10 : null,
          confiance: 'version du paquet',
          description: cut(v.Description, 400),
          correctif_outil: v.FixedVersion ? cut(`Mettre ${v.PkgName} à jour en ${v.FixedVersion}`, 300) : 'Pas de version corrigée publiée',
          reference: cut(v.PrimaryURL, 300) || null,
        });
      }
    }
  }

  for (const f of findings.values()) {
    if (f._fichier) f.emplacement = cut(`${f._fichier}:${[...new Set(f._lignes)].sort((x, y) => x - y).slice(0, 10).join(',')}`, 200);
    delete f._fichier;
    delete f._lignes;
    const row = {
      id: crypto.randomUUID(),
      outil, categorie: OUTILS[outil], cible,
      regle: null, titre: null, emplacement: null, cwe: null, cve: null, paquet: null,
      version_installee: null, version_corrigee: null, severite_outil: 'faible', cvss: null, confiance: null,
      description: null, preuve: null, correctif_outil: null, reference: null,
      ...f,
      cwe: f.cwe || null,
      severite_outil: NIV.includes(f.severite_outil) ? f.severite_outil : 'faible',
      detected_at: now, last_seen_at: now, premier_scan: scanId, dernier_scan: scanId,
    };
    out.push({ json: { ...row, scan_id: scanId, hors_perimetre: horsPerimetre, b64: Buffer.from(JSON.stringify(row), 'utf8').toString('base64') } });
  }

  // Scan vide (tout est corrigé) : un marqueur, pour que la clôture des findings disparus ait lieu quand même
  if (findings.size === 0) out.push({ json: { _aucun: true, outil, cible, scan_id: scanId } });
}
return out;
