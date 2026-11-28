// Workflow 3 — Nœud Code « Prioriser »  —  Mode : Run Once for All Items
// Entrée : les lignes renvoyées par « Enregistrer » (RETURNING *, nouveau).
// Ne garde que ce qui n'a jamais été trié : un finding déjà vu et déjà trié ne revient pas à l'analyste.
// Sortie : UN seul item, pour que les appels KEV et EPSS ne partent qu'une fois par scan.

const rows = $input.all().map((i) => i.json);
const aTrier = rows.filter((r) => r.nouveau === true || (r.decision == null && r.proposed_at == null));
const cves = [...new Set(aTrier.map((r) => r.cve).filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c || '')))].slice(0, 100);

return [{ json: { a_trier: aTrier, cves, deja_connus: rows.length - aTrier.length } }];
