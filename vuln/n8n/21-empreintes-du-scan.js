// Workflow 3 — Nœud Code « Empreintes du scan »  —  Mode : Run Once for All Items
// Résume le scan en un seul item : outil, cible et liste des empreintes vues.
// Sert au nœud « Clôturer les corrigés » : un finding ouvert de cette cible qui n'est plus dans la liste
// a disparu, donc il est corrigé (c'est ce qui donne le délai de correction).

const all = $input.all().map((i) => i.json);
const first = all[0] || {};
const empreintes = all
  .filter((j) => !j._aucun)
  .map((j) => j.empreinte)
  .filter((e) => /^[0-9a-f]{64}$/.test(e || ''));

return [{ json: { outil: first.outil, cible: first.cible, scan_id: first.scan_id, nb: empreintes.length, empreintes: empreintes.join(',') } }];
