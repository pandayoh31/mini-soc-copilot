// Workflow 3 — Nœud Code « Résumé »  —  Mode : Run Once for All Items
// Un seul message Telegram pour tous les findings triés par la règle (pas d'inondation de l'analyste).

const items = $('Verdict par règle').all().map((i) => i.json);
const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const compte = (cle) => items.reduce((acc, x) => ({ ...acc, [x[cle]]: (acc[x[cle]] || 0) + 1 }), {});
const fmt = (o) => Object.entries(o).map(([k, v]) => `${esc(k)} ${v}`).join(', ');
const NIV = ['critique', 'haute', 'moyenne', 'faible'];
const top = [...items].sort((a, b) => NIV.indexOf(a.gravite_finale) - NIV.indexOf(b.gravite_finale)).slice(0, 5);

const lines = [
  `<b>Scan ${esc(items[0] && items[0].outil)}</b> : ${items.length} autres findings triés par la règle, sans IA`,
  `Gravité : ${fmt(compte('gravite_finale'))}`,
  `Verdict : ${fmt(compte('verdict_final'))}`,
  '',
  '<b>Les plus graves :</b>',
  ...top.map((x) => `• [${esc(x.gravite_finale)}] ${esc(String(x.titre).slice(0, 90))}${x.kev ? ' <b>KEV</b>' : ''}`),
  '',
  'Détail : sql/metrics-vuln.sql, section 6.',
];
return [{ json: { telegram_text: lines.join('\n').slice(0, 4000) } }];
