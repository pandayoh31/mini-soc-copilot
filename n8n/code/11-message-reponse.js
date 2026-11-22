// Workflow 2 — Nœud Code « Page de réponse »  —  Mode : Run Once for Each Item
// Placé après le nœud Postgres (réglage « Always Output Data » activé).
// Si l'UPDATE n'a modifié aucune ligne, c'est que la décision avait déjà été prise.

const decision = $('Vérifier la signature').item.json.decision;
const updated = Boolean($json && $json.id);

const message = updated
  ? `Décision enregistrée : <b>${decision}</b>.`
  : 'Cette alerte avait déjà une décision : rien n’a été modifié.';

return {
  json: {
    html: `<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>SOC Copilot</title><body style="font-family:system-ui;max-width:32rem;margin:3rem auto;padding:0 1rem">
<h1 style="font-size:1.2rem">SOC Copilot</h1><p>${message}</p><p>Tu peux fermer cet onglet.</p></body></html>`,
  },
};
