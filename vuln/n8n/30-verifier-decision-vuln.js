// Workflow 4 — Nœud Code « Vérifier la signature »  —  Mode : Run Once for Each Item
// Clic de l'analyste : /webhook/vuln-decision?id=<uuid>&d=<décision>&t=<signature>
// Même contrôle que pour les alertes, avec le préfixe "vuln:" : un lien d'alerte rejoué ici est refusé.
// (Le nœud garde le nom « Vérifier la signature » : le nœud « Page de réponse » (11) le référence.)

const crypto = require('crypto');
const q = $json.query || {};

const DECISIONS = ['faux_positif', 'risque_accepte', 'a_corriger'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

let ok = false;
if (DECISIONS.includes(q.d) && UUID_RE.test(q.id || '') && typeof q.t === 'string' && q.t.length === 32) {
  const expected = crypto
    .createHmac('sha256', $env.SOC_HMAC_SECRET)
    .update(`vuln:${q.id}:${q.d}`)
    .digest('hex')
    .slice(0, 32);
  ok = crypto.timingSafeEqual(Buffer.from(q.t), Buffer.from(expected));
}

return { json: { ok, id: ok ? q.id : null, decision: ok ? q.d : null } };
