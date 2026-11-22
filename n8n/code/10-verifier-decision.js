// Workflow 2 — Nœud Code « Vérifier la signature »  —  Mode : Run Once for Each Item
// Reçoit le clic de l'analyste : /webhook/soc-decision?id=<uuid>&d=<décision>&t=<signature>
// Refuse tout lien modifié ou forgé : la signature HMAC dépend de l'id ET de la décision.

const crypto = require('crypto');
const q = $json.query || {};

const DECISIONS = ['faux_positif', 'vrai_positif_benin', 'escalade'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

let ok = false;
if (DECISIONS.includes(q.d) && UUID_RE.test(q.id || '') && typeof q.t === 'string' && q.t.length === 32) {
  const expected = crypto
    .createHmac('sha256', $env.SOC_HMAC_SECRET)
    .update(`${q.id}:${q.d}`)
    .digest('hex')
    .slice(0, 32);
  // comparaison à temps constant (évite de deviner la signature caractère par caractère)
  ok = crypto.timingSafeEqual(Buffer.from(q.t), Buffer.from(expected));
}

// id et décision ne sont utilisés dans la requête SQL que s'ils ont passé l'allowlist + la regex ci-dessus
return { json: { ok, id: ok ? q.id : null, decision: ok ? q.d : null } };
