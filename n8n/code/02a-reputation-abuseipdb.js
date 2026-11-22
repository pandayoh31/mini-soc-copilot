// Nœud Code « Réputation AbuseIPDB »  —  Mode : Run Once for Each Item
// Placé juste après le nœud HTTP Request « AbuseIPDB » (branche true du IF « IP publique ? »).
// Le nœud HTTP renvoie la réponse d'AbuseIPDB : on récupère l'alerte d'origine via son nom de nœud.

const base = $('Normaliser & anonymiser').item.json;
const d = ($json && $json.data) || {};
const failed = Boolean($json && $json.error);

return {
  json: {
    ...base,
    reputation: failed
      ? { source: 'AbuseIPDB', erreur: 'requête échouée', note: 'réputation inconnue' }
      : {
          source: 'AbuseIPDB',
          score: d.abuseConfidenceScore ?? null, // 0 à 100
          signalements: d.totalReports ?? null,
          pays: d.countryCode ?? null,
          fai: d.isp ?? null,
          usage: d.usageType ?? null,
          tor: d.isTor ?? null,
        },
  },
};
