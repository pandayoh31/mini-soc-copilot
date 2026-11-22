// Nœud Code « Reprendre l'alerte »  —  Mode : Run Once for Each Item
// Placé sur la branche true du If « Nouvelle alerte ? ».
// Le nœud Postgres « Déjà vu ? » a remplacé les données par { deja_vus: 0 } : on récupère l'alerte normalisée.

return { json: $('Normaliser & anonymiser').item.json };
