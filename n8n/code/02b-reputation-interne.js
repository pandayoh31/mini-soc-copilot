// Nœud Code « Réputation interne »  —  Mode : Run Once for Each Item
// Branche false du IF « IP publique ? » : IP privée ou absente, inutile (et indiscret) d'interroger AbuseIPDB.

return {
  json: {
    ...$json,
    reputation: {
      source: 'aucune',
      note: $json.src_ip ? 'IP interne au réseau du lab' : "pas d'IP source dans l'alerte",
    },
  },
};
