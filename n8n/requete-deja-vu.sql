-- Nœud Postgres « Déjà vu ? »  —  Operation : Execute Query
-- Compte les alertes identiques (même règle, même IP source, même machine) reçues dans les 5 dernières minutes.
-- Chaque valeur est filtrée caractère par caractère avant d'entrer dans la requête (pas d'injection SQL possible).
SELECT count(*)::int AS deja_vus
FROM triage
WHERE rule_id = '{{ String($json.rule_id).replace(/[^0-9]/g, "") }}'
  AND coalesce(src_ip, '') = '{{ ($json.src_ip || "").replace(/[^0-9a-fA-F:.]/g, "") }}'
  AND coalesce(agent_alias, '') = '{{ ($json.agent_alias || "").replace(/[^a-z0-9-]/g, "") }}'
  AND received_at > now() - interval '5 minutes';
