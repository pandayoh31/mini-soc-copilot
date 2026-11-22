-- Mini SOC Copilot — journal de tri (piste d'audit)
-- Une ligne par alerte : ce qui est arrivé, ce que l'IA a proposé, ce que l'humain a décidé, et quand.

CREATE TABLE IF NOT EXISTS triage (
    id              UUID PRIMARY KEY,
    received_at     TIMESTAMPTZ NOT NULL,          -- réception par n8n
    proposed_at     TIMESTAMPTZ,                   -- proposition de l'IA disponible
    decided_at      TIMESTAMPTZ,                   -- clic de l'analyste

    rule_id         TEXT,
    rule_level      INTEGER,
    rule_desc       TEXT,
    mitre_ids       TEXT,                          -- ex. "T1110,T1021"
    src_ip          TEXT,
    agent_alias     TEXT,                          -- nom de machine anonymisé
    reputation      JSONB,                         -- résultat AbuseIPDB ou "IP interne"

    llm_model       TEXT,
    llm_status      TEXT NOT NULL DEFAULT 'ok',    -- ok | invalide
    llm_gravite     TEXT,                          -- faible | moyenne | haute | critique
    llm_verdict     TEXT,                          -- faux_positif_probable | a_investiguer | incident_probable
    llm_mitre       TEXT,
    llm_justification TEXT,
    llm_actions     JSONB,
    llm_raw         TEXT,                          -- sortie brute, pour l'audit

    gravite_finale  TEXT,                          -- fixée par règle selon le niveau Wazuh
    verdict_final   TEXT,                          -- avis IA, relevé si la règle impose un plancher
    regle_appliquee TEXT,                          -- explication lisible de la correction éventuelle

    decision        TEXT CHECK (decision IN ('faux_positif', 'vrai_positif_benin', 'escalade')),
    alert_json      JSONB                          -- alerte Wazuh complète (non anonymisée, reste en local)
);

CREATE INDEX IF NOT EXISTS triage_received_idx ON triage (received_at DESC);
CREATE INDEX IF NOT EXISTS triage_rule_src_idx ON triage (rule_id, src_ip, received_at DESC);
