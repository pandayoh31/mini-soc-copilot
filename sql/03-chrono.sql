-- Mini SOC Copilot — chronométrage du tri (manuel vs assisté)
-- Rempli depuis mesures/chrono-tri.csv par outils/charger-chrono.sh. Lu par sql/metrics.sql, section 7.

CREATE TABLE IF NOT EXISTS chrono_tri (
    n            INTEGER,
    scenario     TEXT,
    regle_wazuh  TEXT,
    mode         TEXT CHECK (mode IN ('manuel', 'assiste')),
    debut_hhmmss TEXT,
    fin_hhmmss   TEXT,
    duree_s      NUMERIC,
    decision     TEXT,
    alert_id     TEXT,          -- id de la ligne triage (mode assisté uniquement)
    commentaire  TEXT
);
