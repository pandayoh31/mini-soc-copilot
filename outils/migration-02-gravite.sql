-- Étape A (22/11) : gravité fixée par règle, verdict final avec plancher. Rejouable sans risque.
ALTER TABLE triage ADD COLUMN IF NOT EXISTS gravite_finale  TEXT;
ALTER TABLE triage ADD COLUMN IF NOT EXISTS verdict_final   TEXT;
ALTER TABLE triage ADD COLUMN IF NOT EXISTS regle_appliquee TEXT;
\d triage
