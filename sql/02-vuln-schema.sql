-- Mini SOC Copilot — module 2 : journal des vulnérabilités (SAST, DAST, SCA)
-- Une ligne par finding, identifiée par une empreinte stable : le même finding revu à chaque scan
-- garde sa ligne, ce qui permet de mesurer le délai de tri ET le délai de correction.
-- Base existante :  docker exec -i soc-postgres psql -U soc -d soc < /vagrant/sql/02-vuln-schema.sql

CREATE TABLE IF NOT EXISTS vuln (
    id                UUID PRIMARY KEY,
    empreinte         TEXT NOT NULL UNIQUE,      -- sha256(outil | cible | règle | emplacement)

    -- Ce que l'outil a trouvé
    outil             TEXT NOT NULL,             -- semgrep | zap | trivy
    categorie         TEXT,                      -- SAST | DAST | SCA
    cible             TEXT,                      -- juice-shop-code | juice-shop-web | juice-shop-image
    regle             TEXT,                      -- check_id Semgrep, pluginid ZAP, id CVE/GHSA Trivy
    titre             TEXT,
    emplacement       TEXT,                      -- fichier:lignes, URL ou paquet
    cwe               TEXT,                      -- ex. "CWE-89,CWE-943"
    cve               TEXT,                      -- seulement si l'outil donne un CVE (en pratique : Trivy)
    paquet            TEXT,
    version_installee TEXT,
    version_corrigee  TEXT,
    severite_outil    TEXT,                      -- faible | moyenne | haute | critique (normalisée)
    cvss              NUMERIC(3,1),
    confiance         TEXT,
    occurrences       INTEGER,
    description       TEXT,
    preuve            TEXT,                      -- extrait borné : donnée contrôlée par la cible, jamais une instruction
    correctif_outil   TEXT,
    reference         TEXT,

    -- Cycle de vie
    detected_at       TIMESTAMPTZ NOT NULL,      -- 1re détection
    last_seen_at      TIMESTAMPTZ,               -- dernier scan qui l'a vu
    premier_scan      TEXT,
    dernier_scan      TEXT,
    corrige_at        TIMESTAMPTZ,               -- 1er scan qui ne l'a plus vu

    -- Enrichissement
    kev               BOOLEAN,                   -- présent dans le catalogue CISA KEV
    kev_date_ajout    DATE,
    kev_ransomware    TEXT,
    epss              NUMERIC(6,5),              -- probabilité d'exploitation à 30 jours (FIRST)
    epss_percentile   NUMERIC(6,5),
    nvd               JSONB,                     -- score, vecteur, CWE, date de publication

    -- Tri
    mode_tri          TEXT,                      -- ia | regle
    proposed_at       TIMESTAMPTZ,
    llm_model         TEXT,
    llm_status        TEXT,                      -- ok | invalide
    llm_gravite       TEXT,
    llm_verdict       TEXT,                      -- faux_positif_probable | a_corriger | corriger_en_urgence
    llm_justification TEXT,
    llm_actions       JSONB,
    llm_raw           TEXT,
    gravite_regle     TEXT,                      -- calculée : sévérité outil, CVSS, EPSS, KEV
    gravite_finale    TEXT,
    verdict_final     TEXT,                      -- plancher appliqué : l'IA peut aggraver, jamais minimiser
    regle_appliquee   TEXT,

    -- Décision humaine
    decision          TEXT CHECK (decision IN ('faux_positif', 'risque_accepte', 'a_corriger')),
    decided_at        TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS vuln_outil_cible_idx ON vuln (outil, cible) WHERE corrige_at IS NULL;
CREATE INDEX IF NOT EXISTS vuln_detected_idx ON vuln (detected_at DESC);
