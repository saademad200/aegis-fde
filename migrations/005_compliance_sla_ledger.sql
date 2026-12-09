-- Aegis-FDE 005: compliance SLA ledger (ADR-014). Idempotent: safe to re-run.
--
-- compliance_findings     first detection per (tenant, watchlist, finding); only moves earlier
-- compliance_watchlists   latest dossier per watchlist: the exact canonical JSON bytes + SHA-256
-- compliance_dossier_log  append-only record of every dossier hash ever produced

CREATE TABLE IF NOT EXISTS compliance_findings (
    organization_id   UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    watchlist_id      TEXT NOT NULL CHECK (watchlist_id ~ '^[a-z0-9][a-z0-9_.-]{0,63}$'),
    finding_id        TEXT NOT NULL CHECK (finding_id ~ '^[0-9a-f]{32}$'),
    component_purl    TEXT NOT NULL CHECK (length(component_purl) BETWEEN 5 AND 2048),
    advisory_id       TEXT NOT NULL CHECK (advisory_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    first_detected_at TIMESTAMPTZ NOT NULL,
    last_seen_at      TIMESTAMPTZ NOT NULL,
    evaluation        JSONB CHECK (evaluation IS NULL OR jsonb_typeof(evaluation) = 'object'),
    PRIMARY KEY (organization_id, watchlist_id, finding_id)
);

CREATE TABLE IF NOT EXISTS compliance_watchlists (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    watchlist_id    TEXT NOT NULL CHECK (watchlist_id ~ '^[a-z0-9][a-z0-9_.-]{0,63}$'),
    framework       TEXT NOT NULL,
    dossier_json    TEXT NOT NULL,
    dossier_sha256  TEXT NOT NULL CHECK (dossier_sha256 ~ '^[0-9a-f]{64}$'),
    sbom_sha256     TEXT NOT NULL CHECK (sbom_sha256 ~ '^[0-9a-f]{64}$'),
    generated_at    TIMESTAMPTZ NOT NULL,
    findings_total  INTEGER NOT NULL CHECK (findings_total >= 0),
    clocks_overdue  INTEGER NOT NULL CHECK (clocks_overdue >= 0),
    PRIMARY KEY (organization_id, watchlist_id)
);

CREATE TABLE IF NOT EXISTS compliance_dossier_log (
    id              BIGSERIAL PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    watchlist_id    TEXT NOT NULL,
    framework       TEXT NOT NULL,
    dossier_sha256  TEXT NOT NULL CHECK (dossier_sha256 ~ '^[0-9a-f]{64}$'),
    sbom_sha256     TEXT NOT NULL CHECK (sbom_sha256 ~ '^[0-9a-f]{64}$'),
    generated_at    TIMESTAMPTZ NOT NULL,
    findings_total  INTEGER NOT NULL CHECK (findings_total >= 0),
    clocks_overdue  INTEGER NOT NULL CHECK (clocks_overdue >= 0),
    logged_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_compliance_log_watchlist
    ON compliance_dossier_log (organization_id, watchlist_id, generated_at DESC);

-- 1. A deadline can never be extended by re-dating detection, not even by a direct UPDATE.
CREATE OR REPLACE FUNCTION compliance_detection_never_later() RETURNS TRIGGER AS $$
BEGIN
    IF NEW.first_detected_at > OLD.first_detected_at THEN
        RAISE EXCEPTION 'compliance_findings.first_detected_at may only move earlier';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_compliance_detection_never_later ON compliance_findings;
CREATE TRIGGER trg_compliance_detection_never_later
BEFORE UPDATE ON compliance_findings
FOR EACH ROW EXECUTE FUNCTION compliance_detection_never_later();

-- 2. The hash log is append-only: row triggers for UPDATE/DELETE, a statement trigger for TRUNCATE.
CREATE OR REPLACE FUNCTION reject_compliance_log_mutation() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'compliance_dossier_log is append-only; UPDATE, DELETE and TRUNCATE are forbidden';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_compliance_log_immutable ON compliance_dossier_log;
CREATE TRIGGER trg_compliance_log_immutable
BEFORE UPDATE OR DELETE ON compliance_dossier_log
FOR EACH ROW EXECUTE FUNCTION reject_compliance_log_mutation();

DROP TRIGGER IF EXISTS trg_compliance_log_no_truncate ON compliance_dossier_log;
CREATE TRIGGER trg_compliance_log_no_truncate
BEFORE TRUNCATE ON compliance_dossier_log
FOR EACH STATEMENT EXECUTE FUNCTION reject_compliance_log_mutation();

-- 3. Tenant isolation: the same NULL-safe policy as 002, forced for the table owner too.
DO $$
DECLARE
    tbl  TEXT;
    pred CONSTANT TEXT :=
        'organization_id = NULLIF(current_setting(''app.current_org_id'', true), '''')::uuid';
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'compliance_findings', 'compliance_watchlists', 'compliance_dossier_log'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_%I ON %I;', tbl, tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation_%I ON %I USING (%s) WITH CHECK (%s);',
            tbl, tbl, pred, pred
        );
    END LOOP;
END $$;

-- 4. Least privilege for the application role.
REVOKE ALL ON compliance_findings, compliance_watchlists, compliance_dossier_log FROM aegis_app;
GRANT SELECT, INSERT, UPDATE ON compliance_findings, compliance_watchlists TO aegis_app;
GRANT SELECT, INSERT         ON compliance_dossier_log                     TO aegis_app;
GRANT USAGE ON SEQUENCE compliance_dossier_log_id_seq TO aegis_app;
REVOKE UPDATE, DELETE, TRUNCATE ON compliance_dossier_log FROM aegis_app;

-- 5. Supabase's PostgREST roles get default grants on `public`; these tables are API-only.
DO $$
DECLARE
    api_role TEXT;
    tbl      TEXT;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = api_role) THEN
            FOREACH tbl IN ARRAY ARRAY[
                'compliance_findings', 'compliance_watchlists', 'compliance_dossier_log'
            ]
            LOOP
                EXECUTE format('REVOKE ALL ON TABLE %I FROM %I;', tbl, api_role);
            END LOOP;
            EXECUTE format(
                'REVOKE ALL ON SEQUENCE compliance_dossier_log_id_seq FROM %I;', api_role
            );
            EXECUTE format(
                'REVOKE ALL ON FUNCTION compliance_detection_never_later() FROM %I;', api_role
            );
            EXECUTE format(
                'REVOKE ALL ON FUNCTION reject_compliance_log_mutation() FROM %I;', api_role
            );
        END IF;
    END LOOP;
END $$;
