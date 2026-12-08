-- Aegis-FDE 002: RLS hardening, append-only TRUNCATE guard, least-privilege app role,
-- and Supabase API-role revokes. Idempotent: safe to re-run.

-- 1. NULL-safe tenant policies with explicit WITH CHECK.
--    After a transaction-local set_config(), a pooled session keeps the GUC as '' (not NULL),
--    so `''::uuid` would raise on every later query that forgot to set a tenant. NULLIF makes
--    that case fail closed with zero rows instead of a 500.
DO $$
DECLARE
    tbl  TEXT;
    pred CONSTANT TEXT :=
        'organization_id = NULLIF(current_setting(''app.current_org_id'', true), '''')::uuid';
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'documents', 'document_chunks', 'workflow_runs',
        'outbox_jobs', 'idempotency_keys', 'audit_eval_ledger'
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

-- 2. Row-level triggers never fire for TRUNCATE; guard it at statement level too.
CREATE OR REPLACE FUNCTION reject_ledger_mutation() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_eval_ledger is append-only; UPDATE, DELETE and TRUNCATE are forbidden';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_ledger_no_truncate ON audit_eval_ledger;
CREATE TRIGGER trg_audit_ledger_no_truncate
BEFORE TRUNCATE ON audit_eval_ledger
FOR EACH STATEMENT EXECUTE FUNCTION reject_ledger_mutation();

-- 3. Least-privilege application group role. Superusers and BYPASSRLS roles silently skip
--    RLS (even FORCE), so the app must log in as a member of this role; the runtime refuses
--    to start otherwise (aegis.adapters.postgres_store.verify_database).
--    Create the LOGIN user out-of-band:  CREATE ROLE <login> LOGIN PASSWORD '...' IN ROLE aegis_app;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_app') THEN
        CREATE ROLE aegis_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END $$;

GRANT USAGE ON SCHEMA public TO aegis_app;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'extensions') THEN
        EXECUTE 'GRANT USAGE ON SCHEMA extensions TO aegis_app';  -- Supabase installs pgvector here
    END IF;
END $$;

REVOKE ALL ON organizations, documents, document_chunks, workflow_runs,
              outbox_jobs, idempotency_keys, audit_eval_ledger FROM aegis_app;
GRANT SELECT                 ON organizations                    TO aegis_app;
GRANT SELECT, INSERT         ON documents, document_chunks       TO aegis_app;
GRANT SELECT, INSERT, UPDATE ON workflow_runs, outbox_jobs       TO aegis_app;
GRANT SELECT, INSERT, DELETE ON idempotency_keys                 TO aegis_app;
GRANT SELECT, INSERT         ON audit_eval_ledger                TO aegis_app;
GRANT USAGE                  ON SEQUENCE audit_eval_ledger_id_seq TO aegis_app;
-- Explicit for reviewers: the ledger is never mutable by the application.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_eval_ledger FROM aegis_app;

-- 4. Supabase exposes `public` through PostgREST to `anon`/`authenticated` with default
--    table grants. These tables are served only by the API, never by PostgREST.
DO $$
DECLARE
    api_role TEXT;
    tbl      TEXT;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = api_role) THEN
            FOREACH tbl IN ARRAY ARRAY[
                'organizations', 'documents', 'document_chunks', 'workflow_runs',
                'outbox_jobs', 'idempotency_keys', 'audit_eval_ledger'
            ]
            LOOP
                EXECUTE format('REVOKE ALL ON TABLE %I FROM %I;', tbl, api_role);
            END LOOP;
        END IF;
    END LOOP;
END $$;
