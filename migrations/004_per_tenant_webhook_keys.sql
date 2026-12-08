-- 004: per-tenant webhook keys derived from a master key (ADR-011).
--
-- Secrets are never stored. The service derives each tenant's key as
-- HMAC-SHA256(master_key, label | organization_id | version); this table only records which
-- versions are valid. Rotation keeps the previous version valid for a grace window.

ALTER TABLE organizations
    ADD COLUMN IF NOT EXISTS webhook_key_version INT NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS webhook_prev_key_version INT,
    ADD COLUMN IF NOT EXISTS webhook_prev_key_expires_at TIMESTAMPTZ;

ALTER TABLE organizations DROP CONSTRAINT IF EXISTS chk_webhook_key_versions;
ALTER TABLE organizations ADD CONSTRAINT chk_webhook_key_versions CHECK (
    webhook_key_version >= 1
    AND (
        (webhook_prev_key_version IS NULL AND webhook_prev_key_expires_at IS NULL)
        OR (
            webhook_prev_key_version IS NOT NULL
            AND webhook_prev_key_expires_at IS NOT NULL
            AND webhook_prev_key_version < webhook_key_version
        )
    )
);

-- A hash can never verify an HMAC; the column was misleading and is replaced by the above.
ALTER TABLE organizations DROP COLUMN IF EXISTS webhook_secret_hash;

-- Operator-only rotation. SECURITY INVOKER: the app role has no UPDATE on organizations, so
-- even if EXECUTE leaked it could not rotate. EXECUTE is also revoked from PUBLIC.
CREATE OR REPLACE FUNCTION rotate_webhook_key(org UUID, grace INTERVAL DEFAULT INTERVAL '24 hours')
RETURNS INT
LANGUAGE plpgsql
SECURITY INVOKER
AS $$
DECLARE
    new_version INT;
BEGIN
    IF grace < INTERVAL '0' OR grace > INTERVAL '30 days' THEN
        RAISE EXCEPTION 'grace must be between 0 and 30 days, got %', grace;
    END IF;
    UPDATE organizations
       SET webhook_prev_key_version = webhook_key_version,
           webhook_prev_key_expires_at = now() + grace,
           webhook_key_version = webhook_key_version + 1
     WHERE id = org
    RETURNING webhook_key_version INTO new_version;
    IF new_version IS NULL THEN
        RAISE EXCEPTION 'organization % not found', org;
    END IF;
    RETURN new_version;
END;
$$;

REVOKE ALL ON FUNCTION rotate_webhook_key(UUID, INTERVAL) FROM PUBLIC;

-- Supabase grants EXECUTE on new `public` functions to the PostgREST roles by default
-- privileges, which REVOKE ... FROM PUBLIC does not undo (same reasoning as 002 step 4).
DO $$
DECLARE
    api_role TEXT;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'aegis_app']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format(
                'REVOKE ALL ON FUNCTION rotate_webhook_key(UUID, INTERVAL) FROM %I', api_role
            );
        END IF;
    END LOOP;
END $$;
