-- 006: keep what each watchlist was compiled from, so it can be re-checked unattended
-- (ADR-015). Idempotent, like every migration here.
--
-- The parsed SBOM, framework variant and evidence attestations sit next to the latest
-- dossier. Rows written before this migration have no source and are never re-checked;
-- the next upload fills it in. `inputs_revision` counts uploads: a re-check updates the row
-- only if the revision it read is still current.

ALTER TABLE compliance_watchlists
    ADD COLUMN IF NOT EXISTS fedramp_class TEXT
        CHECK (fedramp_class IS NULL OR fedramp_class IN ('b', 'c', 'd')),
    ADD COLUMN IF NOT EXISTS sbom_document JSONB
        CHECK (sbom_document IS NULL OR jsonb_typeof(sbom_document) = 'object'),
    ADD COLUMN IF NOT EXISTS evidence JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(evidence) = 'object'),
    ADD COLUMN IF NOT EXISTS inputs_revision BIGINT NOT NULL DEFAULT 0
        CHECK (inputs_revision >= 0);

CREATE INDEX IF NOT EXISTS idx_compliance_watchlists_due
    ON compliance_watchlists (organization_id, generated_at)
    WHERE sbom_document IS NOT NULL;

-- Which path produced each logged dossier: a tenant upload or an unattended re-check.
-- Existing rows were all uploads. The log stays append-only (migration 005 triggers).
ALTER TABLE compliance_dossier_log
    ADD COLUMN IF NOT EXISTS origin TEXT NOT NULL DEFAULT 'upload'
        CHECK (origin IN ('upload', 'refresh'));
