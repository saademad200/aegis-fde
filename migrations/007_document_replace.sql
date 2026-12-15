-- 007: let the app role replace a document's chunks when the source file changes.
--
-- Ingest upserts `documents` by (organization_id, external_ref) and swaps that document's
-- chunks in one tenant transaction. FORCE ROW LEVEL SECURITY still scopes every UPDATE and
-- DELETE to the tenant named by app.current_org_id, and the existing USING / WITH CHECK
-- policies apply unchanged. UPDATE is limited to the columns ingest rewrites; the audit
-- ledger stays append-only (no grant here touches it). Idempotent: safe to re-run.

GRANT UPDATE (title, sha256_digest, metadata) ON documents TO aegis_app;
GRANT DELETE ON document_chunks TO aegis_app;
