-- =============================================================================
-- Panthera onca — Enterprise PostgreSQL 16+ Multi-Tenant RLS & Immutability
-- Idempotent migration script for Tier 2/3 Commercial / Sovereign deployments.
--
-- Usage:
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f infra/postgres/rls_multi_tenant.sql
--
-- Runtime session variables set per request/transaction by the API gateway:
--   SELECT set_config('app.current_org_code', 'ORG-FIN-01', true);
--   SELECT set_config('app.is_global_admin', 'false', true);
-- =============================================================================

BEGIN;

-- 1. Safe tenant context helpers (never fail when unset — default deny)
CREATE OR REPLACE FUNCTION panthera_current_org_code()
RETURNS TEXT LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.current_org_code', true), '');
$$;

CREATE OR REPLACE FUNCTION panthera_is_global_admin()
RETURNS BOOLEAN LANGUAGE sql STABLE AS $$
  SELECT COALESCE(current_setting('app.is_global_admin', true), 'false') = 'true';
$$;

-- 2. Additive org_code columns for strict tenant isolation (safe if re-run)
ALTER TABLE IF EXISTS grc_controls            ADD COLUMN IF NOT EXISTS org_code VARCHAR(40) DEFAULT 'GLOBAL';
ALTER TABLE IF EXISTS grc_risks               ADD COLUMN IF NOT EXISTS org_code VARCHAR(40) DEFAULT 'GLOBAL';
ALTER TABLE IF EXISTS ctem_assets             ADD COLUMN IF NOT EXISTS org_code VARCHAR(40) DEFAULT 'GLOBAL';
ALTER TABLE IF EXISTS ingestion_records       ADD COLUMN IF NOT EXISTS org_code VARCHAR(40) DEFAULT 'GLOBAL';
ALTER TABLE IF EXISTS devsecops_pipeline_runs ADD COLUMN IF NOT EXISTS org_code VARCHAR(40) DEFAULT 'GLOBAL';
ALTER TABLE IF EXISTS operation_profiles      ADD COLUMN IF NOT EXISTS org_code VARCHAR(40) DEFAULT 'GLOBAL';

CREATE INDEX IF NOT EXISTS ix_grc_controls_org      ON grc_controls (org_code);
CREATE INDEX IF NOT EXISTS ix_grc_risks_org         ON grc_risks (org_code);
CREATE INDEX IF NOT EXISTS ix_ctem_assets_org       ON ctem_assets (org_code);
CREATE INDEX IF NOT EXISTS ix_ingest_org            ON ingestion_records (org_code);
CREATE INDEX IF NOT EXISTS ix_dso_org               ON devsecops_pipeline_runs (org_code);
CREATE INDEX IF NOT EXISTS ix_op_profiles_org       ON operation_profiles (org_code);

-- 3. Strict Row-Level Security policies (DEFAULT DENY unless matching org_code or global admin)
DO $$
DECLARE
  tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'organizations',
    'grc_controls',
    'grc_risks',
    'ctem_assets',
    'ingestion_records',
    'devsecops_pipeline_runs',
    'operation_profiles'
  ]
  LOOP
    IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = tbl) THEN
      EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', tbl);
      EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', tbl);
      EXECUTE format('DROP POLICY IF EXISTS panthera_tenant_isolation ON %I;', tbl);
      EXECUTE format(
        'CREATE POLICY panthera_tenant_isolation ON %I '
        'USING (panthera_is_global_admin() OR org_code = panthera_current_org_code()) '
        'WITH CHECK (panthera_is_global_admin() OR org_code = panthera_current_org_code());',
        tbl
      );
    END IF;
  END LOOP;
END $$;

-- 4. Database-engine enforced append-only immutability on audit_logs (tamper resistance)
CREATE OR REPLACE FUNCTION panthera_prevent_audit_mutation()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Panthera onca security policy: audit_logs is strictly append-only (% blocked).', TG_OP;
END;
$$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'audit_logs') THEN
    DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
    CREATE TRIGGER trg_audit_logs_immutable
      BEFORE UPDATE OR DELETE ON audit_logs
      FOR EACH ROW EXECUTE FUNCTION panthera_prevent_audit_mutation();
  END IF;
END $$;

COMMIT;
