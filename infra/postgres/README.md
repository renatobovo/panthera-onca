# PostgreSQL 16+ Enterprise Hardening (Multi-Tenant RLS & Append-Only Audit)

This directory contains the idempotent database-level hardening script for **Tier 2 / Tier 3** deployments using `docker-compose.enterprise.yml` or managed PostgreSQL / RDS / Cloud SQL.

## What `rls_multi_tenant.sql` enforces
1. **Strict Row-Level Security (`FORCE ROW LEVEL SECURITY`)** on:
   - `organizations`
   - `grc_controls`
   - `grc_risks`
   - `ctem_assets`
   - `ingestion_records`
   - `devsecops_pipeline_runs`
   - `operation_profiles`
2. **Default-Deny Tenant Policy** via `app.current_org_code` (with explicit global admin override `app.is_global_admin = 'true'`).
3. **Engine-level Append-Only Audit Log Trigger** blocking `UPDATE` and `DELETE` on `audit_logs` even against compromised application credentials.

## Apply
```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f infra/postgres/rls_multi_tenant.sql
```

## Verify
```sql
SELECT tablename, rowsecurity FROM pg_tables
WHERE schemaname = 'public'
  AND tablename IN ('organizations','grc_controls','grc_risks','ctem_assets','ingestion_records','devsecops_pipeline_runs','operation_profiles');

-- Confirm append-only trigger exists
SELECT tgname FROM pg_trigger WHERE tgname = 'trg_audit_logs_immutable';
```
