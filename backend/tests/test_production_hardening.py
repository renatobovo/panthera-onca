from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.redis_store import DistributedStateStore
from app.main import app

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_distributed_state_store_memory_fallback_and_rate_limit():
    store = DistributedStateStore()
    store.configure("redis://127.0.0.1:6399/0")  # Unreachable -> graceful memory fallback
    assert store.backend_mode == "memory_single_worker"

    # jti revocation works seamlessly
    assert store.is_jti_revoked("jti-test-1") is False
    store.revoke_jti("jti-test-1", ttl_seconds=120)
    assert store.is_jti_revoked("jti-test-1") is True
    assert store.revoked_jti_count() >= 1

    # Rate limit enforces ceiling cleanly
    ok1, c1 = store.check_rate_limit("198.51.100.1", limit_per_minute=2)
    ok2, c2 = store.check_rate_limit("198.51.100.1", limit_per_minute=2)
    ok3, _ = store.check_rate_limit("198.51.100.1", limit_per_minute=2)
    assert ok1 is True and c1 == 1
    assert ok2 is True and c2 == 2
    assert ok3 is False


def test_production_readiness_issues_and_health_contract(client):
    s = Settings(ENVIRONMENT="production", ALLOW_DEMO_MODE=True, DATABASE_URL="sqlite:///./x.db", SECRET_KEY="short")
    issues = s.production_readiness_issues()
    assert len(issues) >= 4
    assert any("SECRET_KEY" in i for i in issues)
    assert any("ALLOW_DEMO_MODE" in i for i in issues)
    assert any("SQLite" in i for i in issues)

    health = client.get("/health")
    assert health.status_code == 200
    data = health.json()
    assert data["air_gapped_frontend"] is True
    assert data["state_backend"] in ("memory_single_worker", "redis_distributed")
    assert isinstance(data["production_readiness_issues_count"], int)


def test_postgres_rls_migration_script_completeness():
    sql = (ROOT / "infra" / "postgres" / "rls_multi_tenant.sql").read_text(encoding="utf-8")
    for required in (
        "ENABLE ROW LEVEL SECURITY",
        "FORCE ROW LEVEL SECURITY",
        "panthera_current_org_code",
        "panthera_is_global_admin",
        "trg_audit_logs_immutable",
        "organizations",
        "grc_controls",
        "grc_risks",
        "ctem_assets",
        "ingestion_records",
        "devsecops_pipeline_runs",
        "operation_profiles",
    ):
        assert required in sql, f"Missing '{required}' in rls_multi_tenant.sql"
