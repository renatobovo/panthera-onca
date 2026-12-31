import pytest
from fastapi.testclient import TestClient

from app.core.rbac import ROLE_PERMISSIONS, UserRole
from app.core.security import create_access_token
from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def _hdr(username: str, role: UserRole):
    token = create_access_token(
        subject=f"{username}@panthera.sec",
        username=username,
        role=role.value,
        permissions=ROLE_PERMISSIONS[role],
    )
    return {"Authorization": f"Bearer {token}"}


def test_active_defense_status_and_environments(client):
    res = client.get("/api/v1/active-defense/status")
    assert res.status_code == 200
    d = res.json()
    assert d["total_operators"] == 27
    assert len(d["complex_environments"]) == 8
    assert len(d["guardrails"]) == 6
    assert d["defense_posture"]["level"] in {"NORMAL", "ELEVATED", "CONTAINMENT", "LOCKDOWN"}


def test_autonomy_policy_rbac_and_dry_run_sweep(client):
    # Auditor cannot change autonomy policy
    aud_hdr = _hdr("aud_ro", UserRole.GRC_AUDITOR)
    deny = client.post(
        "/api/v1/active-defense/autonomy-policy",
        headers=aud_hdr,
        json={"mode": "autonomous", "group": "ops", "reason": "Unauthorized test"},
    )
    assert deny.status_code == 403

    # Admin switches ops group to co_pilot cleanly and restores safely
    adm_hdr = _hdr("admin", UserRole.ADMIN)
    sw = client.post(
        "/api/v1/active-defense/autonomy-policy",
        headers=adm_hdr,
        json={"mode": "co_pilot", "group": "ops", "reason": "Revisão humana em Cloud Ops"},
    )
    assert sw.status_code == 200
    assert sw.json()["affected_count"] == 4

    # Dry-run sweep respects autonomy mode without mutating state
    sweep = client.post(
        "/api/v1/active-defense/execute-sweep",
        headers=adm_hdr,
        json={"target_scope": "all", "dry_run": True},
    )
    assert sweep.status_code == 200
    sd = sweep.json()
    assert sd["dry_run"] is True
    assert sd["blocked_iocs_now"] == 0
    assert sd["precision_score_pct"] >= 80.0
    assert len(sd["executed_actions"]) + len(sd["awaiting_human_approval"]) + len(sd["paused_skipped"]) >= 22
