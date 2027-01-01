"""Tests for v2027.44 Enterprise IAM Lifecycle, Granular RBAC, SCIM 2.0, Cache, CDN Avatar & Analytics."""

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as tc:
        yield tc


def test_effective_profile_cache_and_granular_overrides_deny_wins(client):
    users = client.get("/api/v1/admin/users").json()
    target = next(u for u in users if u["username"] == "blue_team_lead")
    uid = target["id"]

    # Invalidate first so we deterministically verify miss -> hit -> invalidate
    assert client.post(f"/api/v1/iam/cache/invalidate?user_id={uid}").status_code == 200
    r1 = client.get(f"/api/v1/iam/profiles/{uid}/effective")
    assert r1.status_code == 200
    assert r1.json()["cache_status"] == "miss"

    r2 = client.get(f"/api/v1/iam/profiles/{uid}/effective")
    assert r2.status_code == 200
    assert r2.json()["cache_status"] == "hit"

    # Add allow override then explicit deny override -> deny must win & auto-invalidate cache
    ov_allow = client.post(f"/api/v1/iam/profiles/{uid}/overrides", json={
        "permission_key": "reports:export_classified",
        "resource_scope": "*",
        "effect": "allow",
        "reason": "Temporary incident briefing",
    })
    assert ov_allow.status_code == 201
    assert "reports:export_classified" in ov_allow.json()["effective"]["effective_permissions"]

    ov_deny = client.post(f"/api/v1/iam/profiles/{uid}/overrides", json={
        "permission_key": "reports:export_classified",
        "resource_scope": "*",
        "effect": "deny",
        "reason": "SoD freeze",
    })
    assert ov_deny.status_code == 201
    assert "reports:export_classified" not in ov_deny.json()["effective"]["effective_permissions"]

    # Cleanup
    assert client.delete(f"/api/v1/iam/overrides/{ov_allow.json()['id']}").status_code == 200
    assert client.delete(f"/api/v1/iam/overrides/{ov_deny.json()['id']}").status_code == 200


def test_progressive_signup_reversible_suspend_and_scim_lifecycle(client):
    # 1. Low-friction progressive signup
    s = client.post("/api/v1/iam/progressive-signup", json={
        "email": "novo.operador@example.com",
        "full_name": "Novo Operador Demo",
        "password": "StrongPassword!2027",
    })
    assert s.status_code == 201
    uid = s.json()["id"]
    assert s.json()["completion"]["completion_pct"] < 100

    # 2. Reversible suspend & restore
    susp = client.post(f"/api/v1/iam/profiles/{uid}/status", json={"status": "suspended", "reason": "Investigação preventiva"})
    assert susp.status_code == 200
    assert susp.json()["account_status"] == "suspended"
    assert susp.json()["is_active"] is False

    # Suspended user cannot log in
    bad_login = client.post("/api/v1/auth/login", json={"username_or_email": "novo.operador@example.com", "password": "StrongPassword!2027"})
    assert bad_login.status_code == 403

    rest = client.post(f"/api/v1/iam/profiles/{uid}/status", json={"status": "active", "reason": "Liberado"})
    assert rest.status_code == 200
    assert rest.json()["is_active"] is True

    # 3. Require password change flag surfaced at login
    assert client.post(f"/api/v1/iam/profiles/{uid}/require-password-change?required=true").status_code == 200
    ok_login = client.post("/api/v1/auth/login", json={"username_or_email": "novo.operador@example.com", "password": "StrongPassword!2027"})
    assert ok_login.status_code == 200
    assert ok_login.json()["must_change_password"] is True

    # 4. Change password clears flag and rotates sessions
    tok = ok_login.json()["access_token"]
    chg = client.post("/api/v1/auth/change-password", headers={"Authorization": f"Bearer {tok}"}, json={
        "current_password": "StrongPassword!2027",
        "new_password": "EvenStronger!2027#",
    })
    assert chg.status_code == 200
    assert chg.json()["must_change_password"] is False

    # 5. SCIM 2.0 ServiceProviderConfig + Provision + Deprovision
    cfg = client.get("/api/v1/iam/scim/v2/ServiceProviderConfig")
    assert cfg.status_code == 200
    assert cfg.json()["patch"]["supported"] is True

    scim_create = client.post("/api/v1/iam/scim/v2/Users", json={
        "userName": "scim_demo_user",
        "displayName": "SCIM Provisioned Analyst",
        "emails": [{"value": "scim.demo@example.com", "primary": True}],
        "roles": [{"value": "blue_team_soc"}],
        "active": True,
    })
    assert scim_create.status_code == 201
    scim_id = scim_create.json()["id"]
    scim_patch = client.patch(f"/api/v1/iam/scim/v2/Users/{scim_id}", json={"active": False})
    assert scim_patch.status_code == 200
    assert scim_patch.json()["active"] is False


def test_avatar_presign_async_jobs_and_segment_analytics(client):
    users = client.get("/api/v1/admin/users").json()
    uid = users[0]["id"]

    # Reject unsupported MIME
    bad_mime = client.post(f"/api/v1/iam/profiles/{uid}/avatar/presign", json={"content_type": "application/x-msdownload", "size_bytes": 1000})
    assert bad_mime.status_code == 400

    # Valid presign returns upload_url + cdn_url (metadata only)
    presign = client.post(f"/api/v1/iam/profiles/{uid}/avatar/presign", json={"content_type": "image/webp", "size_bytes": 48000})
    assert presign.status_code == 200
    body = presign.json()
    assert body["cdn_url"].startswith("https://")
    commit = client.post(f"/api/v1/iam/profiles/{uid}/avatar/commit", json={
        "object_key": body["object_key"],
        "cdn_url": body["cdn_url"],
        "content_type": "image/webp",
    })
    assert commit.status_code == 200
    assert commit.json()["avatar_url"] == body["cdn_url"]

    # Async worker jobs (inline mode for deterministic assertion)
    j = client.post("/api/v1/iam/jobs", json={"job_type": "permission_reindex", "target_ref": "global", "run_inline": True})
    assert j.status_code == 202
    assert j.json()["status"] == "completed"

    # Segment analytics & cache status
    an = client.get("/api/v1/iam/analytics/segments")
    assert an.status_code == 200
    data = an.json()
    assert data["total_users"] >= 7
    assert len(data["segments"]) >= 5
    assert "cache" in data
    assert "global_stickiness_pct" in data
