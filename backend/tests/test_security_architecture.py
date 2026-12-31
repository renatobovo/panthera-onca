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


def test_fastapi_csp_and_permissions_headers(client):
    res = client.get("/health")
    assert res.status_code == 200
    csp = res.headers.get("Content-Security-Policy", "")
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "wasm-unsafe-eval" in csp
    assert "camera=(self)" in res.headers.get("Permissions-Policy", "")


def test_oversized_payload_rejected_with_413(client):
    res = client.post(
        "/api/v1/ingest/telemetry",
        content=b"{}",
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(12 * 1024 * 1024),
        },
    )
    assert res.status_code == 413


def test_jwt_jti_revocation_on_logout(client):
    hdr = _hdr("logout_tester", UserRole.CISO)
    # Token works before logout
    pre = client.get("/api/v1/auth/me", headers=hdr)
    assert pre.status_code == 200

    # Logout revokes jti server-side
    out = client.post("/api/v1/auth/logout", headers=hdr)
    assert out.status_code == 200
    assert out.json()["token_revoked"] is True

    # Token is now rejected!
    from app.core.security import decode_token
    raw_token = hdr["Authorization"].split(" ", 1)[1]
    assert decode_token(raw_token) is None


def test_architecture_posture_and_retention_rbac(client):
    res = client.get("/api/v1/system/architecture-posture")
    assert res.status_code == 200
    data = res.json()
    assert data["index_counts"]["ocsf_security_events"] >= 4
    assert data["index_counts"]["audit_logs"] >= 4
    assert len(data["scaling_tiers"]) == 3
    assert len(data["security_controls"]) >= 8

    prev = client.post("/api/v1/system/retention/preview?older_than_days=90")
    assert prev.status_code == 200
    assert prev.json()["audit_logs_protected"] is True

    aud_hdr = _hdr("aud_ro", UserRole.GRC_AUDITOR)
    deny = client.post("/api/v1/system/retention/prune", headers=aud_hdr, json={"older_than_days": 90, "confirm": True})
    assert deny.status_code == 403
