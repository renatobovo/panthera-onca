"""Tests for Production Operations: Encrypted Credential Vault, Live Adapters & Go-Live Readiness (v2027.57)."""

import pytest
from fastapi.testclient import TestClient

from app.core.database import SessionLocal
from app.main import app
from app.models.connectors import SecurityConnector
from app.models.prod_ops import IntegrationCredential


@pytest.fixture
def client():
    with TestClient(app) as tc:
        yield tc


def test_credential_vault_encrypt_rotate_revoke_zero_plaintext(client):
    secret_v1 = "super-secret-prod-token-987654"
    secret_v2 = "rotated-secret-prod-token-112233"

    # Create encrypted credential bound to wazuh
    c_res = client.post(
        "/api/v1/prod-ops/credentials",
        json={
            "credential_key": "wazuh_prod_test",
            "label": "Wazuh Prod API",
            "provider_key": "wazuh",
            "auth_scheme": "bearer",
            "secret": secret_v1,
            "bound_connector_key": "wazuh",
            "rotation_days": 60,
        },
    )
    assert c_res.status_code == 201, c_res.text
    created = c_res.json()
    assert secret_v1 not in c_res.text
    assert created["masked_preview"] == "••••7654"
    assert created["status"] == "active"

    # Confirm DB stores Fernet ciphertext, NOT plaintext
    db = SessionLocal()
    try:
        row = db.query(IntegrationCredential).filter(IntegrationCredential.credential_key == "wazuh_prod_test").first()
        assert row is not None
        assert secret_v1 not in row.encrypted_secret_blob
        assert row.encrypted_secret_blob.startswith("gAAAAA")
        conn = db.query(SecurityConnector).filter(SecurityConnector.connector_key == "wazuh").first()
        assert conn.api_key_masked.startswith("vault:wazuh_prod_test")
    finally:
        db.close()

    # Rotate credential
    r_res = client.post(
        "/api/v1/prod-ops/credentials/wazuh_prod_test/rotate",
        json={"new_secret": secret_v2},
    )
    assert r_res.status_code == 200, r_res.text
    assert secret_v2 not in r_res.text
    assert r_res.json()["masked_preview"] == "••••2233"
    assert r_res.json()["secret_fingerprint"] != created["secret_fingerprint"]

    # Revoke wipes secret blob
    rv_res = client.post("/api/v1/prod-ops/credentials/wazuh_prod_test/revoke")
    assert rv_res.status_code == 200, rv_res.text
    assert rv_res.json()["status"] == "revoked"
    assert rv_res.json()["masked_preview"] == "REVOKED"


def test_webhook_hmac_and_ssrf_guard(client):
    # Create HMAC webhook secret
    client.post(
        "/api/v1/prod-ops/credentials",
        json={
            "credential_key": "wh_hmac_test",
            "label": "SOC Webhook HMAC",
            "provider_key": "slack",
            "auth_scheme": "webhook_hmac",
            "secret": "my-hmac-signing-key-2027",
        },
    )
    w_res = client.post(
        "/api/v1/prod-ops/webhook/send",
        json={
            "provider_format": "slack",
            "target_url": "https://hooks.slack.com/services/T00/B00/XXXX",
            "title": "High Severity Alert",
            "message": "CAEP revocation executed",
            "severity": "Critical",
            "credential_key": "wh_hmac_test",
            "dry_run": True,
        },
    )
    assert w_res.status_code == 200, w_res.text
    body = w_res.json()
    assert body["success"] is True
    assert body["delivery_mode"] == "dry_run"
    assert body["hmac_signature_prefix"].startswith("sha256=")
    assert "curl -X POST" in body["curl_command"]

    # Cloud metadata endpoint MUST be blocked by SSRF guard
    ssrf_res = client.post(
        "/api/v1/prod-ops/webhook/send",
        json={
            "provider_format": "hmac_webhook",
            "target_url": "http://169.254.169.254/latest/meta-data/",
            "title": "Probe",
            "message": "Should block",
            "dry_run": True,
        },
    )
    assert ssrf_res.status_code == 200
    assert ssrf_res.json()["delivery_mode"] == "blocked_ssrf"
    assert ssrf_res.json()["success"] is False


def test_itsm_jira_and_servicenow_dry_run_payloads(client):
    j_res = client.post(
        "/api/v1/prod-ops/itsm/sync-ticket",
        json={
            "provider": "jira",
            "instance_url": "https://corp.atlassian.net",
            "project_key": "SEC",
            "summary": "Patch CVE-2024-3400",
            "priority": "Critical",
            "dry_run": True,
        },
    )
    assert j_res.status_code == 200, j_res.text
    jb = j_res.json()
    assert jb["itsm_endpoint"] == "https://corp.atlassian.net/rest/api/3/issue"
    assert jb["itsm_payload"]["fields"]["project"]["key"] == "SEC"

    sn_res = client.post(
        "/api/v1/prod-ops/itsm/sync-ticket",
        json={
            "provider": "servicenow",
            "instance_url": "https://corp.service-now.com",
            "project_key": "SecOps",
            "summary": "Isolate Compromised Host",
            "priority": "Critical",
            "dry_run": True,
        },
    )
    assert sn_res.status_code == 200, sn_res.text
    snb = sn_res.json()
    assert snb["itsm_endpoint"] == "https://corp.service-now.com/api/now/table/incident"
    assert snb["itsm_payload"]["urgency"] == "1"


def test_readiness_deliveries_and_auth_guard(client):
    r = client.get("/api/v1/prod-ops/readiness")
    assert r.status_code == 200
    assert len(r.json()["checks"]) == 7

    d = client.get("/api/v1/prod-ops/deliveries")
    assert d.status_code == 200
    assert len(d.json()["deliveries"]) >= 3

    bad = {"Authorization": "Bearer invalid"}
    assert client.get("/api/v1/prod-ops/credentials", headers=bad).status_code == 401
    assert client.get("/api/v1/prod-ops/readiness", headers=bad).status_code == 401
