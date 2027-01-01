import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.validators import sanitize_csv_cell
from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_csv_formula_injection_neutralized(client):
    assert sanitize_csv_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"
    assert sanitize_csv_cell("+1+1") == "'+1+1"
    assert sanitize_csv_cell("@cmd") == "'@cmd"
    assert sanitize_csv_cell("safe value") == "safe value"

    client.post(
        "/api/v1/grc/controls",
        json={
            "framework": "NIST CSF 2.0",
            "category": "Test",
            "control_id": "CSV-INJ-01",
            "title": "=HYPERLINK(\"http://evil.example\")",
            "description": "CSV injection test",
            "status": "partial",
            "compliance_score": 50.0,
        },
    )
    csv_out = client.get("/api/v1/grc/export?format=csv").text
    assert "'=HYPERLINK" in csv_out
    client.delete("/api/v1/grc/controls/CSV-INJ-01")


def test_url_scheme_validation_blocks_unsafe_protocols(client):
    bad_conn = client.post(
        "/api/v1/connectors/",
        json={
            "connector_key": "bad_js_conn",
            "name": "Bad Conn",
            "endpoint_url": "javascript:alert(1)",
        },
    )
    assert bad_conn.status_code == 400

    bad_itsm = client.post(
        "/api/v1/itsm/integrations",
        json={
            "integration_key": "bad_file_itsm",
            "provider": "ServiceNow",
            "name": "Bad ITSM",
            "instance_url": "file:///etc/passwd",
        },
    )
    assert bad_itsm.status_code == 400


def test_itsm_webhook_hmac_signature_enforcement(client, monkeypatch):
    secret = "test-webhook-secret-32-chars-minimum"
    monkeypatch.setattr(settings, "ITSM_WEBHOOK_SECRET", secret)

    body = json.dumps({"ticket_key": "SN-001042", "status": "In Progress", "provider": "ServiceNow"})

    # Missing signature/secret -> 401
    unauth = client.post("/api/v1/itsm/webhook", content=body, headers={"Content-Type": "application/json"})
    assert unauth.status_code == 401

    # Wrong signature -> 401
    wrong = client.post(
        "/api/v1/itsm/webhook",
        content=body,
        headers={"Content-Type": "application/json", "X-Panthera-Signature": "sha256=deadbeef"},
    )
    assert wrong.status_code == 401

    # Valid HMAC-SHA256 signature -> 200
    good_sig = hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()
    ok = client.post(
        "/api/v1/itsm/webhook",
        content=body,
        headers={"Content-Type": "application/json", "X-Panthera-Signature": f"sha256={good_sig}"},
    )
    assert ok.status_code == 200
    assert ok.json()["success"] is True

    # Valid shared secret header -> 200
    ok_secret = client.post(
        "/api/v1/itsm/webhook",
        content=body,
        headers={"Content-Type": "application/json", "X-Webhook-Secret": secret},
    )
    assert ok_secret.status_code == 200


def test_api_security_and_cache_headers(client):
    res = client.get("/api/v1/dashboard/summary")
    assert res.status_code == 200
    assert res.headers.get("Strict-Transport-Security")
    assert "no-store" in (res.headers.get("Cache-Control") or "")
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
