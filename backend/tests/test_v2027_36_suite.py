import pytest
from fastapi.testclient import TestClient

from app.core.tenant_context import get_current_tenant, sanitize_tenant_code, set_current_tenant
from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_attack_paths_blast_radius_and_choke_points(client):
    res = client.get("/api/v1/attack-paths/analyze")
    assert res.status_code == 200
    d = res.json()
    assert d["total_paths"] >= 6
    assert d["max_blast_radius_assets"] >= 2
    assert len(d["top_choke_points"]) >= 3
    assert all(len(p["hops"]) == 3 for p in d["paths"])

    # Queue choke point remediation into 4-Eyes approval queue
    choke = d["top_choke_points"][0]
    qres = client.post(
        f"/api/v1/attack-paths/choke-points/{choke['choke_id']}/remediate",
        json={
            "label": choke["label"],
            "target": choke["target"],
            "recommendation": choke["recommendation"],
            "risk_tier": "High",
        },
    )
    assert qres.status_code == 200
    assert qres.json()["status"] == "queued_for_dual_control"


def test_dual_control_4_eyes_maker_checker_enforcement(client):
    # Create request as demo admin
    create = client.post(
        "/api/v1/approvals/",
        json={
            "action_type": "isolate_tier0_host",
            "title": "Test 4-Eyes Enforcement",
            "target_resource": "TEST-TIER0-01",
            "justification": "Automated unit test verifying anti-self-approval.",
            "risk_tier": "Critical",
        },
    )
    assert create.status_code == 200
    req = create.json()
    code = req["request_code"]
    maker = req["requested_by"]

    # Self-approval MUST be blocked (HTTP 403)
    self_dec = client.post(
        f"/api/v1/approvals/{code}/decide",
        json={"decision": "approve", "notes": "self", "reviewer_username": maker, "reviewer_role": "admin"},
    )
    assert self_dec.status_code == 403

    # Distinct checker MUST succeed
    other_dec = client.post(
        f"/api/v1/approvals/{code}/decide",
        json={"decision": "approve", "notes": "peer approved", "reviewer_username": "ciso_lead", "reviewer_role": "ciso_grc"},
    )
    assert other_dec.status_code == 200
    assert other_dec.json()["status"] == "approved"

    # Execute approved request
    exec_res = client.post(f"/api/v1/approvals/{code}/execute")
    assert exec_res.status_code == 200
    assert exec_res.json()["status"] == "executed"


def test_ed25519_signed_evidence_pack_and_tamper_detection(client):
    signed = client.get("/api/v1/readiness/evidence-pack/signed")
    assert signed.status_code == 200
    env = signed.json()
    assert env["algorithm"] == "Ed25519"
    assert env["key_fingerprint"].startswith("ED25519:")

    ok = client.post("/api/v1/readiness/evidence-pack/verify", json=env)
    assert ok.status_code == 200
    assert ok.json()["valid"] is True

    # Simulate browser JSON.parse -> JSON.stringify normalizing 90.0 -> 90 (RFC 8785 cross-language compatibility)
    def _js_roundtrip(obj):
        if isinstance(obj, float) and obj.is_integer():
            return int(obj)
        if isinstance(obj, dict):
            return {k: _js_roundtrip(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [_js_roundtrip(v) for v in obj]
        return obj

    js_env = _js_roundtrip(env)
    ok_js = client.post("/api/v1/readiness/evidence-pack/verify", json=js_env)
    assert ok_js.status_code == 200
    assert ok_js.json()["valid"] is True

    # Tamper a single value -> MUST fail verification
    tampered = dict(env)
    tampered["payload"] = dict(env["payload"], grc_controls_total=999)
    bad = client.post("/api/v1/readiness/evidence-pack/verify", json=tampered)
    assert bad.status_code == 200
    assert bad.json()["valid"] is False


def test_tenant_context_sanitization():
    assert sanitize_tenant_code("org-fin-01") == "ORG-FIN-01"
    assert sanitize_tenant_code("bad; DROP TABLE users") is None
    assert set_current_tenant("ORG-DEF-12") == "ORG-DEF-12"
    assert get_current_tenant() == "ORG-DEF-12"
    set_current_tenant(None)
    assert get_current_tenant() is None
