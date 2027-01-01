import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client

def test_csma_architecture_summary(client):
    res = client.get("/api/v1/csma/architecture-summary")
    assert res.status_code == 200
    data = res.json()
    assert "Cybersecurity Mesh Architecture" in data["architecture"]
    assert len(data["layers"]) == 4

def test_csma_identity_fabric(client):
    res = client.get("/api/v1/csma/identity-fabric")
    assert res.status_code == 200
    nodes = res.json()
    assert len(nodes) > 0
    assert any(n["principal_type"] == "AI Agent" for n in nodes)

def test_csma_telemetry_ocsf(client):
    res = client.get("/api/v1/csma/telemetry-ocsf")
    assert res.status_code == 200
    events = res.json()
    assert len(events) > 0
    assert "OCSF" in events[0]["normalized_json"]

def test_csma_policy_as_code_and_compiler(client):
    res = client.get("/api/v1/csma/policy-as-code")
    assert res.status_code == 200
    rules = res.json()
    assert len(rules) > 0

    compile_res = client.post(
        "/api/v1/csma/policy-as-code/compile",
        json={
            "policy_name": "Test Zero Trust Ingress",
            "rego_code": "package test\ndefault allow = false\nallow if input.valid == true"
        }
    )
    assert compile_res.status_code == 200
    compile_data = compile_res.json()
    assert "target_enforcement_translations" in compile_data

def test_csma_caep_risk_signal_dispatch(client):
    res = client.post(
        "/api/v1/csma/caep/dispatch-signal",
        json={
            "principal_id": "IDN-HUMAN-ANA",
            "risk_reason": "Device trust score dropped below 50 due to missing security patch"
        }
    )
    assert res.status_code == 200
    data = res.json()
    assert "session-revoked" in data["event_type"]
    assert data["enforcement_latency_ms"] < 500
