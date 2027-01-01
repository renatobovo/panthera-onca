import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client

def test_list_pentest_findings(client):
    response = client.get("/api/v1/offensive/pentest-findings")
    assert response.status_code == 200
    findings = response.json()
    assert len(findings) > 0

def test_retest_pentest_finding(client):
    response = client.post(
        "/api/v1/offensive/pentest-findings/PT-2027-001/retest",
        json={"retesting_status": "Retested & Verified", "fix_notes": "Patched in release 2.4.1"}
    )
    assert response.status_code == 200
    data = response.json()
    assert data["retesting_status"] == "Retested & Verified"

def test_adversary_emulation_and_mitre(client):
    emul_res = client.get("/api/v1/offensive/adversary-emulation")
    assert emul_res.status_code == 200
    assert len(emul_res.json()) > 0

    mitre_res = client.get("/api/v1/offensive/mitre-matrix-summary")
    assert mitre_res.status_code == 200
    data = mitre_res.json()
    assert "mitre_version" in data
    assert data["overall_detection_coverage_pct"] > 80.0

def test_exposure_vulnerabilities_and_sync(client):
    vulns_res = client.get("/api/v1/offensive/exposure-vulnerabilities")
    assert vulns_res.status_code == 200
    vulns = vulns_res.json()
    assert len(vulns) > 0
    assert any(v["is_in_cisa_kev"] for v in vulns)

    sync_res = client.post("/api/v1/offensive/exposure/sync-cisa-epss-feed")
    assert sync_res.status_code == 200
    assert sync_res.json()["sync_status"] == "Success"

def test_threat_models_and_stride(client):
    tm_res = client.get("/api/v1/offensive/threat-models")
    assert tm_res.status_code == 200
    threat_models = tm_res.json()
    assert len(threat_models) > 0
    assert "STRIDE" in threat_models[0]["framework"]

def test_offensive_tools_and_execution(client):
    tools_res = client.get("/api/v1/offensive/tools/supported")
    assert tools_res.status_code == 200
    tools = tools_res.json()
    assert len(tools) >= 7

    # Execute Nmap scan
    scan_res = client.post(
        "/api/v1/offensive/tools/execute-scan",
        json={"tool_name": "Nmap", "target": "10.200.0.1"}
    )
    assert scan_res.status_code == 200
    data = scan_res.json()
    assert data["success"] is True
    assert "Nmap" in data["scan"]["tool"]
