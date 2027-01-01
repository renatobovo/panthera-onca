import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client

def test_list_grc_controls(client):
    response = client.get("/api/v1/grc/controls")
    assert response.status_code == 200
    controls = response.json()
    assert len(controls) > 0
    frameworks = {c["framework"] for c in controls}
    assert any("NIST" in f for f in frameworks)
    assert any("ISO" in f for f in frameworks)
    assert any("NIS2" in f or "DORA" in f for f in frameworks)

def test_frameworks_summary(client):
    response = client.get("/api/v1/grc/frameworks-summary")
    assert response.status_code == 200
    summary = response.json()
    assert "NIST CSF 2.0" in summary
    assert summary["NIST CSF 2.0"]["compliance_score_pct"] > 0

def test_update_control_evidence(client):
    response = client.put(
        "/api/v1/grc/controls/GV.OC-01",
        json={
            "status": "compliant",
            "compliance_score": 98.0,
            "evidence_notes": "Continuous compliance audit verified by automated GRC bot."
        }
    )
    assert response.status_code == 200
    data = response.json()
    assert data["control_id"] == "GV.OC-01"
    assert data["compliance_score"] == 98.0
