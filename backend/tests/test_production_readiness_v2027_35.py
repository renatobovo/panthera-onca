import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_honest_production_readiness_scorecard(client):
    res = client.get("/api/v1/readiness/scorecard")
    assert res.status_code == 200
    d = res.json()
    assert 0.0 <= d["readiness_score_pct"] <= 100.0
    assert set(d["pillars"].keys()) == {"1_infra_db_tls", "2_integrations_ai", "3_assurance_cert"}

    by_id = {c["id"]: c for c in d["checks"]}
    assert by_id["INFRA-RLS"]["status"] == "pass"
    assert by_id["INFRA-TLS"]["status"] == "pass"
    assert by_id["ASSUR-CI"]["status"] == "pass"
    assert by_id["ASSUR-AUDIT"]["status"] == "pass"
    # Honest: external pentest & formal certification are never faked as pass
    assert by_id["ASSUR-EXT"]["status"] == "action_required"


def test_evidence_pack_exports(client):
    j = client.get("/api/v1/readiness/evidence-pack?format=json")
    assert j.status_code == 200
    jd = j.json()
    assert jd["grc_controls_total"] >= 24
    assert "NÃO constitui certificação" in jd["disclaimer"]

    c = client.get("/api/v1/readiness/evidence-pack?format=csv")
    assert c.status_code == 200
    assert "INFRA-TLS" in c.text and "ASSUR-EXT" in c.text

    h = client.get("/api/v1/readiness/evidence-pack?format=html")
    assert h.status_code == 200
    assert "Assurance &amp; Certification Evidence Pack" in h.text
