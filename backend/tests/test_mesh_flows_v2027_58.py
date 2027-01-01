"""Tests for Live Operational Process Flows across all 23 Separated Mesh Capabilities (v2027.58)."""

import pytest
from fastapi.testclient import TestClient

from app.main import app

EXPECTED_TABS = {
    "cockpit", "orgs", "assets", "mesh", "spatial", "csma", "regulatory",
    "grc", "blue", "red", "arch", "archlab", "sase", "resilience", "academy",
    "ingest", "itsm", "iam", "agents", "connectors", "audit", "reports", "docs",
}


@pytest.fixture
def client():
    with TestClient(app) as tc:
        yield tc


def test_all_23_separated_mesh_flows_contract(client):
    res = client.get("/api/v1/mesh-flows/")
    assert res.status_code == 200, res.text
    data = res.json()

    assert data["total_capabilities"] == 23
    assert data["operational_count"] + data["attention_count"] == 23

    returned_tabs = {f["tab_id"] for f in data["flows"]}
    assert returned_tabs == EXPECTED_TABS

    for fl in data["flows"]:
        assert len(fl["stages"]) == 4
        assert fl["layer"]
        assert fl["owner_role"]
        assert fl["verify_action"]
        assert fl["overall_status"] in {"healthy", "attention"}
        for target in fl["upstream"] + fl["downstream"]:
            assert target in EXPECTED_TABS
        for st in fl["stages"]:
            assert st["target_tab"] in EXPECTED_TABS
            assert st["status"] in {"healthy", "attention"}


def test_single_mesh_flow_and_guards(client):
    ok = client.get("/api/v1/mesh-flows/csma")
    assert ok.status_code == 200, ok.text
    assert ok.json()["tab_id"] == "csma"
    assert len(ok.json()["stages"]) == 4

    missing = client.get("/api/v1/mesh-flows/does_not_exist")
    assert missing.status_code == 404

    unauth = client.get("/api/v1/mesh-flows/", headers={"Authorization": "Bearer bad"})
    assert unauth.status_code == 401
