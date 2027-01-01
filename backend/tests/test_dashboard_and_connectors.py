import time

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client

def test_executive_cockpit_summary(client):
    res = client.get("/api/v1/dashboard/summary")
    assert res.status_code == 200
    data = res.json()
    assert "Panthera onca" in data["project_name"]
    assert len(data["pillars"]) == 4
    assert data["overall_security_posture_score"] > 0
    assert "NIST CSF 2.0" in data["framework_compliance"]


def test_connectors_list_and_sync(client):
    res = client.get("/api/v1/connectors/")
    assert res.status_code == 200
    connectors = res.json()
    assert len(connectors) >= 8

    # Trigger sync on wazuh
    sync_res = client.post("/api/v1/connectors/wazuh/sync")
    assert sync_res.status_code == 200
    data = sync_res.json()
    assert data["success"] is True
    assert data["connector_key"] == "wazuh"

    # Test honest SSRF-safe connection probe
    probe_res = client.post("/api/v1/connectors/wazuh/test-connection")
    assert probe_res.status_code == 200
    probe_data = probe_res.json()
    assert probe_data["success"] is True
    assert probe_data["probe_mode"] in {
        "control_plane_only",
        "ssrf_blocked",
        "live_tcp_probe",
        "unreachable_or_airgapped",
    }
    assert isinstance(probe_data["reachable"], bool)
    assert isinstance(probe_data["handshake_verified"], bool)

    # Test create new custom connector
    unique_key = f"sentinel_{int(time.time()*1000)}"
    create_res = client.post(
        "/api/v1/connectors/",
        json={
            "connector_key": unique_key,
            "name": "Microsoft Sentinel Cloud SIEM",
            "pillar": "Defensive Security",
            "category": "SIEM/XDR",
            "tool_type": "Enterprise / Cloud",
            "endpoint_url": "https://sentinel.azure.com/api",
            "protocol": "REST / HTTPS",
            "auth_type": "OAuth 2.0 / mTLS",
            "api_key": "sec_live_azure_token_12345"
        }
    )
    assert create_res.status_code == 200
    assert create_res.json()["success"] is True

    # Test mesh topology graph
    topo_res = client.get("/api/v1/connectors/mesh-topology")
    assert topo_res.status_code == 200
    topo_data = topo_res.json()
    assert topo_data["total_nodes"] >= 10
    assert len(topo_data["edges"]) >= 8
