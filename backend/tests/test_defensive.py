import time

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client

def test_list_identity_devices(client):
    response = client.get("/api/v1/defensive/devices")
    assert response.status_code == 200
    devices = response.json()
    assert len(devices) > 0
    assert "passkey_enabled" in devices[0]

def test_update_device_trust(client):
    device_id = "DEV-MBP-2027-01"
    response = client.put(
        f"/api/v1/defensive/devices/{device_id}/trust",
        json={"is_compliant": True, "conditional_access_status": "Granted"}
    )
    assert response.status_code == 200
    data = response.json()
    assert data["conditional_access_status"] == "Granted"


def test_list_and_create_incident(client):
    response = client.get("/api/v1/defensive/incidents")
    assert response.status_code == 200
    incidents = response.json()
    assert len(incidents) > 0

    inc_num = f"INC-TEST-{int(time.time() * 1000)}"
    new_inc = {
        "incident_number": inc_num,
        "title": "Automated Canary Token Triggered in Vault",
        "severity": "High",
        "source_system": "Wazuh SIEM",
        "affected_asset": "VAULT-PROD-01",
        "mitre_technique": "T1552",
        "description": "Canary token accessed from unverified IP."
    }
    create_res = client.post("/api/v1/defensive/incidents", json=new_inc)
    assert create_res.status_code == 200
    assert create_res.json()["incident_number"] == inc_num

def test_execute_soar_playbook(client):
    response = client.post(
        "/api/v1/defensive/incidents/INC-2027-0104/execute-playbook/PB-01"
    )
    assert response.status_code == 200
    data = response.json()
    assert data["execution"]["success"] is True
    assert data["incident"]["status"] == "Containment"

def test_detection_rules_and_threat_intel(client):
    rules_res = client.get("/api/v1/defensive/detection-rules")
    assert rules_res.status_code == 200
    assert len(rules_res.json()) > 0

    iocs_res = client.get("/api/v1/defensive/threat-intel")
    assert iocs_res.status_code == 200
    assert len(iocs_res.json()) > 0
