import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_war_room_mass_containment_alerting_and_restore(client):
    st = client.get("/api/v1/war-room/status")
    assert st.status_code == 200
    sd = st.json()
    assert sd["active_notification_channels"] >= 1
    assert sd["external_ai_total"] >= 1

    # Dry-run MUST NOT modify state
    dr = client.post("/api/v1/war-room/contain", json={"dry_run": True, "reason": "Test dry-run"})
    assert dr.status_code == 200
    assert dr.json()["dry_run"] is True
    assert dr.json()["total_executed"] == 0
    assert dr.json()["actions_evaluated"] == 5

    # Execute targeted lockdown (AI egress + owner broadcast) & verify honest receipt
    ex = client.post(
        "/api/v1/war-room/contain",
        json={"dry_run": False, "actions": ["lockdown_external_ai_egress", "broadcast_owner_war_room"], "reason": "Drill test"},
    )
    assert ex.status_code == 200
    assert ex.json()["actions_evaluated"] == 2
    assert client.get("/api/v1/war-room/status").json()["ai_lockdown_active"] is True

    # Restore cleanly so platform stays operational
    rst = client.post("/api/v1/war-room/restore")
    assert rst.status_code == 200
    assert rst.json()["restored_ai_providers"] >= 1
    assert client.get("/api/v1/war-room/status").json()["ai_lockdown_active"] is False

    # Dedicated owner alert endpoint with SHA-256 receipt
    al = client.post(
        "/api/v1/war-room/alert-owners",
        json={"subject": "Test Owner Alert", "body": "Please verify hardening baseline.", "severity": "High"},
    )
    assert al.status_code == 200
    ald = al.json()
    assert len(ald["payload_sha256"]) == 64
    assert ald["channels_count"] >= 1
