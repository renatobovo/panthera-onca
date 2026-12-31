import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_role_notifications_connectors_agent_recs_and_remote_actions(client):
    # 1. Role-based notifications
    n_all = client.get("/api/v1/resource-ops/notifications")
    assert n_all.status_code == 200
    assert n_all.json()["total_all"] >= 5

    n_blue = client.get("/api/v1/resource-ops/notifications?role=blue_team_soc").json()
    assert n_blue["role_filter"] == "blue_team_soc"
    assert all("blue_team_soc" in n["target_roles"] for n in n_blue["notifications"])

    # 2. Remote connectors catalog (cloud + hybrid + on-prem + OT)
    cat = client.get("/api/v1/resource-ops/connectors-catalog").json()
    assert len(cat["connectors"]) >= 9
    assert len(cat["actions"]) == 5

    # 3. Pick a reconciled asset & verify specialized agent recommendations
    assets = client.get("/api/v1/asset-command/assets").json()["assets"]
    assert len(assets) >= 1
    uid = assets[0]["asset_uid"]

    rec = client.get(f"/api/v1/resource-ops/assets/{uid}/recommendations")
    assert rec.status_code == 200
    rd = rec.json()
    assert len(rd["recommended_agents"]) >= 2
    assert rd["default_connector"]

    # 4. Dry-run preview of provider-native command blueprint
    prev = client.post(
        f"/api/v1/resource-ops/assets/{uid}/remote-action",
        json={"connector_key": rd["default_connector"], "action_key": "apply_hardening", "dry_run": True},
    )
    assert prev.status_code == 200
    assert prev.json()["status"] == "dry_run_preview"
    assert prev.json()["blueprint"]["command_blueprint"]

    # 5. Live control-plane execution (records SHA-256 hash & updates hardening)
    exe = client.post(
        f"/api/v1/resource-ops/assets/{uid}/remote-action",
        json={"connector_key": rd["default_connector"], "action_key": "apply_hardening", "dry_run": False},
    )
    assert exe.status_code == 200
    assert exe.json()["status"] in ("executed_control_plane", "queued_for_dual_control")
