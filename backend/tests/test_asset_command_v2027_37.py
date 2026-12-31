import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_asset_command_reconciliation_discovery_refinement_and_hardening(client):
    # 1. Reconcile all multi-cloud / on-prem / OT assets
    rec = client.post("/api/v1/asset-command/reconcile")
    assert rec.status_code == 200
    assert rec.json()["total_reconciled"] >= 20

    # 2. List normalized assets
    lst = client.get("/api/v1/asset-command/assets")
    assert lst.status_code == 200
    data = lst.json()
    assert data["summary"]["total_assets"] >= 20
    assert len(data["assets"]) >= 20
    sample_uid = data["assets"][0]["asset_uid"]

    # 3. Inspect dossier + prioritized P0-P3 hardening guide
    dos = client.get(f"/api/v1/asset-command/assets/{sample_uid}")
    assert dos.status_code == 200
    d = dos.json()
    assert len(d["asset"]["discovered_services"]) >= 1
    assert len(d["hardening_guide"]) >= 2
    priorities = {g["priority"] for g in d["hardening_guide"]}
    assert priorities.issubset({"P0", "P1", "P2", "P3"})

    # 4. Refine asset metadata & verify preservation on next reconcile
    patch = client.patch(
        f"/api/v1/asset-command/assets/{sample_uid}",
        json={"owner": "Platform SecOps Lead", "criticality": "Tier-0", "data_classification": "Restricted", "tags_csv": "verified,tier0"},
    )
    assert patch.status_code == 200
    assert patch.json()["asset"]["owner"] == "Platform SecOps Lead"
    assert patch.json()["asset"]["reconciliation_status"] == "refined"

    client.post("/api/v1/asset-command/reconcile")
    after = client.get(f"/api/v1/asset-command/assets/{sample_uid}").json()["asset"]
    assert after["owner"] == "Platform SecOps Lead"
    assert after["criticality"] == "Tier-0"

    # 5. Execute comprehensive 8-control test via AGT-ASSET-TEST-01
    run = client.post(f"/api/v1/asset-command/assets/{sample_uid}/agent-test")
    assert run.status_code == 200
    rd = run.json()
    assert rd["agent_code"] == "AGT-ASSET-TEST-01"
    assert len(rd["checks"]) == 8
    assert rd["passed_count"] + rd["warn_count"] + rd["fail_count"] == 8
    assert len(rd["hardening_guide"]) >= 2

    # 6. Service discovery refresh + CSV export
    disc = client.post(f"/api/v1/asset-command/assets/{sample_uid}/discover-services")
    assert disc.status_code == 200
    assert disc.json()["services_count"] >= 1

    csv_res = client.get("/api/v1/asset-command/export/csv")
    assert csv_res.status_code == 200
    assert csv_res.text.startswith("\ufeff")
    assert "Top Priority Action" in csv_res.text
