"""Tests for universal cloud hyperscaler & infrastructure component discovery."""

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_discovery_catalog_covers_hyperscalers_and_infra(client):
    res = client.get("/api/v1/discovery/catalog")
    assert res.status_code == 200
    data = res.json()
    assert data["total_profiles"] == 14
    keys = {p["key"] for p in data["profiles"]}
    assert {"aws", "azure", "gcp", "oci", "ibm_cloud", "alibaba", "kubernetes", "vmware", "proxmox", "onprem_ad"}.issubset(keys)
    assert "All" in data["component_scopes"]
    assert "Containers" in data["component_scopes"]


def test_run_hyperscaler_and_infra_discovery_end_to_end(client):
    # 1. Full GCP discovery
    r1 = client.post("/api/v1/discovery/run", json={
        "provider_key": "gcp",
        "endpoint_url": "https://cloudresourcemanager.googleapis.com",
        "region_or_scope": "southamerica-east1",
        "environment": "Production",
        "component_scope": "All",
    })
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["success"] is True
    assert d1["discovered_count"] >= 8
    assert d1["ctem_assets_created"] >= 8
    assert d1["identities_created"] >= 1
    assert d1["pqc_assets_created"] >= 1
    assert d1["ocsf_events_ingested"] > 0

    # Connector should now exist in CSMA Connectors
    conns = client.get("/api/v1/connectors/").json()
    assert any(c["connector_key"] == d1["connector_key"] for c in conns)

    # 2. Re-running same discovery is idempotent (0 duplicate CTEM assets)
    r2 = client.post("/api/v1/discovery/run", json={
        "provider_key": "gcp",
        "endpoint_url": "https://cloudresourcemanager.googleapis.com",
        "region_or_scope": "southamerica-east1",
        "environment": "Production",
        "component_scope": "All",
    })
    assert r2.status_code == 200
    assert r2.json()["ctem_assets_created"] == 0

    # 3. Component-scoped Kubernetes discovery
    r3 = client.post("/api/v1/discovery/run", json={
        "provider_key": "kubernetes",
        "endpoint_url": "https://k8s-api.internal:6443",
        "region_or_scope": "prod-cluster",
        "environment": "Hybrid",
        "component_scope": "Containers",
    })
    assert r3.status_code == 200
    assert r3.json()["discovered_count"] == 1
    assert r3.json()["items"][0]["component"] == "Containers"

    # Inventory endpoint returns discovered assets
    inv = client.get("/api/v1/discovery/inventory?environment=Production")
    assert inv.status_code == 200
    assert inv.json()["total"] >= 8

    # Audit chain remains intact
    assert client.get("/api/v1/audit/verify-integrity").json()["valid"] is True
