"""Tests for v2027.53 Hybrid OCSF Data Plane (Hot Centralized + Federated Zero-Copy)."""

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as tc:
        yield tc


def test_hybrid_ocsf_overview_routing_and_cost_simulator(client):
    ov = client.get("/api/v1/hybrid-ocsf/overview")
    assert ov.status_code == 200
    d = ov.json()
    assert d["architecture_mode"] == "hybrid_ocsf_v1_3"
    assert len(d["matrix"]) == 4
    assert len(d["federated_sources"]) >= 5
    assert d["cost_simulation"]["savings_vs_centralized_pct"] > 50.0

    # Routing policy: critical/auth -> hot, network/dns -> federated
    r_hot = client.post("/api/v1/hybrid-ocsf/route-preview", json={"ocsf_class": "Authentication (3002)", "severity": "Medium"})
    assert r_hot.status_code == 200
    assert r_hot.json()["tier"] == "hot_centralized"

    r_fed = client.post("/api/v1/hybrid-ocsf/route-preview", json={"ocsf_class": "Network Activity (4001)", "severity": "Low"})
    assert r_fed.status_code == 200
    assert r_fed.json()["tier"] == "federated_zero_copy"

    # Hybrid query returns live hot SQL results + federated pushdown SQL plans
    q = client.post("/api/v1/hybrid-ocsf/query", json={"q": "", "mode": "hybrid", "severity_min": 1})
    assert q.status_code == 200
    qd = q.json()
    assert qd["hot_matches_count"] >= 1
    assert qd["federated_sources_queried"] >= 5
    assert "SELECT" in qd["federated_plans"][0]["pushdown_query"]

    # Cost simulator updates deterministically
    cs = client.post("/api/v1/hybrid-ocsf/cost-simulator", json={"daily_gb": 5000, "hot_pct": 20})
    assert cs.status_code == 200
    assert cs.json()["hybrid_monthly_usd"] < cs.json()["centralized_monthly_usd"]
