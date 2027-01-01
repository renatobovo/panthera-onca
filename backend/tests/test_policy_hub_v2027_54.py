"""Tests for v2027.54 Policy-as-Code Hub (4 core domains) & Live Operations Documentation."""

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as tc:
        yield tc


def test_policy_hub_catalog_and_all_four_evaluators(client):
    cat = client.get("/api/v1/policy-hub/catalog")
    assert cat.status_code == 200
    policies = cat.json()["policies"]
    assert {p["domain_key"] for p in policies} == {"kubernetes", "iac", "microservices", "ai_agents"}

    # Every domain's bad sample must DENY (with violations) and good sample must ALLOW
    for p in policies:
        dk = p["domain_key"]
        bad = client.post("/api/v1/policy-hub/evaluate", json={"domain_key": dk, "payload": p["sample_bad"]})
        assert bad.status_code == 200
        assert bad.json()["decision"] == "DENY"
        assert bad.json()["violations_count"] >= 1

        good = client.post("/api/v1/policy-hub/evaluate", json={"domain_key": dk, "payload": p["sample_good"]})
        assert good.status_code == 200
        assert good.json()["decision"] == "ALLOW"
        assert good.json()["violations_count"] == 0

    # Tier-0 AI tool call requires Dual-Control 4-Eyes
    r4 = client.post("/api/v1/policy-hub/evaluate", json={
        "domain_key": "ai_agents",
        "payload": {
            "agent_code": "AGT-BLUE-01",
            "tool_name": "isolate_tier0_host",
            "data_classification": "Internal",
            "provider_air_gapped": True,
            "allowed_tools": ["isolate_tier0_host"],
        },
    })
    assert r4.status_code == 200
    assert r4.json()["decision"] == "REQUIRE_4EYES"


def test_platform_docs_and_manual_markdown(client):
    d = client.get("/api/v1/policy-hub/docs")
    assert d.status_code == 200
    body = d.json()
    assert body["total_modules"] >= 19
    assert body["policy_use_cases_count"] == 4

    md = client.get("/api/v1/policy-hub/docs/manual.md")
    assert md.status_code == 200
    assert "Manual Completo de Operação" in md.text
    assert "OPA Gatekeeper" in md.text
    assert "Conftest / CI Gates" in md.text
    assert "Envoy / Sidecar / SDK" in md.text
    assert "Interceptação de Tool Calls" in md.text
