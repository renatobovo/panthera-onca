"""Tests for the 18 specialized agents (8 Security, 6 ITSM, 4 Dev) and Code Auto-Fix Engine."""

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_eighteen_agents_and_group_filters(client):
    all_agents = client.get("/api/v1/agents/").json()
    assert len(all_agents) == 26

    sec = client.get("/api/v1/agents/?group=security").json()
    itsm = client.get("/api/v1/agents/?group=itsm").json()
    dev = client.get("/api/v1/agents/?group=dev").json()
    ops = client.get("/api/v1/agents/?group=ops").json()
    assert len(sec) == 12
    assert len(itsm) == 6
    assert len(dev) == 4
    assert len(ops) == 4


def test_orchestrate_groups_and_itsm_service_desk_routing(client):
    # Open a ticket with firewall/VPN keywords and generic team
    integs = client.get("/api/v1/itsm/integrations").json()
    assert len(integs) >= 1
    t_res = client.post("/api/v1/itsm/tickets", json={
        "integration_key": integs[0]["integration_key"],
        "title": "Latência alta na VPN e Firewall de borda",
        "description": "Usuários remotos reportando lentidão no proxy SASE.",
        "priority": "High",
        "assigned_team": "IT Operations",
    })
    assert t_res.status_code in (200, 201)
    tkey = t_res.json()["ticket_key"]

    # Orchestrate ITSM group
    orch = client.post("/api/v1/agents/orchestrate?group=itsm")
    assert orch.status_code == 200
    body = orch.json()
    assert body["group"] == "itsm"
    assert body["orchestrated_agents"] == 6
    assert body["active_agents_run"] == 6

    # Confirm Service Desk routed ticket to Rede / SASE & moved to In Progress
    tickets = client.get("/api/v1/itsm/tickets").json()
    tk = next(t for t in tickets if t["ticket_key"] == tkey)
    assert tk["assigned_team"] == "Rede / SASE"
    assert tk["status"] == "In Progress"

    # Orchestrate Dev group
    dev_orch = client.post("/api/v1/agents/orchestrate?group=dev")
    assert dev_orch.status_code == 200
    assert dev_orch.json()["orchestrated_agents"] == 4
    assert dev_orch.json()["total_actions_executed"] >= 1


def test_code_review_and_autofix_all_samples(client):
    samples = client.get("/api/v1/agents/code-samples").json()["samples"]
    assert set(samples.keys()) == {"python", "javascript", "dockerfile"}

    for key, sample in samples.items():
        res = client.post("/api/v1/agents/code-review", json={
            "code": sample["code"],
            "language": sample["language"],
            "filename": sample["filename"],
            "repository": f"panthera/{key}-demo",
            "auto_fix": True,
            "persist_to_devsecops": key == "python",
            "open_ticket_on_critical": key == "python",
        })
        assert res.status_code == 200, f"failed sample={key}"
        d = res.json()
        assert d["findings_count"] >= 3
        assert d["applied_fixes_count"] >= 2
        assert d["post_fix_score"] > d["security_score"]
        assert "@@" in d["unified_diff"]
        if key == "python":
            assert d["devsecops_run_id"] is not None
            assert d["devsecops_run_id"].startswith("SAST-")
            assert d["fixed_code"].count("verify=True") >= 1
            assert "shell=False" in d["fixed_code"]
            assert "yaml.safe_load" in d["fixed_code"]
            assert "os.getenv" in d["fixed_code"]
            assert "sha256" in d["fixed_code"]

    # Audit chain remains intact
    assert client.get("/api/v1/audit/verify-integrity").json()["valid"] is True
