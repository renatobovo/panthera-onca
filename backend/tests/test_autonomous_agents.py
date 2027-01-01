import pytest
from fastapi.testclient import TestClient

from app.core.rbac import ROLE_PERMISSIONS, UserRole
from app.core.security import create_access_token
from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def _hdr(role: UserRole, username: str):
    token = create_access_token(
        subject=f"{username}@panthera.sec",
        role=role.value,
        permissions=ROLE_PERMISSIONS[role],
        username=username,
    )
    return {"Authorization": f"Bearer {token}"}


def test_list_eight_specialized_agents(client):
    res = client.get("/api/v1/agents/")
    assert res.status_code == 200
    agents = res.json()
    assert len(agents) == 27
    sec_agents = [a for a in agents if a["group"] == "security"]
    assert len(sec_agents) == 13
    codes = {a["agent_code"] for a in sec_agents}
    assert codes == {
        "AGT-GRC-01", "AGT-BLUE-01", "AGT-ITDR-01", "AGT-RED-01",
        "AGT-SASE-01", "AGT-DSO-01", "AGT-ARCH-01", "AGT-RES-01",
        "AGT-REG-01", "AGT-SBOM-01", "AGT-CUI-01", "AGT-HUNT-01",
        "AGT-ASSET-TEST-01",
    }


def test_agent_modes_rbac_and_sod(client):
    # Independent Auditor can read agents but CANNOT run or configure them
    aud_hdr = _hdr(UserRole.GRC_AUDITOR, "auditor_lead")
    assert client.get("/api/v1/agents/", headers=aud_hdr).status_code == 200
    assert client.post("/api/v1/agents/AGT-BLUE-01/run", headers=aud_hdr).status_code == 403
    assert client.put("/api/v1/agents/AGT-BLUE-01", headers=aud_hdr, json={"mode": "paused"}).status_code == 403

    # Pause an agent and verify run is skipped cleanly
    upd = client.put("/api/v1/agents/AGT-GRC-01", json={"mode": "paused"})
    assert upd.status_code == 200
    run = client.post("/api/v1/agents/AGT-GRC-01/run")
    assert run.status_code == 200
    assert run.json()["outcome"] == "skipped_paused"

    # Switch to co_pilot and verify no mutating actions executed
    client.put("/api/v1/agents/AGT-GRC-01", json={"mode": "co_pilot"})
    run_cp = client.post("/api/v1/agents/AGT-GRC-01/run")
    assert run_cp.status_code == 200
    assert run_cp.json()["actions_executed_count"] == 0


def test_orchestrate_full_autonomous_swarm(client):
    # Introduce a critical uncontained incident + disabled AI guardrail so agents self-heal & contain
    client.post(
        "/api/v1/defensive/incidents",
        json={
            "incident_number": "INC-AGT-TEST-1",
            "title": "Uncontained Critical Kerberoasting",
            "severity": "Critical",
            "source_system": "Wazuh XDR",
            "affected_asset": "DC-TEST-01",
            "mitre_technique": "T1558.003",
            "description": "Autonomous containment test",
        },
    )
    client.put(
        "/api/v1/architecture/ai-agent-controls/AI-AGENT-SOC-01",
        json={"guardrails_enforced": False},
    )

    orch = client.post("/api/v1/agents/orchestrate")
    assert orch.status_code == 200
    data = orch.json()
    assert data["orchestrated_agents"] == 27
    assert data["active_agents_run"] == 27
    assert data["total_actions_executed"] >= 2

    # Verify AI agent guardrail was self-healed
    agents_ctrl = client.get("/api/v1/architecture/ai-agent-controls").json()
    soc_ai = next(a for a in agents_ctrl if a["agent_id"] == "AI-AGENT-SOC-01")
    assert soc_ai["guardrails_enforced"] is True

    # Verify Blue Team agent contained incident
    incs = client.get("/api/v1/defensive/incidents").json()
    inc = next(i for i in incs if i["incident_number"] == "INC-AGT-TEST-1")
    assert inc["status"] == "Containment"

    # Verify logs & SHA-256 audit chain integrity
    logs = client.get("/api/v1/agents/logs?limit=20").json()
    assert len(logs) >= 8
    assert client.get("/api/v1/audit/verify-integrity").json()["valid"] is True
