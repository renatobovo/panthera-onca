"""Tests for Identity Fabric, OpenID CAEP/SSF 4-Stage Loop, ITDR 4-Vector Matrix & Connector Hub (v2027.55)."""

import pytest
from fastapi.testclient import TestClient

from app.core.database import SessionLocal
from app.main import app
from app.models.connectors import SecurityConnector
from app.models.csma import IdentityFabricNode
from app.models.users import AuditLog


@pytest.fixture
def client():
    with TestClient(app) as tc:
        yield tc


def test_identity_itdr_overview_contract(client):
    res = client.get("/api/v1/identity-itdr/overview")
    assert res.status_code == 200, res.text
    data = res.json()

    assert len(data["four_stages"]) == 4
    assert [s["stage"] for s in data["four_stages"]] == ["1", "2", "3", "4"]

    vector_keys = {v["vector_key"] for v in data["itdr_vectors"]}
    assert vector_keys == {"human", "nhi", "bot", "ai_agent"}

    assert len(data["nhi_governance"]) == 4
    assert len(data["integration_flow"]) == 4
    assert len(data["itdr_connectors"]) == 12
    assert data["summary"]["catalog_tools_total"] == 12
    assert data["summary"]["nhi_to_human_ratio_benchmark"] == "45:1"


def test_caep_ssf_loop_simulation_enforces_and_audits(client):
    db = SessionLocal()
    try:
        node = db.query(IdentityFabricNode).first()
        assert node is not None
        node_id = node.node_id
    finally:
        db.close()

    res = client.post(
        "/api/v1/identity-itdr/caep/simulate-loop",
        json={
            "principal_id": node_id,
            "event_type": "assurance-level-change",
            "source_tool": "MCP",
            "reason": "Indirect prompt injection attempt outside delegated scope",
        },
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["success"] is True
    assert body["decision"] == "quarantine_agent"
    assert body["vector"] == "ai_agent"
    assert len(body["stages"]) == 4
    assert all(s["status"] == "completed" for s in body["stages"])
    assert len(body["integrity_sha256"]) == 64
    assert "events" in body["set_payload"]
    assert body["node_updated"] is True

    db = SessionLocal()
    try:
        refreshed = db.query(IdentityFabricNode).filter(IdentityFabricNode.node_id == node_id).first()
        assert refreshed.caep_session_status == "Quarantined (MCP Cut)"
        audit = (
            db.query(AuditLog)
            .filter(AuditLog.action == "CAEP_SSF_LOOP_QUARANTINE_AGENT")
            .filter(AuditLog.resource_id == node_id)
            .first()
        )
        assert audit is not None
        refreshed.caep_session_status = "Active & Verified"
        refreshed.risk_signal_score = 12.0
        db.commit()
    finally:
        db.close()


def test_connect_itdr_tool_idempotent_and_persists(client):
    res1 = client.post("/api/v1/identity-itdr/connectors/silverfort/connect")
    assert res1.status_code == 200, res1.text
    d1 = res1.json()
    assert d1["success"] is True
    assert d1["created"] is True
    assert d1["tool_key"] == "silverfort"
    assert d1["status"] == "Configured (Control Plane)"

    res2 = client.post("/api/v1/identity-itdr/connectors/silverfort/connect")
    assert res2.status_code == 200, res2.text
    d2 = res2.json()
    assert d2["success"] is True
    assert d2["created"] is False

    db = SessionLocal()
    try:
        rows = db.query(SecurityConnector).filter(SecurityConnector.connector_key == "silverfort").all()
        assert len(rows) == 1
        assert rows[0].protocol == "REST / SSF Bridge / Syslog"
    finally:
        db.close()

    bad = client.post("/api/v1/identity-itdr/connectors/nonexistent_itdr/connect")
    assert bad.status_code == 404


def test_identity_itdr_rejects_invalid_bearer(client):
    bad_hdr = {"Authorization": "Bearer invalid-token"}
    assert client.get("/api/v1/identity-itdr/overview", headers=bad_hdr).status_code == 401
    assert (
        client.post(
            "/api/v1/identity-itdr/caep/simulate-loop",
            headers=bad_hdr,
            json={"principal_id": "x", "event_type": "session-revoked", "source_tool": "EDR"},
        ).status_code
        == 401
    )
    assert client.post("/api/v1/identity-itdr/connectors/silverfort/connect", headers=bad_hdr).status_code == 401
