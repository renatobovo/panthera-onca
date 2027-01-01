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


def test_sod_matrix_and_segregation_enforcement(client):
    sod = client.get("/api/v1/admin/sod-matrix").json()
    assert sod["sod_enforced"] is True
    assert sod["total_role_conflicts"] == 0
    assert len(sod["roles_audit"]) == 8

    # Auditor (read-only) MUST be blocked from mutations across all technical & GRC domains
    aud_hdr = _hdr(UserRole.GRC_AUDITOR, "auditor_lead")
    assert client.get("/api/v1/audit/logs", headers=aud_hdr).status_code == 200
    assert client.post("/api/v1/grc/risks", headers=aud_hdr, json={"risk_code": "R-AUD", "title": "t", "description": "d"}).status_code == 403
    assert client.post("/api/v1/defensive/incidents", headers=aud_hdr, json={"incident_number": "I-AUD", "title": "t", "severity": "Low", "source_system": "x", "affected_asset": "a", "description": "d"}).status_code == 403

    # Red Team cannot contain Blue Team incidents or alter GRC scores
    red_hdr = _hdr(UserRole.RED_TEAM, "red_team_lead")
    assert client.post("/api/v1/defensive/incidents/INC-2027-0104/execute-playbook/PB-01", headers=red_hdr).status_code == 403
    assert client.put("/api/v1/grc/controls/GV.OC-01", headers=red_hdr, json={"compliance_score": 50}).status_code == 403

    # Blue Team cannot alter GRC compliance scores
    blue_hdr = _hdr(UserRole.BLUE_TEAM, "blue_team_lead")
    assert client.put("/api/v1/grc/controls/GV.OC-01", headers=blue_hdr, json={"compliance_score": 50}).status_code == 403

    # IT Ops Peer can read & update ITSM tickets, but cannot manage IAM users
    peer_hdr = _hdr(UserRole.IT_OPS_PEER, "it_ops_peer")
    assert client.get("/api/v1/itsm/tickets", headers=peer_hdr).status_code == 200
    assert client.post("/api/v1/admin/users", headers=peer_hdr, json={
        "email": "x@panthera.sec", "username": "xuser", "full_name": "X User", "password": "Password123!", "role": "viewer"
    }).status_code == 403


def test_user_crud_preferences_and_lockout(client):
    meta = client.get("/api/v1/admin/metadata").json()
    assert "pt-BR" in meta["supported_languages"]
    assert "en-US" in meta["supported_languages"]
    assert "es-ES" in meta["supported_languages"]
    assert "America/Sao_Paulo" in meta["supported_timezones"]

    # Create user
    u_res = client.post(
        "/api/v1/admin/users",
        json={
            "email": "maria@panthera.sec",
            "username": "maria_sec",
            "full_name": "Maria Security",
            "password": "StrongPassword2027!",
            "role": "it_ops_peer",
        },
    )
    assert u_res.status_code == 201
    uid = u_res.json()["id"]

    # Login and update language + timezone
    login = client.post("/api/v1/auth/login", json={"username_or_email": "maria_sec", "password": "StrongPassword2027!"})
    assert login.status_code == 200
    tok = login.json()["access_token"]
    pref = client.put(
        "/api/v1/auth/preferences",
        headers={"Authorization": f"Bearer {tok}"},
        json={"preferred_language": "en-US", "timezone": "UTC"},
    )
    assert pref.status_code == 200
    assert pref.json()["preferred_language"] == "en-US"

    # Trigger 5 failed attempts -> 423 Locked
    for _ in range(5):
        client.post("/api/v1/auth/login", json={"username_or_email": "maria_sec", "password": "WrongPassword!"})
    locked = client.post("/api/v1/auth/login", json={"username_or_email": "maria_sec", "password": "StrongPassword2027!"})
    assert locked.status_code == 423

    # Admin unlocks account
    unl = client.put(f"/api/v1/admin/users/{uid}", json={"unlock_account": True})
    assert unl.status_code == 200
    relogin = client.post("/api/v1/auth/login", json={"username_or_email": "maria_sec", "password": "StrongPassword2027!"})
    assert relogin.status_code == 200
    assert relogin.json()["preferred_language"] == "en-US"
    assert relogin.json()["timezone"] == "UTC"


def test_audit_hash_chain_integrity(client):
    integrity = client.get("/api/v1/audit/verify-integrity")
    assert integrity.status_code == 200
    data = integrity.json()
    assert data["valid"] is True
    assert data["checked_records"] > 0


def test_stakeholder_dispatch_flow(client):
    tpls = client.get("/api/v1/dispatch/templates").json()["templates"]
    assert len(tpls) >= 4
    assert "pt-BR" in tpls[0]["subject"] and "en-US" in tpls[0]["subject"] and "es-ES" in tpls[0]["subject"]

    ch = client.post(
        "/api/v1/dispatch/channels",
        json={
            "channel_key": "test_slack_ops",
            "name": "Slack #test-ops",
            "channel_type": "Slack",
            "target_audience": "IT Operations",
            "endpoint_or_address": "https://hooks.slack.com/test",
        },
    )
    assert ch.status_code == 201

    sent = client.post(
        "/api/v1/dispatch/send",
        json={
            "template_key": "critical_incident",
            "subject": "Test Dispatch to IT Peers",
            "body": "Please verify host isolation.",
            "severity": "Critical",
            "target_audience": "IT Operations",
            "language": "en-US",
        },
    )
    assert sent.status_code == 201
    assert sent.json()["status"] == "Delivered"
    hist = client.get("/api/v1/dispatch/history").json()
    assert any(h["dispatch_code"] == sent.json()["dispatch_code"] for h in hist)


def test_itsm_integrations_tickets_and_webhook(client):
    ints = client.get("/api/v1/itsm/integrations").json()
    assert len(ints) >= 3
    providers = {i["provider"] for i in ints}
    assert {"ServiceNow", "Jira SM", "GLPI"}.issubset(providers)

    probe = client.post("/api/v1/itsm/integrations/servicenow_prod/test")
    assert probe.status_code == 200
    assert probe.json()["success"] is True

    tkt = client.post(
        "/api/v1/itsm/tickets",
        json={
            "integration_key": "servicenow_prod",
            "title": "Remediate CVE-2024-3400 on VPN Edge",
            "description": "Emergency patch required per CISA KEV SLA.",
            "priority": "Critical",
            "assigned_team": "NetSec",
            "linked_resource_type": "CVE",
            "linked_resource_id": "CVE-2024-3400",
        },
    )
    assert tkt.status_code == 201
    tkey = tkt.json()["ticket_key"]

    # Simulate inbound webhook update from ServiceNow
    wh = client.post(
        "/api/v1/itsm/webhook",
        json={"ticket_key": tkey, "status": "Resolved", "assignee": "netsec_lead", "provider": "ServiceNow"},
    )
    assert wh.status_code == 200
    assert wh.json()["status"] == "Resolved"
