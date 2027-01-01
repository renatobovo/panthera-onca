"""Regression tests for full-platform audit fixes (v2027.56)."""

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as tc:
        yield tc


def test_vault_encrypted_backup_restore_dry_run(client):
    create_res = client.post("/api/v1/vault/backups/create")
    assert create_res.status_code == 201, create_res.text
    backup_id = create_res.json()["backup_id"]

    dry_res = client.post(f"/api/v1/vault/backups/{backup_id}/restore-dry-run")
    assert dry_res.status_code == 200, dry_res.text
    body = dry_res.json()
    assert body["success"] is True
    assert body["integrity_check"] == "ok"
    assert body["rto_ms"] >= 0
    assert body["tables_count"] >= 20
    assert body["key_table_rows"]["users"] >= 1
    assert body["key_table_rows"]["audit_logs"] >= 1


def test_cisa_epss_sync_recalculates_live_db(client):
    res = client.post("/api/v1/offensive/exposure/sync-cisa-epss-feed")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["sync_status"] == "Success"
    assert body["feed_mode"] == "local_kev_epss_recalculation"
    assert body["total_vulnerabilities_evaluated"] >= 1
    assert "critical_active_count" in body
    assert "high_probable_count" in body


def test_back_to_back_offensive_scans_never_collide(client):
    r1 = client.post(
        "/api/v1/offensive/tools/execute-scan",
        json={"tool_name": "Nmap", "target": "app.panthera.local"},
    )
    r2 = client.post(
        "/api/v1/offensive/tools/execute-scan",
        json={"tool_name": "Nmap", "target": "app.panthera.local"},
    )
    assert r1.status_code == 200, r1.text
    assert r2.status_code == 200, r2.text
    s1 = r1.json()["scan"]
    s2 = r2.json()["scan"]
    assert s1["scan_id"] != s2["scan_id"]
    assert s1["execution_mode"] == "control_plane_simulation"
    assert s1["findings_count"] == 4


def test_connector_probe_honest_contract(client):
    res = client.post("/api/v1/connectors/wazuh/test-connection")
    assert res.status_code == 200, res.text
    d = res.json()
    assert d["success"] is True
    assert d["probe_mode"] in {
        "control_plane_only",
        "ssrf_blocked",
        "live_tcp_probe",
        "unreachable_or_airgapped",
    }
    assert isinstance(d["reachable"], bool)
    assert isinstance(d["handshake_verified"], bool)
