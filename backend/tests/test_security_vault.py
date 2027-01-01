"""Tests for database hardening, encrypted immutable backup vault, Break-the-Glass & Panic Lockdown."""

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.vault import verify_encrypted_snapshot
from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_vault_posture_and_security_headers(client):
    res = client.get("/api/v1/vault/posture")
    assert res.status_code == 200
    assert res.headers.get("cross-origin-opener-policy") == "same-origin"
    assert res.headers.get("cross-origin-resource-policy") == "same-origin"

    d = res.json()
    assert d["db_security"]["wal_mode"] is True
    assert d["db_security"]["foreign_keys"] is True
    assert d["db_security"]["secure_delete"] is True
    assert d["db_security"]["integrity_ok"] is True
    assert d["audit_chain"]["valid"] is True
    assert d["hardening_score_pct"] >= 60.0
    assert len(d["production_recommendations"]) >= 3


def test_encrypted_immutable_backup_and_tamper_detection(client):
    # Create atomic Fernet-encrypted snapshot
    cr = client.post("/api/v1/vault/backups/create")
    assert cr.status_code == 201
    b = cr.json()
    bkp_id = b["backup_id"]
    assert b["is_immutable"] is True
    assert len(b["ciphertext_sha256"]) == 64

    # Verify authentic backup passes SHA-256 + HMAC-Fernet + SQLite integrity_check
    vr = client.post(f"/api/v1/vault/backups/{bkp_id}/verify")
    assert vr.status_code == 200
    assert vr.json()["success"] is True
    assert vr.json()["status"] == "Verified"

    # Confirm tamper detection rejects even a 1-bit modification
    from app.core.database import SessionLocal
    from app.models.resilience_btg import EncryptedBackupRecord

    db = SessionLocal()
    try:
        rec = db.query(EncryptedBackupRecord).filter(EncryptedBackupRecord.backup_id == bkp_id).first()
        tampered_path = Path(f"{rec.file_path}.tampered")
        raw = bytearray(Path(rec.file_path).read_bytes())
        raw[-1] ^= 0xFF
        tampered_path.write_bytes(bytes(raw))
        ok, msg = verify_encrypted_snapshot(str(tampered_path), rec.ciphertext_sha256, rec.plaintext_sha256)
        assert ok is False
        assert "ALERTA" in msg
        tampered_path.unlink(missing_ok=True)
        # Cleanup test snapshot file
        os.chmod(rec.file_path, 0o644)
        Path(rec.file_path).unlink(missing_ok=True)
    finally:
        db.close()


def test_break_glass_and_panic_lockdown_lifecycle(client):
    # Reject short justification
    bad = client.post("/api/v1/vault/break-glass/activate", json={
        "emergency_scope": "emergency_admin",
        "justification": "too short",
        "linked_incident": "INC-1",
        "ttl_minutes": 15,
    })
    assert bad.status_code == 422

    # Valid activation returns one-time emergency token
    act = client.post("/api/v1/vault/break-glass/activate", json={
        "emergency_scope": "emergency_soc_contain",
        "justification": "Contenção emergencial de possível ransomware no cluster core.",
        "linked_incident": "INC-2027-099",
        "ttl_minutes": 30,
    })
    assert act.status_code == 201
    d = act.json()
    code = d["session_code"]
    assert d["one_time_emergency_token"].startswith("btg_live_")

    # Token plaintext must NOT appear in listing
    listed = client.get("/api/v1/vault/break-glass").text
    assert d["one_time_emergency_token"] not in listed
    assert code in listed

    # Panic lockdown pauses ALL agents & auto-revokes active Break-the-Glass sessions
    lck = client.post("/api/v1/vault/panic-lockdown", json={"reason": "Emergency containment test"})
    assert lck.status_code == 200
    assert lck.json()["lockdown_active"] is True
    assert lck.json()["revoked_break_glass_sessions"] >= 1
    agents = client.get("/api/v1/agents/").json()
    assert all(a["mode"] == "paused" for a in agents)

    # Release lockdown moves agents safely to co_pilot
    rel = client.post("/api/v1/vault/panic-lockdown", json={"reason": "Test complete", "release": True})
    assert rel.status_code == 200
    assert rel.json()["lockdown_active"] is False
    agents_after = client.get("/api/v1/agents/").json()
    assert all(a["mode"] == "co_pilot" for a in agents_after)

    # Audit chain remains intact across all critical operations
    assert client.get("/api/v1/audit/verify-integrity").json()["valid"] is True
