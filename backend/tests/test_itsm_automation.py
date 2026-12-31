"""Tests for automatic ITSM ticket generation & IT resolution suggestions."""

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_auto_generate_itsm_tickets_and_deduplication(client):
    first = client.post("/api/v1/itsm/auto-generate", json={})
    assert first.status_code == 200
    d1 = first.json()
    assert d1["success"] is True
    assert d1["created_count"] >= 1

    # Running a second time must NOT create duplicate open tickets
    second = client.post("/api/v1/itsm/auto-generate", json={})
    assert second.status_code == 200
    d2 = second.json()
    assert d2["created_count"] == 0
    assert d2["skipped_existing_count"] >= d1["created_count"]


def test_ticket_resolution_suggestion_and_apply(client):
    tickets = client.get("/api/v1/itsm/tickets").json()
    assert len(tickets) >= 1

    tk = tickets[0]
    s_res = client.get(f"/api/v1/itsm/tickets/{tk['ticket_key']}/suggest-resolution")
    assert s_res.status_code == 200
    sug = s_res.json()
    assert sug["ticket_key"] == tk["ticket_key"]
    assert len(sug["steps"]) >= 4
    assert len(sug["validation_checks"]) >= 2
    assert sug["cli_snippet"]
    assert sug["root_cause_hypothesis"]
    assert sug["confidence_pct"] >= 80

    # Unknown ticket returns 404
    assert client.get("/api/v1/itsm/tickets/DOES-NOT-EXIST/suggest-resolution").status_code == 404

    # Apply resolution transitions ticket to Resolved & preserves SHA-256 chain
    app_res = client.post(
        f"/api/v1/itsm/tickets/{tk['ticket_key']}/apply-resolution",
        json={"resolution_notes": "Validated fix in test", "new_status": "Resolved"},
    )
    assert app_res.status_code == 200
    assert app_res.json()["status"] == "Resolved"
    assert client.get("/api/v1/audit/verify-integrity").json()["valid"] is True
