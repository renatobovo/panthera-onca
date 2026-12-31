import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_spatial_board_cards(client):
    res = client.get("/api/v1/spatial/board")
    assert res.status_code == 200
    data = res.json()
    assert len(data["cards"]) == 6
    ids = {c["card_id"] for c in data["cards"]}
    assert {"win-incidents", "win-cves", "win-itdr", "win-mesh", "win-risks", "win-prerisk"} == ids
    for c in data["cards"]:
        assert "theme" in c
        for it in c["items"]:
            assert "ref_id" in it and "theme" in it and "source_tab" in it


def test_spatial_correlation_ethical_guardrails(client):
    res = client.get("/api/v1/spatial/correlation")
    assert res.status_code == 200
    data = res.json()
    assert data["bias_guardrail_active"] is True
    assert data["human_review_required"] is True
    assert "privacidade" in data["privacy_notice"].lower() or "técnica" in data["privacy_notice"].lower()
    for p in data["predictions"]:
        assert p["human_review_required"] is True
        assert len(p["explainability_factors"]) >= 1
        assert 0.0 <= p["confidence_pct"] <= 100.0


def test_spatial_timeline_multidimensional_filters(client):
    all_res = client.get("/api/v1/spatial/timeline?limit=80")
    assert all_res.status_code == 200
    all_data = all_res.json()
    assert all_data["total_frames"] > 0
    assert len(all_data["facets"]["severities"]) == 4

    pred_res = client.get("/api/v1/spatial/timeline?predictive_only=true&min_confidence=50")
    assert pred_res.status_code == 200
    pred_data = pred_res.json()
    assert all(f["is_predictive"] is True for f in pred_data["frames"])
    assert all(f["confidence_pct"] >= 50 for f in pred_data["frames"])

    bad_win = client.get("/api/v1/spatial/timeline?window=999y")
    assert bad_win.status_code == 422
