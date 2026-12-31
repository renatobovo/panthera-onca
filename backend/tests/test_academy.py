import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_list_ten_academy_courses_and_filters(client):
    res = client.get("/api/v1/academy/courses")
    assert res.status_code == 200
    courses = res.json()
    assert len(courses) == 10
    cats = {c["category"] for c in courses}
    assert cats == {"Conceitos Atuais", "Uso por Papel"}

    role_courses = client.get("/api/v1/academy/courses?category=Uso%20por%20Papel").json()
    assert len(role_courses) == 4


def test_course_detail_hides_answers_and_tracks_progress(client):
    detail_res = client.get("/api/v1/academy/courses/CRS-ZT-CSMA-01")
    assert detail_res.status_code == 200
    detail = detail_res.json()
    assert len(detail["lessons"]) == 3
    for q in detail["quiz"]:
        assert "correct_index" not in q

    # Complete lesson 1
    comp = client.post("/api/v1/academy/courses/CRS-ZT-CSMA-01/lessons/1/complete")
    assert comp.status_code == 200
    assert comp.json()["progress_pct"] > 0
    assert 1 in comp.json()["completed_lessons"]

    # Submit wrong quiz answers -> fails without certificate
    fail = client.post("/api/v1/academy/courses/CRS-ZT-CSMA-01/submit-quiz", json={"answers": [0, 0]})
    assert fail.status_code == 200
    assert fail.json()["passed"] is False
    assert fail.json()["certificate_code"] is None

    # Submit correct answers -> passes & emits certificate
    ok = client.post("/api/v1/academy/courses/CRS-ZT-CSMA-01/submit-quiz", json={"answers": [1, 1]})
    assert ok.status_code == 200
    assert ok.json()["passed"] is True
    assert ok.json()["score_pct"] == 100.0
    assert ok.json()["certificate_code"].startswith("CERT-PO-")

    prog = client.get("/api/v1/academy/my-progress").json()
    assert prog["completed_count"] >= 1
    assert prog["certificates_count"] >= 1
    assert client.get("/api/v1/audit/verify-integrity").json()["valid"] is True
