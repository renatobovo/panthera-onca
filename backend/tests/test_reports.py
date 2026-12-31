"""Automated tests for unified reports, multi-format exports, CSV templates & certificates."""

import pytest
from fastapi.testclient import TestClient

from app.core.rbac import ROLE_PERMISSIONS, UserRole
from app.core.security import create_access_token
from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def viewer_headers():
    token = create_access_token(
        subject="viewer@panthera.sec",
        username="viewer_test",
        role=UserRole.VIEWER.value,
        permissions=ROLE_PERMISSIONS[UserRole.VIEWER],
    )
    return {"Authorization": f"Bearer {token}"}


def test_reports_catalog_and_rbac(client, viewer_headers):
    res = client.get("/api/v1/reports/catalog")
    assert res.status_code == 200
    data = res.json()
    assert data["total"] >= 30
    assert all(r["allowed"] is True for r in data["reports"])

    v_res = client.get("/api/v1/reports/catalog", headers=viewer_headers)
    assert v_res.status_code == 200
    by_key = {r["key"]: r for r in v_res.json()["reports"]}
    assert by_key["audit_logs"]["allowed"] is False
    assert by_key["iam_users"]["allowed"] is False
    assert by_key["grc_controls"]["allowed"] is True

    # Viewer forbidden on restricted exports
    assert client.get("/api/v1/reports/export/audit_logs?format=csv", headers=viewer_headers).status_code == 403
    assert client.get("/api/v1/reports/export/iam_users?format=json", headers=viewer_headers).status_code == 403


def test_executive_report_all_formats(client):
    for fmt, expected_ct in [
        ("html", "text/html"),
        ("markdown", "text/markdown"),
        ("json", "application/json"),
        ("csv", "text/csv"),
    ]:
        r = client.get(f"/api/v1/dashboard/report?format={fmt}")
        assert r.status_code == 200, f"failed format={fmt}"
        assert expected_ct in r.headers["content-type"]
        assert len(r.content) > 50

    html_body = client.get("/api/v1/dashboard/report?format=html").text
    assert "window.print()" in html_body
    assert "Matriz dos 9 Critérios" in html_body

    j = client.get("/api/v1/dashboard/report?format=json").json()
    assert "nine_criteria" in j
    assert "audit_chain_integrity" in j
    assert "autonomous_agents" in j


def test_unified_exports_and_no_secret_leak(client):
    for key in [
        "grc_controls",
        "grc_risks",
        "incidents",
        "devices",
        "detection_rules",
        "threat_intel",
        "vulnerabilities",
        "pentest_findings",
        "offensive_scans",
        "threat_models",
        "csma_identities",
        "csma_ocsf",
        "csma_policies",
        "zero_trust",
        "ai_agents",
        "pqc_assets",
        "sase_policies",
        "devsecops_runs",
        "ctem_assets",
        "itdr_events",
        "awareness",
        "resilience",
        "itsm_tickets",
        "dispatch_history",
        "iam_users",
        "sod_matrix",
        "autonomous_agents",
        "academy_progress",
        "connectors",
        "ingest_history",
        "audit_logs",
    ]:
        r_csv = client.get(f"/api/v1/reports/export/{key}?format=csv")
        assert r_csv.status_code == 200, f"CSV failed for {key}"
        assert r_csv.content.startswith(b"\xef\xbb\xbf"), f"Missing UTF-8 BOM for {key}"

        r_json = client.get(f"/api/v1/reports/export/{key}?format=json")
        assert r_json.status_code == 200, f"JSON failed for {key}"
        assert "records" in r_json.json()

        r_html = client.get(f"/api/v1/reports/export/{key}?format=html")
        assert r_html.status_code == 200, f"HTML failed for {key}"
        assert "window.print()" in r_html.text

    # Ensure password hashes never appear in iam_users export
    users_text = client.get("/api/v1/reports/export/iam_users?format=json").text
    assert "hashed_password" not in users_text

    # Legacy route enhancements
    assert client.get("/api/v1/grc/risks/export?format=csv").status_code == 200
    assert client.get("/api/v1/grc/export?format=html").status_code == 200
    assert client.get("/api/v1/audit/export?format=json&resource_type=USER").status_code == 200
    assert client.get("/api/v1/reports/export/nonexistent_report").status_code == 404


def test_csv_ingest_templates(client):
    for src in ["grc_controls", "stix_ioc", "ctem", "itdr", "sase", "awareness", "resilience"]:
        r = client.get(f"/api/v1/reports/csv-template/{src}")
        assert r.status_code == 200
        assert r.content.startswith(b"\xef\xbb\xbf")
    assert client.get("/api/v1/reports/csv-template/unknown").status_code == 404


def test_academy_certificate_download(client):
    code = "CRS-SASE-02"
    pre = client.get(f"/api/v1/academy/courses/{code}/certificate")
    assert pre.status_code == 400

    detail = client.get(f"/api/v1/academy/courses/{code}").json()
    from app.services.academy_seed import ACADEMY_COURSES
    seed_course = next(c for c in ACADEMY_COURSES if c["course_code"] == code)
    answers = [q["correct_index"] for q in seed_course["quiz"]]
    assert len(answers) == len(detail["quiz"])

    sub = client.post(f"/api/v1/academy/courses/{code}/submit-quiz", json={"answers": answers})
    assert sub.status_code == 200
    cert_code = sub.json()["certificate_code"]
    assert cert_code and cert_code.startswith("CERT-PO-")

    cert = client.get(f"/api/v1/academy/courses/{code}/certificate")
    assert cert.status_code == 200
    assert "text/html" in cert.headers["content-type"]
    assert cert_code in cert.text
    assert "window.print()" in cert.text
