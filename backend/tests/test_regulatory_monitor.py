import uuid

import pytest
from fastapi.testclient import TestClient

from app.core.database import SessionLocal
from app.core.rbac import ROLE_PERMISSIONS, UserRole
from app.core.security import create_access_token
from app.main import app
from app.models.regulatory import RegulatoryAlert, RegulatoryBaseline, RegulatorySyncRun, RegulatoryWatchlistSource


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def _hdr(username: str, role: UserRole):
    token = create_access_token(
        subject=f"{username}@panthera.sec",
        username=username,
        role=role.value,
        permissions=ROLE_PERMISSIONS[role],
    )
    return {"Authorization": f"Bearer {token}"}


def test_watchlist_sources_and_ssrf_guard(client):
    admin_hdr = _hdr("admin", UserRole.ADMIN)
    sr = client.get("/api/v1/regulatory/sources", headers=admin_hdr)
    assert sr.status_code == 200
    assert sr.json()["total"] >= 10
    codes = {s["source_code"] for s in sr.json()["sources"]}
    assert {"SRC-BR-ANPD", "SRC-BR-BACEN", "SRC-US-NIST", "SRC-US-CISA", "SRC-EU-ENISA", "SRC-GLB-AIRGAP"}.issubset(codes)

    # Air-gap drop poll returns honest airgap_manual status
    poll = client.post("/api/v1/regulatory/sources/SRC-GLB-AIRGAP/poll", headers=admin_hdr)
    assert poll.status_code == 200
    assert poll.json()["status"] == "airgap_manual"

    # SSRF guard blocks metadata & private URLs
    bad = client.post("/api/v1/regulatory/sources", headers=admin_hdr, json={
        "source_code": "SRC-SSRF-TEST",
        "name": "Bad Source",
        "authority": "Bad",
        "feed_url": "http://169.254.169.254/latest/meta-data",
    })
    assert bad.status_code == 400


def test_xml_rss_ingest_xxe_block_and_alert_adoption(client):
    admin_hdr = _hdr("admin", UserRole.ADMIN)
    tag = uuid.uuid4().hex[:5].upper()
    adopted_code = None
    alert_codes = []

    try:
        # 1. XXE payload MUST be rejected
        xxe = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><rss><channel><item><title>&xxe;</title></item></channel></rss>'
        bad = client.post("/api/v1/regulatory/feed/ingest-xml", headers=admin_hdr, json={
            "source_label": "XXE Test",
            "xml_content": xxe,
        })
        assert bad.status_code == 400

        # 2. Valid RSS 2.0 bulletin creates deduplicated RegulatoryAlert with SLA detection
        rss = f"""<rss version="2.0"><channel><title>ENISA Test</title>
        <item>
          <title>Mandatory NIS2 24h Incident Rule Update {tag}</title>
          <link>https://www.enisa.europa.eu</link>
          <description>Mandatory initial notification within 24h and SBOM CycloneDX.</description>
          <pubDate>2026-12-31</pubDate>
        </item></channel></rss>"""
        ok1 = client.post("/api/v1/regulatory/feed/ingest-xml", headers=admin_hdr, json={
            "source_label": f"ENISA Test {tag}",
            "xml_content": rss,
            "region": "EU",
            "sectors_csv": "finance,technology",
        })
        assert ok1.status_code == 201
        assert ok1.json()["alerts_created"] == 1

        # Re-ingesting same bulletin creates 0 duplicates
        ok2 = client.post("/api/v1/regulatory/feed/ingest-xml", headers=admin_hdr, json={
            "source_label": f"ENISA Test {tag}",
            "xml_content": rss,
            "region": "EU",
        })
        assert ok2.status_code == 201
        assert ok2.json()["alerts_created"] == 0

        # Locate alert and adopt it into a RegulatoryBaseline
        al_res = client.get("/api/v1/regulatory/alerts?region=EU", headers=admin_hdr)
        assert al_res.status_code == 200
        match = next(a for a in al_res.json()["alerts"] if tag in a["title"])
        alert_codes.append(match["alert_code"])
        assert match["detected_sla"] is not None

        adopt = client.post(f"/api/v1/regulatory/alerts/{match['alert_code']}/status", headers=admin_hdr, json={"status": "adopted"})
        assert adopt.status_code == 200
        assert adopt.json()["status"] == "adopted"
        adopted_code = adopt.json()["baseline_code"]
    finally:
        db = SessionLocal()
        try:
            if adopted_code:
                db.query(RegulatoryBaseline).filter(RegulatoryBaseline.baseline_code == adopted_code).delete(synchronize_session=False)
            if alert_codes:
                db.query(RegulatoryAlert).filter(RegulatoryAlert.alert_code.in_(alert_codes)).delete(synchronize_session=False)
            db.query(RegulatorySyncRun).filter(RegulatorySyncRun.source_label.like(f"ENISA Test {tag}%")).delete(synchronize_session=False)
            db.commit()
        finally:
            db.close()
