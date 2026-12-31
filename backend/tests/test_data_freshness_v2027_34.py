import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_global_data_freshness_and_credibility_v2027_34(client):
    # All 12/12 sectors & 6/6 entity categories represented in live portfolio
    orgs = client.get("/api/v1/organizations/").json()
    assert len(orgs) >= 12
    categories = {o["entity_category"] for o in orgs}
    assert {"corporate", "government", "nonprofit", "university", "school", "defense_aerospace"}.issubset(categories)
    sectors = {o["sector_key"] for o in orgs}
    assert len(sectors) >= 12

    # MITRE ATT&CK v16.1 with all 14 official Enterprise tactics
    mitre = client.get("/api/v1/offensive/mitre-matrix-summary").json()
    assert "v16.1" in mitre["mitre_version"]
    assert len(mitre["tactics_breakdown"]) >= 14

    # No empty-string SHA-256 hash or fictional CVE-2026-9912
    iocs = client.get("/api/v1/defensive/threat-intel").json()
    assert len(iocs) >= 10
    assert not any(i["value"].startswith("e3b0c442") for i in iocs)
    for i in iocs:
        if i["value"] == "185.220.101.44":
            assert "FIN7" not in (i["threat_actor"] or "")

    vulns = client.get("/api/v1/offensive/exposure-vulnerabilities").json()
    assert len(vulns) >= 12
    cve_ids = {v["cve_id"] for v in vulns}
    assert "CVE-2026-9912" not in cve_ids
    assert {"CVE-2024-3400", "CVE-2023-4966", "CVE-2024-1709", "CVE-2025-24813"}.issubset(cve_ids)

    # Enriched GRC controls, detection rules, threat models, pentest findings & alerts
    assert len(client.get("/api/v1/grc/controls").json()) >= 24
    assert len(client.get("/api/v1/defensive/detection-rules").json()) >= 10
    assert len(client.get("/api/v1/offensive/threat-models").json()) >= 5
    assert len(client.get("/api/v1/offensive/pentest-findings").json()) >= 6
    alerts = client.get("/api/v1/regulatory/alerts").json()
    assert alerts["total"] >= 4
