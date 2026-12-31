import json
import uuid

import pytest
from fastapi.testclient import TestClient

from app.core.database import SessionLocal
from app.core.rbac import ROLE_PERMISSIONS, UserRole
from app.core.security import create_access_token
from app.main import app
from app.models.defensive import SecurityIncident, ThreatIntelIndicator
from app.models.platform_pillars import ITDRThreatEvent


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


def test_harvest_discoveries_dedup_and_safety_filters(client):
    admin_hdr = _hdr("admin", UserRole.ADMIN)
    tag = uuid.uuid4().hex[:6].upper()
    pub_ip = "93.184.216.34"
    priv_ip = "10.99.88.77"
    evil_hash = ("ab" * 32)
    inc_num = f"INC-TI-{tag}"
    itdr_code = f"ITDR-TI-{tag}"
    added_values = []

    db = SessionLocal()
    try:
        db.add(SecurityIncident(
            incident_number=inc_num,
            title=f"C2 Callback detected {tag}",
            severity="Critical",
            status="Triage",
            affected_asset="APP-01",
            mitre_technique="T1071",
            description=f"Outbound C2 to {pub_ip} and internal {priv_ip}; payload sha256 {evil_hash}",
        ))
        db.add(ITDRThreatEvent(
            event_code=itdr_code,
            identity_principal=f"bot-{tag}",
            identity_type="API Key",
            threat_type="Token Hijacking",
            severity="Critical",
            source_ip=pub_ip,
            risk_score=95.0,
        ))
        db.commit()

        # Summary sees pending discoveries
        sum_res = client.get("/api/v1/threat-intel-hub/summary", headers=admin_hdr)
        assert sum_res.status_code == 200
        assert sum_res.json()["pending_discoveries_count"] >= 2

        # Dry-run never mutates ThreatIntelIndicator
        dry = client.post("/api/v1/threat-intel-hub/harvest", headers=admin_hdr, json={
            "dry_run": True,
            "include_internal_ips": False,
            "tlp": "TLP:AMBER",
        })
        assert dry.status_code == 200
        vals_dry = {x["value"] for x in dry.json()["new_iocs"]}
        assert pub_ip in vals_dry and evil_hash in vals_dry
        assert priv_ip not in vals_dry  # Safety filter blocks RFC1918!

        # Real harvest persists & tags TLP:AMBER
        real = client.post("/api/v1/threat-intel-hub/harvest", headers=admin_hdr, json={
            "dry_run": False,
            "include_internal_ips": False,
            "tlp": "TLP:AMBER",
        })
        assert real.status_code == 200
        added_values = [x["value"] for x in real.json()["new_iocs"]]
        assert pub_ip in added_values and evil_hash in added_values

        # Re-running harvest is strictly idempotent (0 duplicates)
        again = client.post("/api/v1/threat-intel-hub/harvest", headers=admin_hdr, json={
            "dry_run": False,
            "tlp": "TLP:AMBER",
        })
        assert again.status_code == 200
        assert again.json()["new_iocs_count"] == 0

        # Export STIX 2.1 bundle
        stix = client.get("/api/v1/threat-intel-hub/export/stix21?tlp=TLP:AMBER", headers=admin_hdr)
        assert stix.status_code == 200
        assert stix.headers.get("X-Panthera-Bundle-SHA256")
        bundle = json.loads(stix.text)
        assert bundle["type"] == "bundle"
        assert any(o["type"] == "marking-definition" and o["name"] == "TLP:AMBER" for o in bundle["objects"])
        assert any(o.get("pattern") == f"[ipv4-addr:value = '{pub_ip}']" for o in bundle["objects"])
        assert any(o.get("pattern") == f"[file:hashes.'SHA-256' = '{evil_hash}']" for o in bundle["objects"])

        # Export MISP event & CSV & TAXII 2.1 collections
        misp = client.get("/api/v1/threat-intel-hub/export/misp?tlp=TLP:GREEN", headers=admin_hdr)
        assert misp.status_code == 200
        assert len(json.loads(misp.text)["Event"]["Attribute"]) >= 2

        csv_res = client.get("/api/v1/threat-intel-hub/export/csv", headers=admin_hdr)
        assert csv_res.status_code == 200 and pub_ip in csv_res.text

        taxii_col = client.get("/api/v1/threat-intel-hub/taxii2/collections/", headers=admin_hdr)
        assert taxii_col.status_code == 200
        assert taxii_col.json()["collections"][0]["id"] == "panthera-global"

        taxii_obj = client.get("/api/v1/threat-intel-hub/taxii2/collections/panthera-global/objects/", headers=admin_hdr)
        assert taxii_obj.status_code == 200
        assert len(taxii_obj.json()["objects"]) >= 2

        # Publish local package succeeds & blocks SSRF webhook
        pub_ok = client.post("/api/v1/threat-intel-hub/publish", headers=admin_hdr, json={"format": "stix21", "tlp": "TLP:AMBER"})
        assert pub_ok.status_code == 200
        assert pub_ok.json()["dispatch_status"] == "packaged_local"

        pub_ssrf = client.post("/api/v1/threat-intel-hub/publish", headers=admin_hdr, json={
            "format": "stix21",
            "target_webhook_url": "http://169.254.169.254/latest/meta-data",
        })
        assert pub_ssrf.status_code == 400
    finally:
        if added_values:
            db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.value.in_(added_values)).delete(synchronize_session=False)
        db.query(SecurityIncident).filter(SecurityIncident.incident_number == inc_num).delete(synchronize_session=False)
        db.query(ITDRThreatEvent).filter(ITDRThreatEvent.event_code == itdr_code).delete(synchronize_session=False)
        db.commit()
        db.close()
