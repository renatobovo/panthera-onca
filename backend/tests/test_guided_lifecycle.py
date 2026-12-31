import base64
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from app.core.database import SessionLocal
from app.core.rbac import ROLE_PERMISSIONS, UserRole
from app.core.security import create_access_token
from app.main import app
from app.models.defensive import SecurityIncident
from app.models.governance_ops import ITSMTicket
from app.models.platform_pillars import DevSecOpsPipelineRun, ITDRThreatEvent, IngestionRecord
from app.services.artifact_signature_service import canonical_artifact_bytes
from app.services.guided_lifecycle_service import detect_source_type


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


def test_smart_format_auto_detection():
    assert detect_source_type({"runs": [{"tool": {"driver": {"name": "Semgrep"}}}]})[0] == "sarif"
    assert detect_source_type({"bomFormat": "CycloneDX", "components": [], "vulnerabilities": []})[0] == "sbom"
    assert detect_source_type({"type": "bundle", "objects": []})[0] == "stix_ioc"
    assert detect_source_type({"identity_principal": "bot", "threat_type": "Token Hijacking"})[0] == "itdr"
    assert detect_source_type({"policy_code": "SSE-1", "component": "SWG"})[0] == "sase"
    assert detect_source_type({"asset_code": "AST-1", "ctem_stage": "Discovery"})[0] == "ctem"
    assert detect_source_type({"backup_immutable": True, "rto_target_minutes": 60})[0] == "resilience"


def test_guided_checklist_auto_ingest_contain_and_remediate(client):
    admin_hdr = _hdr("admin", UserRole.ADMIN)
    tag = uuid.uuid4().hex[:6].upper()
    repo = f"guided/aero-{tag}"
    inc_num = f"INC-GL-{tag}"
    itdr_code = f"ITDR-GL-{tag}"
    batch_id = None

    sbom = {
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"name": repo}},
        "components": [{"name": "core-lib", "version": "1.0.0"}],
        "vulnerabilities": [],
    }
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    bad_sig = base64.b64encode(b"z" * 64).decode()

    db = SessionLocal()
    try:
        # 1. Checklist endpoint works
        chk = client.get("/api/v1/guided/checklist", headers=admin_hdr)
        assert chk.status_code == 200
        assert chk.json()["total_steps"] == 6

        # 2. Smart auto-ingest detects CycloneDX SBOM, flags invalid signature & blocks gate
        ing = client.post("/api/v1/guided/auto-ingest", headers=admin_hdr, json={
            "source_vendor": f"GuidedTest-{tag}",
            "source_type": "auto",
            "data_classification": "CUI",
            "payload": sbom,
            "signature_bundle": {"algorithm": "Ed25519", "signature": bad_sig, "public_key_pem": pub_pem},
        })
        assert ing.status_code == 201
        d_ing = ing.json()
        assert d_ing["detected_source_type"] == "sbom"
        assert d_ing["ingest_result"]["signature_verification"]["status"] == "invalid"
        batch_id = d_ing["ingest_result"]["batch_id"]

        # Seed a critical open incident & ITDR threat
        db.add(SecurityIncident(
            incident_number=inc_num,
            title=f"Guided Test Breach {tag}",
            severity="Critical",
            status="Triage",
            affected_asset=repo,
            description=f"Test incident {tag}",
        ))
        db.add(ITDRThreatEvent(
            event_code=itdr_code,
            identity_principal=f"svc-gl-{tag}",
            identity_type="API Key",
            threat_type="Credential Theft",
            severity="Critical",
            response_status="Detected",
            risk_score=96.0,
        ))
        db.commit()

        # 3. Dry-run never mutates DB state
        dry = client.post("/api/v1/guided/contain-and-remediate", headers=admin_hdr, json={
            "dry_run": True, "open_tickets": True, "harvest_intel": False,
        })
        assert dry.status_code == 200
        assert dry.json()["dry_run"] is True
        assert dry.json()["identified_count"] >= 3
        db.expire_all()
        assert db.query(SecurityIncident).filter(SecurityIncident.incident_number == inc_num).first().status == "Triage"

        # 4. Real execution contains incident, revokes ITDR, and opens ITSM ticket
        exe = client.post("/api/v1/guided/contain-and-remediate", headers=admin_hdr, json={
            "dry_run": False, "open_tickets": True, "harvest_intel": False,
        })
        assert exe.status_code == 200
        assert exe.json()["contained_count"] >= 2
        db.expire_all()
        assert db.query(SecurityIncident).filter(SecurityIncident.incident_number == inc_num).first().status == "Containment"
        assert db.query(ITDRThreatEvent).filter(ITDRThreatEvent.event_code == itdr_code).first().response_status == "Session Revoked"
    finally:
        if batch_id:
            db.query(IngestionRecord).filter(IngestionRecord.batch_id == batch_id).delete(synchronize_session=False)
        db.query(DevSecOpsPipelineRun).filter(DevSecOpsPipelineRun.repository == repo).delete(synchronize_session=False)
        db.query(SecurityIncident).filter(SecurityIncident.incident_number == inc_num).delete(synchronize_session=False)
        db.query(SecurityIncident).filter(SecurityIncident.affected_asset.like(f"GuidedTest-{tag}%")).delete(synchronize_session=False)
        db.query(ITDRThreatEvent).filter(ITDRThreatEvent.event_code == itdr_code).delete(synchronize_session=False)
        db.query(ITSMTicket).filter(ITSMTicket.created_by == "GUIDED-LIFECYCLE").delete(synchronize_session=False)
        db.commit()
        db.close()
