import base64
import hashlib
import hmac
import json
import re
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from fastapi.testclient import TestClient

from app.core.classification import auto_classify_payload, can_role_access_classification, normalize_classification
from app.core.database import SessionLocal
from app.core.rbac import ROLE_PERMISSIONS, UserRole
from app.core.security import create_access_token
from app.main import app
from app.models.defensive import SecurityIncident
from app.models.grc import GRCControl, GRCRisk
from app.models.platform_pillars import CTEMAsset, DevSecOpsPipelineRun, IngestionRecord
from app.services.artifact_signature_service import canonical_artifact_bytes, verify_artifact_signature

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def _auth_header(username: str, role: UserRole):
    token = create_access_token(
        subject=f"{username}@panthera.sec",
        username=username,
        role=role.value,
        permissions=ROLE_PERMISSIONS[role],
    )
    return {"Authorization": f"Bearer {token}"}


def test_air_gapped_frontend_and_strict_csp(client):
    html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    # Zero external script CDN tags
    script_srcs = re.findall(r'<script[^>]+src="([^"]+)"', html)
    assert script_srcs, "Expected local vendor scripts"
    for src in script_srcs:
        assert not src.startswith(("http://", "https://", "//")), f"External script found: {src}"

    # Vendor manifest matches actual files and SRI SHA-384 hashes
    manifest = json.loads((ROOT / "frontend" / "vendor" / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["external_cdn_required"] is False
    for lib in manifest["libraries"]:
        fpath = ROOT / "frontend" / "vendor" / lib["file"]
        assert fpath.exists(), f"Missing vendored file: {fpath}"
        data = fpath.read_bytes()
        assert hashlib.sha256(data).hexdigest() == lib["sha256"]
        sri = "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode()
        assert sri == lib["sri_sha384"]
        assert sri in html, f"SRI hash missing in index.html for {lib['file']}"

    # Webcam defaults to zero-network air-gapped mode
    webcam_js = (ROOT / "frontend" / "spatial_webcam.js").read_text(encoding="utf-8")
    assert "allowExternalMediaPipe: false" in webcam_js

    # CSP strictly forbids external CDNs
    res = client.get("/health")
    csp = res.headers.get("Content-Security-Policy", "")
    assert "cdn.tailwindcss.com" not in csp
    assert "unpkg.com" not in csp
    assert "cdn.jsdelivr.net" not in csp
    assert "storage.googleapis.com" not in csp
    assert "connect-src 'self'" in csp


def test_defense_aerospace_sector_profile_and_arch_lab(client):
    admin_hdr = _auth_header("admin", UserRole.ADMIN)
    sec_res = client.get("/api/v1/organizations/sectors")
    assert sec_res.status_code == 200
    defense = next(s for s in sec_res.json()["sectors"] if s["sector_key"] == "defense_aerospace")
    fw_blob = " ".join(defense["frameworks"])
    for req in ("CMMC 2.0", "NIST SP 800-171", "DO-326A", "ITAR", "AS9100D"):
        assert req in fw_blob
    assert len(defense["itar_ear_checklist"]) >= 6
    assert len(defense["special_controls"]) >= 8
    assert "NÃO substitui" in defense["readiness_disclaimer"]

    # Create & specialize a defense/aerospace org, then clean up
    code = f"ORG-DEF-{uuid.uuid4().hex[:5].upper()}"
    try:
        cr = client.post("/api/v1/organizations/", headers=admin_hdr, json={
            "org_code": code,
            "name": "AeroDefensa Teste S.A.",
            "entity_category": "defense_aerospace",
            "sector_key": "defense_aerospace",
            "auto_apply_specialization": True,
        })
        assert cr.status_code == 201
        assert cr.json()["specialization"]["controls_created"] == 8
    finally:
        client.delete(f"/api/v1/organizations/{code}", headers=admin_hdr)
        db = SessionLocal()
        try:
            db.query(GRCControl).filter(GRCControl.control_id.like(f"{code}-%")).delete(synchronize_session=False)
            db.query(GRCRisk).filter(GRCRisk.risk_code.like(f"{code}-%")).delete(synchronize_session=False)
            db.query(CTEMAsset).filter(CTEMAsset.asset_code.like(f"{code}-%")).delete(synchronize_session=False)
            db.commit()
        finally:
            db.close()

    # Arch Lab Defense / Air-Gapped CUI analysis
    bad = client.post("/api/v1/arch-lab/analyze", json={
        "solution_name": "Bancada Aviônica Sem Controles",
        "description": "Sistema CUI ITAR isolado sem assinatura SBOM nem controle de exportação.",
        "architecture_type": "Hybrid TI/OT",
        "hyperscalers": ["On-Prem"],
        "data_classification": "CUI",
        "exposure": "Air-Gapped",
        "controls_enabled": ["tls13"],
    }).json()
    assert bad["security_by_design_score"] < 40
    assert any("CMMC" in n for n in bad["lgpd_applicability"])
    assert any("ITAR" in n for n in bad["lgpd_applicability"])

    good = client.post("/api/v1/arch-lab/analyze", json={
        "solution_name": "Sistema Aviônico Blindado",
        "description": "Plataforma soberana CUI air-gapped com SBOM assinado e controle ITAR/EAR.",
        "architecture_type": "Hybrid TI/OT",
        "hyperscalers": ["On-Prem"],
        "data_classification": "CUI",
        "exposure": "Air-Gapped",
        "controls_enabled": [
            "passkey_fido2", "mtls", "tls13", "kms_aes256", "pqc_ready",
            "immutable_backup", "rbac_sod", "audit_sha256", "sbom_signature",
            "air_gapped_assets", "export_control_gate", "data_minimization",
        ],
    }).json()
    assert good["security_by_design_score"] >= 95
    assert good["mitigated_count"] == good["total_threats"]


def test_classification_policy_and_abac_helpers():
    assert normalize_classification("itar/ear") == "Restricted"
    assert normalize_classification("cui") == "CUI"
    assert normalize_classification("public") == "Public"
    assert auto_classify_payload("sbom", "avionics DO-326A firmware") == "Restricted"
    assert auto_classify_payload("xdr", "cmmc dfars host") == "CUI"
    assert auto_classify_payload("xdr", "regular web log") == "Internal"
    assert can_role_access_classification("ciso", [], "Restricted") is True
    assert can_role_access_classification("viewer", ["dashboard:read"], "Restricted") is False
    assert can_role_access_classification("viewer", ["dashboard:read"], "CUI") is False
    assert can_role_access_classification("viewer", ["dashboard:read"], "Internal") is True


def test_artifact_signature_verification_algorithms():
    sbom = {
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"name": f"aero/fcs-{uuid.uuid4().hex[:6]}"}},
        "components": [{"name": "rtos-core", "version": "2.4.1"}],
        "vulnerabilities": [],
    }
    canon = canonical_artifact_bytes(sbom)
    digest_bytes = hashlib.sha256(canon).digest()

    # 1. Unsigned is never faked as verified
    unsigned = verify_artifact_signature(sbom)
    assert unsigned["verified"] is False
    assert unsigned["status"] == "unsigned"

    # 2. Ed25519 valid & tampered & missing key
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_pub_pem = ed_priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    ed_sig_b64 = base64.b64encode(ed_priv.sign(canon)).decode()

    ok_ed = verify_artifact_signature(sbom, {"algorithm": "Ed25519", "signature": ed_sig_b64, "public_key_pem": ed_pub_pem})
    assert ok_ed["verified"] is True
    assert ok_ed["status"] == "verified"
    assert ok_ed["signer_fingerprint"].startswith("sha256:")

    no_key = verify_artifact_signature(sbom, {"algorithm": "Ed25519", "signature": ed_sig_b64})
    assert no_key["verified"] is False
    assert no_key["status"] == "unverified_missing_key"

    tampered = dict(sbom, components=[{"name": "rtos-core", "version": "2.4.2-evil"}])
    bad_ed = verify_artifact_signature(tampered, {"algorithm": "Ed25519", "signature": ed_sig_b64, "public_key_pem": ed_pub_pem})
    assert bad_ed["verified"] is False
    assert bad_ed["status"] == "invalid"

    # 3. ECDSA P-256 Cosign/Sigstore bundle format
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_pub_pem = ec_priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    ec_sig_b64 = base64.b64encode(ec_priv.sign(canon, ec.ECDSA(hashes.SHA256()))).decode()
    cosign_bundle = {
        "cosign_bundle": {
            "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
            "messageSignature": {
                "messageDigest": {"algorithm": "SHA2_256", "digest": base64.b64encode(digest_bytes).decode()},
                "signature": ec_sig_b64,
            },
            "verificationMaterial": {"publicKey": {"hint": "cosign-aero-ci"}},
        },
        "public_key_pem": ec_pub_pem,
    }
    ok_ec = verify_artifact_signature(sbom, cosign_bundle)
    assert ok_ec["verified"] is True
    assert ok_ec["format"] == "sigstore_cosign_bundle"
    assert ok_ec["digest_match"] is True

    # 4. RSA-PSS-SHA256
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pub_pem = rsa_priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    rsa_sig_b64 = base64.b64encode(
        rsa_priv.sign(canon, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    ).decode()
    ok_rsa = verify_artifact_signature(sbom, {"algorithm": "RSA-PSS-SHA256", "signature": rsa_sig_b64, "public_key_pem": rsa_pub_pem})
    assert ok_rsa["verified"] is True

    # 5. HMAC-SHA256 (only when explicit secret provided)
    mac_b64 = base64.b64encode(hmac.new(b"test-shared-secret", canon, hashlib.sha256).digest()).decode()
    ok_mac = verify_artifact_signature(sbom, {"algorithm": "HMAC-SHA256", "signature": mac_b64, "hmac_secret": "test-shared-secret"})
    assert ok_mac["verified"] is True
    assert ok_mac["algorithm"] == "HMAC-SHA256"


def test_ingest_sbom_classification_and_tamper_blocks_gate(client):
    admin_hdr = _auth_header("admin", UserRole.ADMIN)
    tag = uuid.uuid4().hex[:6].upper()
    repo = f"aero/nav-firmware-{tag}"
    sbom = {
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"name": repo}},
        "components": [{"name": "nav-lib", "version": "1.0.0"}],
        "vulnerabilities": [],
    }
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    good_sig = base64.b64encode(priv.sign(canonical_artifact_bytes(sbom))).decode()

    batch_ids = []
    try:
        # Check classifications endpoint
        cls_res = client.get("/api/v1/ingest/classifications")
        assert cls_res.status_code == 200
        assert [c["level"] for c in cls_res.json()["classifications"]] == ["Public", "Internal", "CUI", "Restricted"]

        # Valid signed Restricted SBOM -> Passed gate
        r_ok = client.post("/api/v1/ingest/telemetry", headers=admin_hdr, json={
            "source_type": "sbom",
            "source_vendor": f"CosignTest-{tag}",
            "data_classification": "Restricted",
            "payload": sbom,
            "signature_bundle": {"algorithm": "Ed25519", "signature": good_sig, "public_key_pem": pub_pem},
        })
        assert r_ok.status_code == 201
        d_ok = r_ok.json()
        batch_ids.append(d_ok["batch_id"])
        assert d_ok["data_classification"] == "Restricted"
        assert d_ok["signature_verification"]["verified"] is True

        # Tampered SBOM -> INVALID signature forces Blocked gate & creates Critical incident
        tampered_sbom = dict(sbom, components=[{"name": "nav-lib", "version": "1.0.0-backdoor"}])
        r_bad = client.post("/api/v1/ingest/telemetry", headers=admin_hdr, json={
            "source_type": "sbom",
            "source_vendor": f"CosignBad-{tag}",
            "data_classification": "Restricted",
            "payload": tampered_sbom,
            "auto_correlate": True,
            "signature_bundle": {"algorithm": "Ed25519", "signature": good_sig, "public_key_pem": pub_pem},
        })
        assert r_bad.status_code == 201
        d_bad = r_bad.json()
        batch_ids.append(d_bad["batch_id"])
        assert d_bad["signature_verification"]["status"] == "invalid"
        assert d_bad["correlated_incidents_created"] >= 1

        # Verify viewer sees REDACTED summary for Restricted batch, while admin & auditor see full summary
        aud_hdr = _auth_header("auditor_test", UserRole.GRC_AUDITOR)
        viewer_hdr = _auth_header("viewer_test", UserRole.VIEWER)
        h_adm = client.get("/api/v1/ingest/history?data_classification=Restricted", headers=admin_hdr).json()
        assert any(x["batch_id"] == d_ok["batch_id"] and "REDACTED" not in x["summary"] for x in h_adm)
        h_aud = client.get("/api/v1/ingest/history?data_classification=Restricted", headers=aud_hdr).json()
        assert any(x["batch_id"] == d_ok["batch_id"] and "REDACTED" not in x["summary"] for x in h_aud)
        h_view = client.get("/api/v1/ingest/history?data_classification=Restricted", headers=viewer_hdr).json()
        assert any(x["batch_id"] == d_ok["batch_id"] and "REDACTED" in x["summary"] for x in h_view)

        # Dedicated verify endpoint
        v_res = client.post("/api/v1/ingest/verify-artifact", headers=admin_hdr, json={
            "payload": sbom,
            "data_classification": "CUI",
            "signature_bundle": {"algorithm": "Ed25519", "signature": good_sig, "public_key_pem": pub_pem},
        })
        assert v_res.status_code == 200
        assert v_res.json()["verified"] is True
        assert v_res.json()["data_classification"] == "CUI"

        # Confirm DB gate enforcement
        db = SessionLocal()
        try:
            runs = db.query(DevSecOpsPipelineRun).filter(DevSecOpsPipelineRun.repository == repo).all()
            statuses = {r.signature_status: r.gate_status for r in runs}
            assert statuses.get("verified") == "Passed"
            assert statuses.get("invalid") == "Blocked"
        finally:
            db.close()
    finally:
        db = SessionLocal()
        try:
            if batch_ids:
                db.query(IngestionRecord).filter(IngestionRecord.batch_id.in_(batch_ids)).delete(synchronize_session=False)
            db.query(DevSecOpsPipelineRun).filter(DevSecOpsPipelineRun.repository == repo).delete(synchronize_session=False)
            db.query(SecurityIncident).filter(SecurityIncident.affected_asset.like(f"CosignBad-{tag}%")).delete(synchronize_session=False)
            db.commit()
        finally:
            db.close()
