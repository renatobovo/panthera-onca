import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_arch_lab_blueprints_and_editions(client):
    bp = client.get("/api/v1/arch-lab/blueprints")
    assert bp.status_code == 200
    data_bp = bp.json()
    assert data_bp["total"] == 26
    assert data_bp["total_catalog"] == 26
    keys = {b["key"] for b in data_bp["blueprints"]}
    assert {"defense_aerospace", "open_finance", "agritech_iot", "energy_smart_grid", "pharma_biotech", "supranational_diplomacy"}.issubset(keys)
    # Confirm full UN ISIC A-U section coverage
    isic_roots = {b["isic_code"].split("-")[0] for b in data_bp["blueprints"]}
    assert set("ABCDEFGHIJKLMNOPQRSTU").issubset(isic_roots)
    # Filter support
    filt = client.get("/api/v1/arch-lab/blueprints?industry_group=industry_infra").json()
    assert filt["total"] >= 5
    q_res = client.get("/api/v1/arch-lab/blueprints?q=HIPAA").json()
    assert any(b["key"] == "hospital_iomt" for b in q_res["blueprints"])

    ed = client.get("/api/v1/arch-lab/editions")
    assert ed.status_code == 200
    data = ed.json()
    assert len(data["editions"]) == 2
    assert {e["key"] for e in data["editions"]} == {"open", "enterprise"}
    assert len(data["comparison"]) >= 6


def test_arch_lab_analyze_stride_and_privacy_by_design(client):
    # Minimal controls -> lower score & LGPD Art. 14 flagged for K-12 children data
    res_low = client.post("/api/v1/arch-lab/analyze", json={
        "solution_name": "Portal Escolar Teste",
        "description": "Sistema K-12 com dados de alunos menores e pais na internet.",
        "architecture_type": "Web/SaaS",
        "hyperscalers": ["GCP", "AWS"],
        "data_classification": "Sensitive/Children-Art.14",
        "exposure": "Internet-Facing",
        "controls_enabled": ["tls13"],
    })
    assert res_low.status_code == 200
    low = res_low.json()
    assert low["security_by_design_score"] < 40
    assert any("Art. 14" in n for n in low["lgpd_applicability"])
    assert len(low["stride_threats"]) == 6
    assert len(low["privacy_by_design_principles"]) == 7
    assert len(low["remediation_roadmap"]) >= 5
    assert "recommended_controls" in low

    # Strong controls -> high score
    res_hi = client.post("/api/v1/arch-lab/analyze", json={
        "solution_name": "API Bancária Blindada",
        "description": "Gateway Pix com mTLS, Passkey FIDO2, KMS, WAF, backup imutável e minimização LGPD.",
        "architecture_type": "Microservices/API",
        "hyperscalers": ["AWS"],
        "data_classification": "Confidential",
        "exposure": "Internet-Facing",
        "controls_enabled": [
            "passkey_fido2", "sso_oidc", "mtls", "tls13", "kms_aes256",
            "waf_edge", "immutable_backup", "rbac_sod", "audit_sha256",
            "data_minimization", "consent_lgpd",
        ],
    })
    assert res_hi.status_code == 200
    hi = res_hi.json()
    assert hi["security_by_design_score"] >= 95
    assert hi["privacy_by_design_score"] >= 95
    assert "AGT-OPS-AWS-01" in hi["recommended_operators"]

    # Markdown dossier export
    md = client.post("/api/v1/arch-lab/export-md", json={
        "solution_name": "Copiloto RAG",
        "description": "SaaS corporativo com IA generativa e busca vetorial.",
        "architecture_type": "AI/LLM/RAG",
        "hyperscalers": ["Azure"],
        "data_classification": "Personal/LGPD",
        "exposure": "Internet-Facing",
        "controls_enabled": ["sso_oidc", "tls13", "ai_guardrails"],
    })
    assert md.status_code == 200
    assert "STRIDE Threat Matrix" in md.text
    assert "Privacy by Design" in md.text
