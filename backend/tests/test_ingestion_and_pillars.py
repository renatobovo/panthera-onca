import io

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_nine_criteria_readiness_matrix_and_lgpd(client):
    res = client.get("/api/v1/dashboard/pillars-compliance")
    assert res.status_code == 200
    data = res.json()
    assert data["criteria_total"] == 9
    keys = {c["key"] for c in data["criteria"]}
    assert keys == {
        "zero_trust", "csma", "sase_sse", "devsecops",
        "ctem", "xdr", "itdr", "frameworks_lgpd", "culture_resilience"
    }
    assert data["overall_criteria_score"] > 70.0

    # LGPD present in GRC frameworks summary & dashboard summary
    fw = client.get("/api/v1/grc/frameworks-summary").json()
    assert any("LGPD" in k for k in fw)
    dash = client.get("/api/v1/dashboard/summary").json()
    assert "LGPD" in dash["framework_compliance"]


def test_ingest_formats_and_xdr_correlation(client):
    fmts = client.get("/api/v1/ingest/formats")
    assert fmts.status_code == 200
    assert len(fmts.json()["formats"]) >= 10

    res = client.post(
        "/api/v1/ingest/telemetry",
        json={
            "source_type": "xdr",
            "source_vendor": "Multi-Vendor Test",
            "auto_correlate": True,
            "payload": [
                {
                    "source_tool": "CrowdStrike EDR",
                    "domain": "Endpoint",
                    "actor_principal": "bob@panthera.sec",
                    "target_resource": "CORE-APP-XDR-99",
                    "severity_id": 4,
                    "mitre_technique": "T1059",
                },
                {
                    "source_tool": "Cloudflare WAF",
                    "domain": "Network",
                    "actor_principal": "bob@panthera.sec",
                    "target_resource": "CORE-APP-XDR-99",
                    "severity_id": 4,
                    "mitre_technique": "T1071",
                },
            ],
        },
    )
    assert res.status_code == 201
    data = res.json()
    assert data["records_persisted"] == 2
    assert data["correlated_incidents_created"] >= 1


def test_ingest_sarif_and_cyclonedx_sbom(client):
    sarif_res = client.post(
        "/api/v1/ingest/telemetry",
        json={
            "source_type": "sarif",
            "source_vendor": "Semgrep CI",
            "payload": {
                "repository": "panthera/demo-svc",
                "pipeline_stage": "SAST",
                "runs": [
                    {
                        "tool": {"driver": {"name": "Semgrep"}},
                        "results": [
                            {"level": "error", "properties": {"security-severity": "9.4"}},
                            {"level": "warning"},
                        ],
                    }
                ],
            },
        },
    )
    assert sarif_res.status_code == 201
    runs = client.get("/api/v1/pillars/devsecops").json()
    demo_run = next(r for r in runs if r["repository"] == "panthera/demo-svc")
    assert demo_run["gate_status"] == "Blocked"
    assert demo_run["findings_critical"] == 1

    sbom_res = client.post(
        "/api/v1/ingest/telemetry",
        json={
            "source_type": "sbom",
            "source_vendor": "Syft",
            "payload": {
                "bomFormat": "CycloneDX",
                "metadata": {"component": {"name": "panthera/sbom-svc"}},
                "components": [{"name": "requests", "version": "2.31.0"}, {"name": "urllib3", "version": "2.0.0"}],
                "vulnerabilities": [
                    {"id": "CVE-2026-7777", "description": "SBOM critical flaw", "ratings": [{"severity": "critical", "score": 9.8}]}
                ],
            },
        },
    )
    assert sbom_res.status_code == 201
    assert sbom_res.json()["correlated_incidents_created"] == 1
    vulns = client.get("/api/v1/offensive/exposure-vulnerabilities").json()
    assert any(v["cve_id"] == "CVE-2026-7777" for v in vulns)


def test_ingest_itdr_sase_stix_ctem_awareness_resilience_and_csv(client):
    # ITDR auto-revocation
    itdr = client.post(
        "/api/v1/ingest/telemetry",
        json={
            "source_type": "itdr",
            "source_vendor": "Entra ID",
            "auto_correlate": True,
            "payload": {
                "identity_principal": "carlos.moraes@panthera.sec",
                "identity_type": "Human",
                "threat_type": "Token Hijacking",
                "severity": "Critical",
                "risk_score": 95.0,
            },
        },
    )
    assert itdr.status_code == 201
    assert itdr.json()["correlated_incidents_created"] == 1

    # SASE upsert
    sase = client.post(
        "/api/v1/ingest/telemetry",
        json={
            "source_type": "sase",
            "source_vendor": "Zscaler",
            "payload": {
                "policy_code": "SSE-SWG-TEST",
                "component": "SWG",
                "name": "Test SWG Policy",
                "blocked_threats_24h": 42,
            },
        },
    )
    assert sase.status_code == 201
    assert client.put("/api/v1/pillars/sase/SSE-SWG-TEST", json={"enforcement_mode": "Monitor"}).status_code == 200

    # STIX IoC
    stix = client.post(
        "/api/v1/ingest/telemetry",
        json={
            "source_type": "stix_ioc",
            "source_vendor": "OpenCTI",
            "payload": [
                {"pattern": "[ipv4-addr:value = '198.51.100.200']", "name": "APT-STIX", "confidence": 93, "labels": ["c2"]}
            ],
        },
    )
    assert stix.status_code == 201
    assert stix.json()["records_persisted"] == 1

    # CTEM asset
    ctem = client.post(
        "/api/v1/ingest/telemetry",
        json={
            "source_type": "ctem",
            "source_vendor": "Amass",
            "payload": {"asset_code": "AST-ING-01", "name": "staging-api.internal", "ctem_stage": "Discovery", "risk_score": 55},
        },
    )
    assert ctem.status_code == 201
    assert client.put("/api/v1/pillars/ctem-assets/AST-ING-01", json={"ctem_stage": "Validation"}).status_code == 200

    # Resilience DR drill
    resil = client.post(
        "/api/v1/ingest/telemetry",
        json={
            "source_type": "resilience",
            "source_vendor": "Veeam",
            "payload": {
                "test_code": "RES-ING-01",
                "title": "Immutable Restore Drill",
                "target_system": "ERP DB",
                "backup_immutable": True,
                "rto_target_minutes": 60,
                "rto_actual_minutes": 30,
                "rpo_target_minutes": 15,
                "rpo_actual_minutes": 5,
            },
        },
    )
    assert resil.status_code == 201

    # CSV bulk GRC import
    csv_content = "control_id,framework,category,title,status,compliance_score,assigned_owner\nLGPD-TEST-99,LGPD (Lei 13.709/2018),Privacy,CSV Imported Control,compliant,95,DPO\n"
    csv_res = client.post(
        "/api/v1/ingest/csv",
        data={"source_type": "grc_controls", "source_vendor": "GRC Sheet"},
        files={"file": ("controls.csv", io.BytesIO(csv_content.encode("utf-8")), "text/csv")},
    )
    assert csv_res.status_code == 201
    assert csv_res.json()["records_persisted"] == 1

    # Ingestion history recorded
    hist = client.get("/api/v1/ingest/history")
    assert hist.status_code == 200
    assert len(hist.json()) >= 6
