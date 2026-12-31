from typing import Any, Dict, List
from sqlalchemy.orm import Session

from app.models.architecture import AIAgentControl, PQCMigrationAsset, ZeroTrustPolicy
from app.models.connectors import SecurityConnector
from app.models.csma import IdentityFabricNode, OCSFSecurityEvent, PolicyAsCodeRule
from app.models.defensive import IdentityDevice, SecurityIncident
from app.models.grc import GRCControl
from app.models.offensive import AdversaryEmulationRun, ExposureVulnerability
from app.models.platform_pillars import (
    AwarenessCampaign,
    CTEMAsset,
    DevSecOpsPipelineRun,
    ITDRThreatEvent,
    IngestionRecord,
    ResilienceTest,
    SaseEdgePolicy,
)


def compute_nine_criteria_matrix(db: Session) -> Dict[str, Any]:
    """
    Computes live readiness across all 9 strategic cybersecurity criteria requested:
    1. Arquiteturas Fundamentais: Zero Trust, CSMA
    2. Modelos Operacionais e de Nuvem: SASE/SSE, DevSecOps / Shift-Left
    3. Gestão Proativa e Resposta: CTEM, XDR, ITDR
    4. Governança e Fator Humano: Frameworks (NIST/ISO/DORA/LGPD), Cultura & Resiliência
    """
    # 1. Zero Trust
    zt_policies = db.query(ZeroTrustPolicy).all()
    devices = db.query(IdentityDevice).all()
    zt_enforced = sum(1 for p in zt_policies if p.enforcement_status == "Enforced")
    passkey_pct = (sum(1 for d in devices if d.passkey_enabled) / len(devices) * 100) if devices else 0.0
    zt_policy_pct = (zt_enforced / len(zt_policies) * 100) if zt_policies else 0.0
    zt_score = round((zt_policy_pct * 0.6) + (passkey_pct * 0.4), 1)

    # 2. CSMA
    connectors = db.query(SecurityConnector).all()
    connected = sum(1 for c in connectors if c.status == "Connected")
    conn_pct = (connected / len(connectors) * 100) if connectors else 0.0
    rules = db.query(PolicyAsCodeRule).all()
    rules_enforced = sum(1 for r in rules if r.enforcement_mode == "Enforced")
    rule_pct = (rules_enforced / len(rules) * 100) if rules else 0.0
    csma_score = round((conn_pct * 0.5) + (rule_pct * 0.5), 1)

    # 3. SASE / SSE
    sase = db.query(SaseEdgePolicy).all()
    sase_components = {p.component for p in sase}
    required_sase = {"SD-WAN", "FWaaS", "SWG", "CASB", "ZTNA"}
    comp_cov = (len(sase_components & required_sase) / len(required_sase) * 100) if sase else 0.0
    sase_enforced = (sum(1 for p in sase if p.enforcement_mode == "Enforced") / len(sase) * 100) if sase else 0.0
    sase_score = round((comp_cov * 0.5) + (sase_enforced * 0.5), 1)

    # 4. DevSecOps / Shift-Left
    runs = db.query(DevSecOpsPipelineRun).all()
    stages = {r.pipeline_stage for r in runs}
    required_stages = {"SAST", "SCA/SBOM", "Container", "IaC", "Secrets"}
    stage_cov = (len(stages & required_stages) / len(required_stages) * 100) if runs else 0.0
    passed_runs = (sum(1 for r in runs if r.gate_status in ("Passed", "Warning")) / len(runs) * 100) if runs else 0.0
    devsecops_score = round((stage_cov * 0.6) + (passed_runs * 0.4), 1)

    # 5. CTEM
    assets = db.query(CTEMAsset).all()
    vulns = db.query(ExposureVulnerability).all()
    emuls = db.query(AdversaryEmulationRun).all()
    ctem_stages = {a.ctem_stage for a in assets}
    ctem_cycle_cov = (len(ctem_stages) / 5.0 * 100) if assets else 0.0
    kev_fixed = (
        sum(1 for v in vulns if not v.is_in_cisa_kev or v.fix_verification_status == "Fix Verified")
        / len(vulns) * 100
    ) if vulns else 100.0
    val_avg = (sum(e.validation_score for e in emuls) / len(emuls)) if emuls else 0.0
    ctem_score = round((ctem_cycle_cov * 0.35) + (kev_fixed * 0.35) + (val_avg * 0.30), 1)

    # 6. XDR
    ocsf = db.query(OCSFSecurityEvent).all()
    incidents = db.query(SecurityIncident).all()
    correlated_pct = (sum(1 for e in ocsf if e.cross_domain_correlated) / len(ocsf) * 100) if ocsf else 0.0
    contained_pct = (sum(1 for i in incidents if i.containment_action or i.status in ("Containment", "Recovery", "Closed")) / len(incidents) * 100) if incidents else 100.0
    xdr_score = round((correlated_pct * 0.5) + (contained_pct * 0.5), 1)

    # 7. ITDR
    id_nodes = db.query(IdentityFabricNode).all()
    itdr_events = db.query(ITDRThreatEvent).all()
    nhi_tracked = any(n.principal_type in ("AI Agent", "Machine / Service Account", "Machine / Cloud Workload") for n in id_nodes)
    itdr_handled = (
        sum(1 for e in itdr_events if e.response_status != "Detected") / len(itdr_events) * 100
    ) if itdr_events else 100.0
    itdr_score = round(((100.0 if nhi_tracked else 40.0) * 0.4) + (itdr_handled * 0.6), 1)

    # 8. Frameworks (NIST CSF 2.0, ISO 27001, NIS2/DORA, LGPD)
    controls = db.query(GRCControl).all()
    fw_map = {}
    for label, match in [
        ("NIST CSF 2.0", "NIST"),
        ("ISO/IEC 27001", "ISO"),
        ("NIS2 / DORA", "DORA"),
        ("LGPD", "LGPD"),
    ]:
        items = [c for c in controls if match in (c.framework or "")]
        fw_map[label] = round(sum(c.compliance_score for c in items) / len(items), 1) if items else 0.0
    fw_score = round(sum(fw_map.values()) / len(fw_map), 1) if fw_map else 0.0

    # 9. Cultura & Resiliência
    campaigns = db.query(AwarenessCampaign).all()
    res_tests = db.query(ResilienceTest).all()
    completion_pct = (
        sum((c.completed_count / max(1, c.participants_count)) * 100 for c in campaigns) / len(campaigns)
    ) if campaigns else 0.0
    res_passed_pct = (
        sum(1 for t in res_tests if "Passed" in (t.result or "")) / len(res_tests) * 100
    ) if res_tests else 0.0
    immutable_pct = (
        sum(1 for t in res_tests if t.backup_immutable) / len(res_tests) * 100
    ) if res_tests else 0.0
    culture_res_score = round((min(100.0, completion_pct) * 0.35) + (res_passed_pct * 0.40) + (immutable_pct * 0.25), 1)

    ingest_count = db.query(IngestionRecord).count()

    criteria: List[Dict[str, Any]] = [
        {
            "key": "zero_trust",
            "group": "1. Arquiteturas Fundamentais",
            "name": "Zero Trust (Confiança Zero)",
            "score": zt_score,
            "status": "Attended" if zt_score >= 70 else "In Progress",
            "metrics": {"policies_enforced": f"{zt_enforced}/{len(zt_policies)}", "passkey_adoption_pct": round(passkey_pct, 1)},
            "tab": "arch",
        },
        {
            "key": "csma",
            "group": "1. Arquiteturas Fundamentais",
            "name": "Cybersecurity Mesh Architecture (CSMA)",
            "score": csma_score,
            "status": "Attended" if csma_score >= 70 else "In Progress",
            "metrics": {"connectors_connected": f"{connected}/{len(connectors)}", "rego_enforced": f"{rules_enforced}/{len(rules)}"},
            "tab": "csma",
        },
        {
            "key": "sase_sse",
            "group": "2. Modelos Operacionais e de Nuvem",
            "name": "SASE & SSE (SD-WAN, FWaaS, SWG, CASB)",
            "score": sase_score,
            "status": "Attended" if sase_score >= 70 else "In Progress",
            "metrics": {"components_covered": sorted(sase_components), "policies_count": len(sase)},
            "tab": "sase",
        },
        {
            "key": "devsecops",
            "group": "2. Modelos Operacionais e de Nuvem",
            "name": "DevSecOps & Shift-Left Security",
            "score": devsecops_score,
            "status": "Attended" if devsecops_score >= 70 else "In Progress",
            "metrics": {"stages_covered": sorted(stages), "pipeline_runs": len(runs)},
            "tab": "devsecops",
        },
        {
            "key": "ctem",
            "group": "3. Gestão Proativa e Resposta",
            "name": "CTEM (Continuous Threat Exposure Management)",
            "score": ctem_score,
            "status": "Attended" if ctem_score >= 70 else "In Progress",
            "metrics": {"assets_tracked": len(assets), "stages_active": sorted(ctem_stages), "vulns": len(vulns)},
            "tab": "red",
        },
        {
            "key": "xdr",
            "group": "3. Gestão Proativa e Resposta",
            "name": "XDR (Extended Detection and Response)",
            "score": xdr_score,
            "status": "Attended" if xdr_score >= 70 else "In Progress",
            "metrics": {"ocsf_events": len(ocsf), "correlated_pct": round(correlated_pct, 1), "contained_pct": round(contained_pct, 1)},
            "tab": "blue",
        },
        {
            "key": "itdr",
            "group": "3. Gestão Proativa e Resposta",
            "name": "ITDR (Identidades Humanas, APIs, Bots & IA)",
            "score": itdr_score,
            "status": "Attended" if itdr_score >= 70 else "In Progress",
            "metrics": {"identity_nodes": len(id_nodes), "itdr_events": len(itdr_events), "handled_pct": round(itdr_handled, 1)},
            "tab": "csma",
        },
        {
            "key": "frameworks_lgpd",
            "group": "4. Governança e Fator Humano",
            "name": "Frameworks (NIST 2.0, ISO 27001, DORA & LGPD)",
            "score": fw_score,
            "status": "Attended" if fw_score >= 70 else "In Progress",
            "metrics": fw_map,
            "tab": "grc",
        },
        {
            "key": "culture_resilience",
            "group": "4. Governança e Fator Humano",
            "name": "Cultura, Conscientização & Resiliência (DR/Imutável)",
            "score": culture_res_score,
            "status": "Attended" if culture_res_score >= 70 else "In Progress",
            "metrics": {"campaigns": len(campaigns), "resilience_tests": len(res_tests), "immutable_backup_pct": round(immutable_pct, 1)},
            "tab": "resilience",
        },
    ]

    overall = round(sum(c["score"] for c in criteria) / len(criteria), 1)
    attended = sum(1 for c in criteria if c["status"] == "Attended")

    return {
        "overall_criteria_score": overall,
        "criteria_attended": attended,
        "criteria_total": len(criteria),
        "ingestion_batches_processed": ingest_count,
        "criteria": criteria,
    }
