import csv
import io
import json
import uuid
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.core.classification import auto_classify_payload, normalize_classification
from app.core.time_utils import utc_now_naive
from app.models.csma import IdentityFabricNode, OCSFSecurityEvent
from app.models.defensive import SecurityIncident, ThreatIntelIndicator
from app.models.grc import GRCControl
from app.models.offensive import ExposureVulnerability
from app.models.platform_pillars import (
    AwarenessCampaign,
    CTEMAsset,
    DevSecOpsPipelineRun,
    IngestionRecord,
    ITDRThreatEvent,
    ResilienceTest,
    SaseEdgePolicy,
)
from app.models.users import AuditLog
from app.services.artifact_signature_service import verify_artifact_signature
from app.services.cisa_epss_service import CisaEpssService
from app.services.csma_service import CSMAService


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:6].upper()}"


class UniversalIngestionService:
    """
    Normalizes, persists, and cross-correlates incoming security telemetry from:
    XDR/OCSF, ITDR, SASE/SSE, SARIF 2.1.0, CycloneDX SBOM, DevSecOps, CTEM,
    STIX 2.1 IoCs, Security Awareness, Cyber Resilience/DR, and CSV bulk uploads.
    """

    SUPPORTED_FORMATS = [
        {"source_type": "xdr", "label": "XDR Multi-Domain Telemetry (Endpoint, Network, Server, Cloud, Identity)", "format": "JSON / Batch"},
        {"source_type": "ocsf", "label": "OCSF v1.2 Canonical Security Events", "format": "JSON / Batch"},
        {"source_type": "itdr", "label": "ITDR Identity Threat Alerts (Human, API Keys, Bots, AI Agents)", "format": "JSON / Batch"},
        {"source_type": "sase", "label": "SASE / SSE Policies & Telemetry (SD-WAN, FWaaS, SWG, CASB)", "format": "JSON / Batch"},
        {"source_type": "sarif", "label": "SARIF 2.1.0 (Semgrep, CodeQL, Trivy, Checkov)", "format": "OASIS SARIF JSON"},
        {"source_type": "sbom", "label": "CycloneDX SBOM + Embedded CVEs", "format": "CycloneDX JSON"},
        {"source_type": "devsecops", "label": "DevSecOps Shift-Left Scan Run", "format": "JSON / Batch"},
        {"source_type": "ctem", "label": "CTEM Discovered Assets & Vulnerabilities", "format": "JSON / Batch"},
        {"source_type": "stix_ioc", "label": "STIX 2.1 / Threat Intel IoCs", "format": "STIX Bundle or JSON Array"},
        {"source_type": "awareness", "label": "Cultura & Conscientização / Phishing Simulations", "format": "JSON / Batch"},
        {"source_type": "resilience", "label": "Resiliência, Backups Imutáveis & Testes DR/Ransomware", "format": "JSON / Batch"},
    ]

    @staticmethod
    def _as_list(payload: Any) -> List[Dict[str, Any]]:
        if isinstance(payload, list):
            return [item for item in payload if isinstance(item, dict)]
        if isinstance(payload, dict):
            for key in ("events", "records", "items", "objects", "assets", "indicators"):
                if isinstance(payload.get(key), list):
                    return [item for item in payload[key] if isinstance(item, dict)]
            return [payload]
        return []

    @staticmethod
    def _record_batch(
        db: Session,
        source_type: str,
        vendor: str,
        received: int,
        persisted: int,
        correlated: int,
        summary: str,
        actor: str,
        data_classification: str = "Internal",
        artifact_sha256: str = None,
        signature_status: str = "not_applicable",
        signature_algorithm: str = None,
        signer_fingerprint: str = None,
        signature_details: str = None,
    ) -> IngestionRecord:
        batch = IngestionRecord(
            batch_id=_uid("ING"),
            source_type=source_type,
            source_vendor=vendor,
            records_received=received,
            records_persisted=persisted,
            correlated_incidents_created=correlated,
            status="Completed" if persisted > 0 else "Partial",
            data_classification=data_classification,
            artifact_sha256=artifact_sha256,
            signature_status=signature_status,
            signature_algorithm=signature_algorithm,
            signer_fingerprint=signer_fingerprint,
            signature_details=signature_details,
            summary=summary,
            ingested_by=actor,
        )
        db.add(batch)
        db.add(AuditLog(
            actor_username=actor,
            action=f"INGEST_{source_type.upper()}",
            resource_type="INGESTION",
            resource_id=batch.batch_id,
            details=f"[{data_classification}] [sig:{signature_status}] {summary}"[:490],
        ))
        db.commit()
        db.refresh(batch)
        return batch

    @staticmethod
    def ingest(
        db: Session,
        source_type: str,
        source_vendor: str,
        payload: Any,
        actor: str = "ingestion_api",
        auto_correlate: bool = True,
        data_classification: str = None,
        signature_bundle: Dict[str, Any] = None,
    ) -> Dict[str, Any]:
        st = source_type.lower().strip()
        persisted = 0
        correlated = 0
        received = 0
        details: List[str] = []

        # Classification labeling (explicit strictly validated, else heuristic elevation for CUI/Restricted markers)
        if data_classification:
            classification = normalize_classification(data_classification, strict=True)
        else:
            classification = auto_classify_payload(st, source_vendor, payload)

        # Cryptographic artifact / SBOM signature verification (always computed for sbom/sarif/devsecops or when bundle supplied)
        sig_result = None
        if st in ("sbom", "sarif", "devsecops") or signature_bundle is not None or (isinstance(payload, dict) and "signature" in payload):
            sig_result = verify_artifact_signature(payload=payload, signature_bundle=signature_bundle)
            sig_status = sig_result["status"]
            sig_algo = sig_result["algorithm"]
            sig_fp = sig_result["signer_fingerprint"]
            sig_sha = sig_result["artifact_sha256"]
            sig_note = sig_result["trust_note"]
            if sig_status == "invalid":
                details.append(f"SIGNATURE INVALID ({sig_algo or 'digest'}): gate forced to Blocked")
                if auto_correlate:
                    tamper_inc = _uid("INC-SIG")
                    db.add(SecurityIncident(
                        incident_number=tamper_inc,
                        title=f"Supply Chain Tamper Alert: Invalid artifact signature ({source_vendor})",
                        severity="Critical",
                        status="Containment",
                        source_system=f"Panthera Artifact Verifier ({st.upper()})",
                        affected_asset=source_vendor[:120],
                        mitre_technique="T1195.002",
                        description=f"[{classification}] {sig_note} (sha256:{sig_sha[:16]})",
                        containment_action="CI/CD Gate Forced Blocked",
                        assigned_analyst="Supply Chain SecOps",
                    ))
                    correlated += 1
        else:
            sig_status = "not_applicable"
            sig_algo = None
            sig_fp = None
            sig_sha = None
            sig_note = None

        if st in ("xdr", "ocsf"):
            items = UniversalIngestionService._as_list(payload)
            received = len(items)
            for item in items:
                norm = CSMAService.normalize_to_ocsf({
                    "source_tool": item.get("source_tool") or source_vendor,
                    "principal": item.get("actor_principal") or item.get("principal") or "unknown@internal",
                    "principal_type": item.get("principal_type") or "Human",
                    "hostname": item.get("hostname") or item.get("target_resource") or "endpoint-01",
                    "ip": item.get("ip") or item.get("source_ip") or "10.0.0.1",
                    "target_service": item.get("target_resource") or item.get("target_service") or "unknown-asset",
                })
                actor_p = item.get("actor_principal") or item.get("principal") or "unknown@internal"
                target_r = item.get("target_resource") or item.get("target_service") or "unknown-asset"
                sev_id = int(item.get("severity_id", 3))
                domain = item.get("domain") or item.get("category_name") or "XDR Telemetry"
                ev_id = item.get("event_id") or _uid("OCSF")
                if db.query(OCSFSecurityEvent).filter(OCSFSecurityEvent.event_id == ev_id).first():
                    ev_id = _uid("OCSF")

                ev = OCSFSecurityEvent(
                    event_id=ev_id,
                    category_id=int(item.get("category_id", 3)),
                    category_name=domain,
                    class_id=int(item.get("class_id", 3002)),
                    class_name=item.get("class_name") or "XDR Correlated Event",
                    raw_source_tool=item.get("source_tool") or source_vendor,
                    normalized_json=json.dumps({**norm, "domain": domain, "severity_id": sev_id, "raw_signal": item.get("signal", "")}),
                    severity_id=sev_id,
                    cross_domain_correlated=False,
                    actor_principal=actor_p,
                    target_resource=target_r,
                )
                db.add(ev)
                db.flush()
                persisted += 1

                if auto_correlate:
                    related = db.query(OCSFSecurityEvent).filter(
                        (OCSFSecurityEvent.actor_principal == actor_p)
                        | (OCSFSecurityEvent.target_resource == target_r)
                    ).all()
                    distinct_sources = {r.raw_source_tool for r in related}
                    distinct_domains = {r.category_name for r in related}
                    if sev_id >= 5 or len(distinct_sources) >= 2 or len(distinct_domains) >= 2:
                        for r in related:
                            r.cross_domain_correlated = True
                        inc_code = _uid("INC-XDR")
                        title = f"XDR Correlation: {actor_p} on {target_r} ({len(distinct_domains)} domains)"
                        existing_inc = db.query(SecurityIncident).filter(
                            SecurityIncident.affected_asset == target_r,
                            SecurityIncident.status != "Closed",
                            SecurityIncident.source_system.ilike("%XDR%"),
                        ).first()
                        if not existing_inc:
                            db.add(SecurityIncident(
                                incident_number=inc_code,
                                title=title[:250],
                                severity="Critical" if sev_id >= 5 else "High",
                                status="Triage",
                                source_system=f"Panthera XDR Correlator ({', '.join(sorted(distinct_sources))[:60]})",
                                affected_asset=target_r,
                                mitre_technique=item.get("mitre_technique") or "T1078",
                                description=f"Correlated {len(related)} events across domains: {', '.join(sorted(distinct_domains))}.",
                                assigned_analyst="XDR Auto-Correlation",
                            ))
                            correlated += 1
                            details.append(f"Auto-created correlated incident {inc_code}")

        elif st == "itdr":
            items = UniversalIngestionService._as_list(payload)
            received = len(items)
            for item in items:
                code = item.get("event_code") or _uid("ITDR")
                if db.query(ITDRThreatEvent).filter(ITDRThreatEvent.event_code == code).first():
                    code = _uid("ITDR")
                sev = item.get("severity", "High")
                risk = float(item.get("risk_score", 90.0 if sev == "Critical" else 75.0))
                resp_status = item.get("response_status") or ("Session Revoked" if sev == "Critical" else "Step-Up Triggered")
                principal = item.get("identity_principal") or item.get("principal") or "unknown-identity"

                db.add(ITDRThreatEvent(
                    event_code=code,
                    identity_principal=principal,
                    identity_type=item.get("identity_type", "Human"),
                    threat_type=item.get("threat_type", "Credential Anomaly"),
                    severity=sev,
                    source_idp=item.get("source_idp", source_vendor),
                    source_ip=item.get("source_ip"),
                    risk_score=risk,
                    response_status=resp_status,
                    mitre_technique=item.get("mitre_technique", "T1078"),
                    details=item.get("details") or f"Ingested from {source_vendor}",
                ))
                node = db.query(IdentityFabricNode).filter(IdentityFabricNode.principal_name == principal).first()
                if node:
                    node.risk_signal_score = max(node.risk_signal_score, risk)
                    if sev == "Critical":
                        node.caep_session_status = "Token Revoked"
                    elif sev == "High":
                        node.caep_session_status = "Step-Up Required"
                if auto_correlate and sev == "Critical":
                    db.add(SecurityIncident(
                        incident_number=_uid("INC-ITDR"),
                        title=f"ITDR Critical: {item.get('threat_type', 'Credential Theft')} ({principal})",
                        severity="Critical",
                        status="Containment",
                        source_system=f"Panthera ITDR / {source_vendor}",
                        affected_asset=principal,
                        mitre_technique=item.get("mitre_technique", "T1078"),
                        description=item.get("details") or "Automated identity threat containment triggered via CAEP.",
                        containment_action="CAEP Session Revoked",
                        assigned_analyst="ITDR Auto-Response",
                    ))
                    correlated += 1
                persisted += 1

        elif st == "sase":
            items = UniversalIngestionService._as_list(payload)
            received = len(items)
            for item in items:
                code = item.get("policy_code") or _uid("SASE")
                existing = db.query(SaseEdgePolicy).filter(SaseEdgePolicy.policy_code == code).first()
                if existing:
                    existing.enforcement_mode = item.get("enforcement_mode", existing.enforcement_mode)
                    existing.blocked_threats_24h = int(item.get("blocked_threats_24h", existing.blocked_threats_24h))
                    existing.shadow_it_apps_detected = int(item.get("shadow_it_apps_detected", existing.shadow_it_apps_detected))
                    existing.encrypted_inspection_pct = float(item.get("encrypted_inspection_pct", existing.encrypted_inspection_pct))
                    existing.avg_latency_ms = float(item.get("avg_latency_ms", existing.avg_latency_ms))
                    existing.status = item.get("status", existing.status)
                else:
                    db.add(SaseEdgePolicy(
                        policy_code=code,
                        component=item.get("component", "SWG"),
                        name=item.get("name", f"SASE Policy {code}"),
                        region_or_pop=item.get("region_or_pop", "Global Cloud PoP"),
                        target_scope=item.get("target_scope", "Remote Workforce"),
                        enforcement_mode=item.get("enforcement_mode", "Enforced"),
                        shadow_it_apps_detected=int(item.get("shadow_it_apps_detected", 0)),
                        blocked_threats_24h=int(item.get("blocked_threats_24h", 0)),
                        encrypted_inspection_pct=float(item.get("encrypted_inspection_pct", 98.0)),
                        avg_latency_ms=float(item.get("avg_latency_ms", 14.0)),
                        status=item.get("status", "Healthy"),
                    ))
                persisted += 1

        elif st == "sarif":
            # OASIS SARIF 2.1.0 parser
            runs = payload.get("runs", []) if isinstance(payload, dict) else []
            received = len(runs)
            for run in runs:
                tool_name = ((run.get("tool") or {}).get("driver") or {}).get("name") or source_vendor
                results = run.get("results") or []
                crit = high = med = low = 0
                for r in results:
                    lvl = (r.get("level") or "warning").lower()
                    sec_score = None
                    props = r.get("properties") or {}
                    if "security-severity" in props:
                        try:
                            sec_score = float(props["security-severity"])
                        except (TypeError, ValueError):
                            pass
                    if (sec_score is not None and sec_score >= 9.0):
                        crit += 1
                    elif lvl == "error" or (sec_score is not None and sec_score >= 7.0):
                        high += 1
                    elif lvl == "warning":
                        med += 1
                    else:
                        low += 1
                gate = "Blocked" if (crit > 0 or sig_status == "invalid") else ("Warning" if (high > 0 or sig_status in ("unsigned", "unverified_missing_key")) else "Passed")
                db.add(DevSecOpsPipelineRun(
                    run_id=_uid("SARIF"),
                    repository=(payload.get("repository") if isinstance(payload, dict) else None) or source_vendor,
                    branch=(payload.get("branch") if isinstance(payload, dict) else None) or "main",
                    commit_sha=(payload.get("commit_sha") if isinstance(payload, dict) else None) or "HEAD",
                    pipeline_stage=(payload.get("pipeline_stage") if isinstance(payload, dict) else None) or "SAST",
                    tool_name=tool_name,
                    findings_critical=crit,
                    findings_high=high,
                    findings_medium=med,
                    findings_low=low,
                    gate_status=gate,
                    data_classification=classification,
                    artifact_sha256=sig_sha,
                    signature_status=sig_status,
                    signer_fingerprint=sig_fp,
                    raw_summary=f"SARIF 2.1.0 parsed [{classification}] [sig:{sig_status}]: {len(results)} result(s) (C:{crit} H:{high} M:{med} L:{low})",
                ))
                persisted += 1

        elif st == "sbom":
            # CycloneDX JSON parser
            if not isinstance(payload, dict):
                raise ValueError("SBOM payload must be a CycloneDX JSON object.")
            components = payload.get("components") or []
            vulns = payload.get("vulnerabilities") or []
            received = len(components) + len(vulns)
            crit = high = med = low = 0
            repo = ((payload.get("metadata") or {}).get("component") or {}).get("name") or source_vendor
            for v in vulns:
                ratings = v.get("ratings") or [{}]
                sev = (ratings[0].get("severity") or "medium").lower()
                if sev == "critical":
                    crit += 1
                elif sev == "high":
                    high += 1
                elif sev == "medium":
                    med += 1
                else:
                    low += 1
                cve_id = v.get("id")
                if cve_id and not db.query(ExposureVulnerability).filter(ExposureVulnerability.cve_id == cve_id).first():
                    cvss = float(ratings[0].get("score") or (9.2 if sev == "critical" else 7.5 if sev == "high" else 5.0))
                    epss = 0.7 if sev == "critical" else 0.35
                    prio = CisaEpssService.calculate_risk_priority(cvss, epss, sev == "critical")
                    db.add(ExposureVulnerability(
                        cve_id=cve_id,
                        vulnerability_name=v.get("description", f"SBOM vulnerability {cve_id}")[:250],
                        affected_asset=repo,
                        cvss_score=cvss,
                        epss_score=epss,
                        is_in_cisa_kev=(sev == "critical"),
                        asset_discovery_source=f"CycloneDX SBOM ({source_vendor})",
                        fix_verification_status="Pending Fix",
                        remediation_sla_deadline=prio["sla_deadline"],
                    ))
                    correlated += 1
            gate = "Blocked" if (crit > 0 or sig_status == "invalid") else ("Warning" if (high > 0 or sig_status in ("unsigned", "unverified_missing_key")) else "Passed")
            db.add(DevSecOpsPipelineRun(
                run_id=_uid("SBOM"),
                repository=repo,
                pipeline_stage="SCA/SBOM",
                tool_name=source_vendor or "CycloneDX / Syft",
                findings_critical=crit,
                findings_high=high,
                findings_medium=med,
                findings_low=low,
                sbom_components_count=len(components),
                gate_status=gate,
                data_classification=classification,
                artifact_sha256=sig_sha,
                signature_status=sig_status,
                signer_fingerprint=sig_fp,
                raw_summary=f"CycloneDX SBOM ingested [{classification}] [sig:{sig_status}]: {len(components)} components, {len(vulns)} vulnerabilities.",
            ))
            persisted = 1

        elif st == "devsecops":
            items = UniversalIngestionService._as_list(payload)
            received = len(items)
            for item in items:
                crit = int(item.get("findings_critical", 0))
                high = int(item.get("findings_high", 0))
                gate = "Blocked" if (crit > 0 or sig_status == "invalid") else (item.get("gate_status") or ("Warning" if high > 0 else "Passed"))
                run_id = item.get("run_id") or _uid("DSO")
                if db.query(DevSecOpsPipelineRun).filter(DevSecOpsPipelineRun.run_id == run_id).first():
                    run_id = _uid("DSO")
                db.add(DevSecOpsPipelineRun(
                    run_id=run_id,
                    repository=item.get("repository", "unknown-repo"),
                    branch=item.get("branch", "main"),
                    commit_sha=item.get("commit_sha", "HEAD"),
                    pipeline_stage=item.get("pipeline_stage", "SAST"),
                    tool_name=item.get("tool_name", source_vendor),
                    findings_critical=crit,
                    findings_high=high,
                    findings_medium=int(item.get("findings_medium", 0)),
                    findings_low=int(item.get("findings_low", 0)),
                    sbom_components_count=int(item.get("sbom_components_count", 0)),
                    gate_status=gate,
                    data_classification=classification,
                    artifact_sha256=sig_sha,
                    signature_status=sig_status,
                    signer_fingerprint=sig_fp,
                    raw_summary=item.get("raw_summary", f"Ingested from {source_vendor}"),
                ))
                persisted += 1

        elif st == "ctem":
            items = UniversalIngestionService._as_list(payload)
            received = len(items)
            for item in items:
                code = item.get("asset_code") or _uid("AST")
                existing = db.query(CTEMAsset).filter(CTEMAsset.asset_code == code).first()
                if existing:
                    existing.ctem_stage = item.get("ctem_stage", existing.ctem_stage)
                    existing.risk_score = float(item.get("risk_score", existing.risk_score))
                    existing.open_exposures_count = int(item.get("open_exposures_count", existing.open_exposures_count))
                    existing.data_classification = normalize_classification(item.get("data_classification") or classification)
                    existing.last_discovered_at = utc_now_naive()
                else:
                    db.add(CTEMAsset(
                        asset_code=code,
                        name=item.get("name", code),
                        asset_type=item.get("asset_type", "API"),
                        environment=item.get("environment", "Production"),
                        exposure_surface=item.get("exposure_surface", "Internet-Facing"),
                        ctem_stage=item.get("ctem_stage", "Discovery"),
                        data_classification=normalize_classification(item.get("data_classification") or classification),
                        risk_score=float(item.get("risk_score", 40.0)),
                        open_exposures_count=int(item.get("open_exposures_count", 0)),
                        owner=item.get("owner", "Platform SecOps"),
                        source_tool=item.get("source_tool", source_vendor),
                    ))
                persisted += 1

        elif st == "stix_ioc":
            items = UniversalIngestionService._as_list(payload)
            received = len(items)
            for item in items:
                val = item.get("value")
                if not val and isinstance(item.get("pattern"), str):
                    # Extract minimal STIX indicator pattern value
                    import re
                    m = re.search(r"'([^']+)'", item["pattern"])
                    val = m.group(1) if m else item["pattern"]
                if not val:
                    continue
                if db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.value == val).first():
                    continue
                ioc_type = item.get("ioc_type") or ("IP" if val.replace(".", "").isdigit() else "Domain")
                db.add(ThreatIntelIndicator(
                    ioc_type=ioc_type,
                    value=val[:250],
                    threat_actor=item.get("threat_actor") or item.get("name") or "STIX Feed",
                    confidence_score=float(item.get("confidence", item.get("confidence_score", 90.0))),
                    source_feed=item.get("source_feed") or source_vendor,
                    tags=",".join(item["labels"]) if isinstance(item.get("labels"), list) else str(item.get("tags", "STIX 2.1")),
                    is_blocked=bool(item.get("is_blocked", True)),
                ))
                persisted += 1

        elif st == "awareness":
            items = UniversalIngestionService._as_list(payload)
            received = len(items)
            for item in items:
                code = item.get("campaign_code") or _uid("AWR")
                existing = db.query(AwarenessCampaign).filter(AwarenessCampaign.campaign_code == code).first()
                if existing:
                    existing.completed_count = int(item.get("completed_count", existing.completed_count))
                    existing.click_rate_pct = float(item.get("click_rate_pct", existing.click_rate_pct))
                    existing.report_rate_pct = float(item.get("report_rate_pct", existing.report_rate_pct))
                    existing.status = item.get("status", existing.status)
                else:
                    db.add(AwarenessCampaign(
                        campaign_code=code,
                        title=item.get("title", f"Campaign {code}"),
                        campaign_type=item.get("campaign_type", "Phishing Simulation"),
                        target_department=item.get("target_department", "All Employees"),
                        participants_count=int(item.get("participants_count", 100)),
                        completed_count=int(item.get("completed_count", 0)),
                        click_rate_pct=float(item.get("click_rate_pct", 0.0)),
                        report_rate_pct=float(item.get("report_rate_pct", 0.0)),
                        status=item.get("status", "Active"),
                    ))
                persisted += 1

        elif st == "resilience":
            items = UniversalIngestionService._as_list(payload)
            received = len(items)
            for item in items:
                code = item.get("test_code") or _uid("RES")
                rto_t = int(item.get("rto_target_minutes", 60))
                rto_a = int(item.get("rto_actual_minutes", 45))
                rpo_t = int(item.get("rpo_target_minutes", 15))
                rpo_a = int(item.get("rpo_actual_minutes", 10))
                auto_res = "Passed" if (rto_a <= rto_t and rpo_a <= rpo_t) else "Passed with Observations"
                if db.query(ResilienceTest).filter(ResilienceTest.test_code == code).first():
                    code = _uid("RES")
                db.add(ResilienceTest(
                    test_code=code,
                    title=item.get("title", f"DR Drill {code}"),
                    test_type=item.get("test_type", "Immutable Backup Restore"),
                    target_system=item.get("target_system", "Core Database"),
                    backup_immutable=bool(item.get("backup_immutable", True)),
                    air_gapped=bool(item.get("air_gapped", False)),
                    rto_target_minutes=rto_t,
                    rto_actual_minutes=rto_a,
                    rpo_target_minutes=rpo_t,
                    rpo_actual_minutes=rpo_a,
                    result=item.get("result") or auto_res,
                    findings_notes=item.get("findings_notes"),
                ))
                persisted += 1
        else:
            raise ValueError(f"Unsupported source_type '{source_type}'.")

        summary = f"Ingested {persisted}/{received} [{st}] record(s) from {source_vendor}; class={classification}; sig={sig_status}; correlated={correlated}."
        if details:
            summary += " " + "; ".join(details[:3])

        batch = UniversalIngestionService._record_batch(
            db=db,
            source_type=st,
            vendor=source_vendor,
            received=received,
            persisted=persisted,
            correlated=correlated,
            summary=summary,
            actor=actor,
            data_classification=classification,
            artifact_sha256=sig_sha,
            signature_status=sig_status,
            signature_algorithm=sig_algo,
            signer_fingerprint=sig_fp,
            signature_details=sig_note,
        )

        return {
            "success": True,
            "batch_id": batch.batch_id,
            "source_type": st,
            "source_vendor": source_vendor,
            "data_classification": classification,
            "artifact_sha256": sig_sha,
            "signature_verification": sig_result,
            "records_received": received,
            "records_persisted": persisted,
            "correlated_incidents_created": correlated,
            "summary": summary,
        }

    @staticmethod
    def ingest_csv(db: Session, source_type: str, csv_text: str, source_vendor: str = "CSV Upload", actor: str = "ingestion_api") -> Dict[str, Any]:
        reader = csv.DictReader(io.StringIO(csv_text))
        rows = [dict(r) for r in reader if any((v or "").strip() for v in r.values())]
        if source_type == "grc_controls":
            persisted = 0
            for row in rows:
                cid = (row.get("control_id") or "").strip()
                if not cid:
                    continue
                existing = db.query(GRCControl).filter(GRCControl.control_id == cid).first()
                if existing:
                    if row.get("status"):
                        existing.status = row["status"].strip()
                    if row.get("compliance_score"):
                        existing.compliance_score = float(row["compliance_score"])
                    if row.get("evidence_notes"):
                        existing.evidence_notes = row["evidence_notes"].strip()
                else:
                    db.add(GRCControl(
                        framework=(row.get("framework") or "NIST CSF 2.0").strip(),
                        category=(row.get("category") or "Govern").strip(),
                        control_id=cid,
                        title=(row.get("title") or cid).strip(),
                        description=(row.get("description") or row.get("title") or cid).strip(),
                        status=(row.get("status") or "partial").strip(),
                        compliance_score=float(row.get("compliance_score") or 50.0),
                        assigned_owner=(row.get("assigned_owner") or "GRC Team").strip(),
                    ))
                persisted += 1
            batch = UniversalIngestionService._record_batch(
                db, "grc_csv", source_vendor, len(rows), persisted, 0,
                f"CSV GRC import: {persisted}/{len(rows)} controls upserted.", actor
            )
            return {"success": True, "batch_id": batch.batch_id, "records_received": len(rows), "records_persisted": persisted}

        return UniversalIngestionService.ingest(db, source_type, source_vendor, rows, actor=actor)
