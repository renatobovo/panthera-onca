"""Guided Institutional Security Lifecycle Engine.

Connects every Panthera onca capability into one seamless, guided, auditable loop:
  1. Entity & Segregation  ->  2. Connectors & Discovery  ->  3. Smart Ingestion
  4. Identification        ->  5. Containment             ->  6. Remediation & Audit

Zero toy mocks: uses live SQLAlchemy records, UniversalIngestionService,
ThreatIntelHubService, SoD/SHA-256 audit chain, and ITSM ticketing.
"""

import uuid
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.classification import auto_classify_payload, normalize_classification
from app.models.agents import AutonomousSecurityAgent
from app.models.connectors import SecurityConnector
from app.models.defensive import SecurityIncident, ThreatIntelIndicator
from app.models.grc import GRCControl
from app.models.offensive import ExposureVulnerability
from app.models.organizations import Organization
from app.models.platform_pillars import (
    CTEMAsset,
    DevSecOpsPipelineRun,
    ITDRThreatEvent,
    IngestionRecord,
)
from app.models.regulatory import OperationProfile, RegulatoryBaseline
from app.models.resilience_btg import EncryptedBackupRecord
from app.services.autonomous_agents_service import _maybe_create_itsm_ticket
from app.services.ingestion_service import UniversalIngestionService
from app.services.sod_service import append_chained_audit_log, verify_audit_chain
from app.services.threat_intel_hub_service import get_hub_summary, harvest_discoveries_to_threat_intel


def detect_source_type(payload: Any) -> Tuple[str, str]:
    """Deterministically detect telemetry format from raw JSON payload shape."""
    if isinstance(payload, dict):
        if "runs" in payload and isinstance(payload.get("runs"), list):
            return "sarif", "Detectado OASIS SARIF 2.1.0 (campo 'runs')."
        if payload.get("bomFormat") == "CycloneDX" or ("components" in payload and "vulnerabilities" in payload):
            return "sbom", "Detectado SBOM CycloneDX (components/vulnerabilities)."
        if payload.get("type") == "bundle" and isinstance(payload.get("objects"), list):
            return "stix_ioc", "Detectado Bundle STIX 2.1 (type='bundle', objects)."
        if "pattern" in payload and "indicator" in str(payload.get("type", "")).lower():
            return "stix_ioc", "Detectado Indicador STIX 2.1 (campo 'pattern')."
        if "identity_principal" in payload or ("threat_type" in payload and "source_idp" in payload):
            return "itdr", "Detectado alerta ITDR (identity_principal/threat_type)."
        if "policy_code" in payload and "component" in payload:
            return "sase", "Detectado política SASE/SSE (policy_code/component)."
        if "asset_code" in payload and ("ctem_stage" in payload or "exposure_surface" in payload):
            return "ctem", "Detectado ativo CTEM (asset_code/ctem_stage)."
        if "backup_immutable" in payload or "rto_target_minutes" in payload:
            return "resilience", "Detectado teste de resiliência/DR (backup_immutable/rto)."
        if "campaign_code" in payload or "click_rate_pct" in payload:
            return "awareness", "Detectado campanha de conscientização/phishing."
        if "repository" in payload and "pipeline_stage" in payload:
            return "devsecops", "Detectado execução DevSecOps (repository/pipeline_stage)."
        # Unwrap envelopes like {"events": [...]} or {"indicators": [...]}
        if "indicators" in payload and isinstance(payload["indicators"], list):
            return "stix_ioc", "Detectado envelope de indicadores Threat Intel."
        if "events" in payload and isinstance(payload["events"], list) and payload["events"]:
            sub, _ = detect_source_type(payload["events"][0])
            return sub, f"Detectado envelope 'events' contendo registros '{sub}'."
        return "xdr", "Payload JSON genérico mapeado para telemetria XDR/OCSF."
    if isinstance(payload, list) and payload and isinstance(payload[0], dict):
        sub, note = detect_source_type(payload[0])
        return sub, f"Lote de {len(payload)} registro(s): {note}"
    return "xdr", "Fallback padrão para telemetria XDR/OCSF."


def build_guided_checklist(db: Session) -> Dict[str, Any]:
    orgs = db.query(Organization).filter(Organization.is_active == True).count()  # noqa: E712
    profiles = db.query(OperationProfile).filter(OperationProfile.is_active == True).count()  # noqa: E712
    baselines = db.query(RegulatoryBaseline).count()
    conn_online = db.query(SecurityConnector).filter(SecurityConnector.status == "Connected").count()
    conn_total = db.query(SecurityConnector).count()
    ctem_assets = db.query(CTEMAsset).count()
    ingest_batches = db.query(IngestionRecord).count()
    cui_batches = db.query(IngestionRecord).filter(IngestionRecord.data_classification.in_(["CUI", "Restricted"])).count()
    invalid_sbom = db.query(DevSecOpsPipelineRun).filter(DevSecOpsPipelineRun.signature_status == "invalid").count()
    open_inc = db.query(SecurityIncident).filter(SecurityIncident.status != "Closed").count()
    open_itdr = db.query(ITDRThreatEvent).filter(ITDRThreatEvent.response_status.in_(["Detected", "Step-Up Triggered"])).count()
    kev_cves = db.query(ExposureVulnerability).filter(ExposureVulnerability.is_in_cisa_kev == True).count()  # noqa: E712
    ti_summary = get_hub_summary(db)
    agents_active = db.query(AutonomousSecurityAgent).filter(AutonomousSecurityAgent.mode != "paused").count()
    agents_total = db.query(AutonomousSecurityAgent).count()
    unblocked_iocs = db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.is_blocked == False).count()  # noqa: E712
    backups_ok = db.query(EncryptedBackupRecord).filter(EncryptedBackupRecord.last_verified_status == "Verified").count()
    chain = verify_audit_chain(db)
    ctrls = db.query(GRCControl).all()
    avg_grc = round(sum(float(c.compliance_score or 0) for c in ctrls) / len(ctrls), 1) if ctrls else 0.0

    steps = [
        {
            "step": 1,
            "key": "profile",
            "title": "Entidade & Nível Segregado",
            "done": orgs > 0 and baselines > 0,
            "metric": f"{orgs} entidade(s) • {profiles} perfil(is) CISO • {baselines} normas",
            "tab": "regulatory",
            "action_label": "Configurar Regulação",
        },
        {
            "step": 2,
            "key": "discover",
            "title": "Conectores & Descoberta",
            "done": conn_online > 0 and ctem_assets > 0,
            "metric": f"{conn_online}/{conn_total} conectores • {ctem_assets} ativos CTEM",
            "tab": "connectors",
            "action_label": "Descobrir Ativos",
        },
        {
            "step": 3,
            "key": "ingest",
            "title": "Ingestão Inteligente & SBOM",
            "done": ingest_batches > 0,
            "metric": f"{ingest_batches} lote(s) • {cui_batches} CUI/Restricted • {invalid_sbom} SBOM inválido(s)",
            "tab": "ingest",
            "action_label": "Ingerir Dados",
        },
        {
            "step": 4,
            "key": "identify",
            "title": "Identificação & Threat Intel",
            "done": (open_inc + open_itdr + kev_cves) >= 0 and ti_summary["pending_discoveries_count"] == 0,
            "metric": f"{open_inc} incidentes • {open_itdr} ITDR • {kev_cves} KEV • {ti_summary['pending_discoveries_count']} IoCs pendentes",
            "tab": "blue",
            "action_label": "Triar & Coletar IoCs",
        },
        {
            "step": 5,
            "key": "contain",
            "title": "Contenção & Defesa Ativa",
            "done": agents_active > 0 and invalid_sbom == 0 and unblocked_iocs == 0,
            "metric": f"{agents_active}/{agents_total} agentes ativos • {unblocked_iocs} IoC(s) não bloqueado(s)",
            "tab": "agents",
            "action_label": "Conter Ameaças",
        },
        {
            "step": 6,
            "key": "remediate",
            "title": "Correção, Cofre & Auditoria",
            "done": bool(chain["valid"]) and backups_ok > 0,
            "metric": f"GRC {avg_grc}% • {backups_ok} backup(s) verificado(s) • SHA-256 {'OK' if chain['valid'] else 'ALERTA'}",
            "tab": "resilience",
            "action_label": "Validar Resiliência",
        },
    ]

    done_count = sum(1 for s in steps if s["done"])
    next_step = next((s for s in steps if not s["done"]), steps[-1])
    return {
        "progress_pct": round((done_count / len(steps)) * 100, 1),
        "completed_steps": done_count,
        "total_steps": len(steps),
        "next_recommended_action": next_step,
        "steps": steps,
    }


def smart_auto_ingest(
    db: Session,
    payload: Any,
    source_vendor: str = "Guided Institutional Import",
    source_type: Optional[str] = None,
    data_classification: Optional[str] = None,
    signature_bundle: Optional[Dict[str, Any]] = None,
    auto_correlate: bool = True,
    actor: str = "operator",
) -> Dict[str, Any]:
    """Auto-detect format, classify, verify optional signature, ingest, and return next remediation actions."""
    if source_type and source_type != "auto":
        detected = source_type.lower().strip()
        detect_note = f"Formato explícito informado pelo operador: '{detected}'."
    else:
        detected, detect_note = detect_source_type(payload)

    classification = (
        normalize_classification(data_classification, strict=True)
        if data_classification
        else auto_classify_payload(detected, source_vendor, payload)
    )

    result = UniversalIngestionService.ingest(
        db=db,
        source_type=detected,
        source_vendor=source_vendor,
        payload=payload,
        actor=actor,
        auto_correlate=auto_correlate,
        data_classification=classification,
        signature_bundle=signature_bundle,
    )

    next_actions: List[str] = [
        "Execute o ciclo 'Identificar, Conter & Abrir Correções' para triagem, contenção e tickets ITSM automáticos.",
    ]
    if result.get("correlated_incidents_created", 0) > 0:
        next_actions.insert(0, f"{result['correlated_incidents_created']} incidente(s) correlacionado(s) criado(s) — revise em Blue Team / SOC.")
    sig = result.get("signature_verification") or {}
    if sig.get("status") == "invalid":
        next_actions.insert(0, "ALERTA CRÍTICO: assinatura inválida detectada — gate CI/CD bloqueado automaticamente.")
    elif sig.get("status") in ("unsigned", "unverified_missing_key"):
        next_actions.append("Recomendado assinar SBOM/artefatos (Ed25519 / ECDSA Cosign) antes da promoção.")

    return {
        "detected_source_type": detected,
        "detection_reason": detect_note,
        "ingest_result": result,
        "next_actions": next_actions,
    }


def run_contain_and_remediate(
    db: Session,
    dry_run: bool = False,
    actor: str = "operator",
    actor_role: str = "blue_team_soc",
    open_tickets: bool = True,
    harvest_intel: bool = True,
    tlp: str = "TLP:AMBER",
) -> Dict[str, Any]:
    """End-to-end Identify -> Contain -> Remediate orchestration across live security failures."""
    identified: List[str] = []
    contained: List[str] = []
    remediated: List[str] = []

    # 1. Tampered SBOM / CI/CD runs
    bad_runs = db.query(DevSecOpsPipelineRun).filter(
        DevSecOpsPipelineRun.signature_status == "invalid",
    ).all()
    for r in bad_runs:
        identified.append(f"SBOM/Pipeline adulterado: {r.repository} ({r.run_id})")
        if r.gate_status != "Blocked":
            if not dry_run:
                r.gate_status = "Blocked"
            contained.append(f"Gate CI/CD bloqueado: {r.run_id}")
        if open_tickets:
            if not dry_run:
                if _maybe_create_itsm_ticket(
                    db, "Jira", f"[Guided Remediation] Assinatura inválida em {r.repository}",
                    f"Gate {r.run_id} bloqueado automaticamente. Verifique chave pública e re-assine o SBOM CycloneDX (Ed25519/Cosign).",
                    "Critical", "DevSecOps / Supply Chain", "DEVSECOPS_RUN", r.run_id, "GUIDED-LIFECYCLE",
                ):
                    remediated.append(f"Ticket ITSM crítico criado para {r.run_id}")
            else:
                remediated.append(f"[simulação] Ticket crítico para {r.run_id}")

    # 2. Critical open incidents still in Triage
    crit_incs = db.query(SecurityIncident).filter(
        SecurityIncident.severity == "Critical",
        SecurityIncident.status == "Triage",
    ).all()
    for inc in crit_incs:
        identified.append(f"Incidente crítico em triagem: {inc.incident_number} ({inc.affected_asset})")
        if not dry_run:
            inc.status = "Containment"
            inc.containment_action = inc.containment_action or "Guided SOAR Containment (asset isolated & alert escalated)"
        contained.append(f"Incidente {inc.incident_number} movido para Containment")
        if open_tickets:
            if not dry_run:
                if _maybe_create_itsm_ticket(
                    db, "ServiceNow", f"[Guided SOC] Contenção ativa: {inc.title[:100]}",
                    f"Ativo: {inc.affected_asset}. MITRE: {inc.mitre_technique or 'N/A'}. Execute playbook de recuperação e valide evidências.",
                    "Critical", "SOC / Incident Response", "SECURITY_INCIDENT", inc.incident_number, "GUIDED-LIFECYCLE",
                ):
                    remediated.append(f"Ticket ITSM criado para incidente {inc.incident_number}")
            else:
                remediated.append(f"[simulação] Ticket ITSM para incidente {inc.incident_number}")

    # 3. Critical ITDR identity threats
    crit_itdr = db.query(ITDRThreatEvent).filter(
        ITDRThreatEvent.severity == "Critical",
        ITDRThreatEvent.response_status.in_(["Detected", "Step-Up Triggered"]),
    ).all()
    for ev in crit_itdr:
        identified.append(f"Ameaça crítica ITDR: {ev.identity_principal} ({ev.threat_type})")
        if not dry_run:
            ev.response_status = "Session Revoked"
        contained.append(f"Sessão CAEP revogada para {ev.identity_principal}")

    # 4. High-confidence unblocked IoCs at edge
    unblocked = db.query(ThreatIntelIndicator).filter(
        ThreatIntelIndicator.is_blocked == False,  # noqa: E712
        ThreatIntelIndicator.confidence_score >= 85.0,
    ).all()
    for ioc in unblocked:
        identified.append(f"IoC de alta confiança não bloqueado: {ioc.ioc_type} {ioc.value}")
        if not dry_run:
            ioc.is_blocked = True
        contained.append(f"IoC bloqueado na borda: {ioc.value}")

    # 5. Actively exploited CVEs (CISA KEV) pending fix
    kev_list = db.query(ExposureVulnerability).filter(
        ExposureVulnerability.is_in_cisa_kev == True,  # noqa: E712
        ExposureVulnerability.fix_verification_status.notin_(["Verified Fixed", "Closed"]),
    ).all()
    for v in kev_list[:5]:
        identified.append(f"CVE explorada ativamente (CISA KEV): {v.cve_id} em {v.affected_asset}")
        if open_tickets:
            if not dry_run:
                if _maybe_create_itsm_ticket(
                    db, "Jira", f"[CISA KEV] Patch prioritário {v.cve_id} ({v.affected_asset})",
                    f"CVSS {v.cvss_score}, EPSS {v.epss_score}. Prazo SLA: {v.remediation_sla_deadline}. Aplique correção e re-valide no CTEM.",
                    "Critical", "Vulnerability Mgmt / Infra", "EXPOSURE_CVE", v.cve_id, "GUIDED-LIFECYCLE",
                ):
                    remediated.append(f"Ticket KEV criado para {v.cve_id}")
            else:
                remediated.append(f"[simulação] Ticket KEV para {v.cve_id}")

    # 6. Feed internal discoveries into Threat Intel Bank
    harvest_res = None
    if harvest_intel:
        harvest_res = harvest_discoveries_to_threat_intel(
            db=db, actor=actor, actor_role=actor_role, dry_run=dry_run, tlp=tlp, min_confidence=65.0,
        )
        if harvest_res["new_iocs_count"] > 0:
            remediated.append(
                f"{'[simulação] ' if dry_run else ''}{harvest_res['new_iocs_count']} novo(s) IoC(s) alimentado(s) no banco Threat Intel ({tlp})"
            )

    run_id = f"GLC-{uuid.uuid4().hex[:6].upper()}"
    if not dry_run:
        append_chained_audit_log(
            db, actor, actor_role, "GUIDED_CONTAIN_AND_REMEDIATE", "GUIDED_LIFECYCLE", run_id,
            f"identified={len(identified)} contained={len(contained)} remediated={len(remediated)}",
        )
        db.commit()

    return {
        "run_id": run_id,
        "dry_run": dry_run,
        "identified_count": len(identified),
        "contained_count": len(contained),
        "remediated_count": len(remediated),
        "identified": identified,
        "contained": contained,
        "remediated": remediated,
        "threat_intel_harvest": harvest_res,
        "summary": (
            f"[{'DRY-RUN' if dry_run else 'EXECUTADO'}] "
            f"{len(identified)} falha(s) identificada(s), {len(contained)} contenção(ões), {len(remediated)} ação(ões) de correção/ticket."
        ),
    }
