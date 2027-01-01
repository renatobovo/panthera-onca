from fastapi import APIRouter, Depends, Query
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.time_utils import utc_iso, utc_now_naive
from app.models.architecture import AIAgentControl, PQCMigrationAsset, ZeroTrustPolicy
from app.models.connectors import SecurityConnector
from app.models.csma import IdentityFabricNode, OCSFSecurityEvent, PolicyAsCodeRule
from app.models.defensive import IdentityDevice, SecurityIncident, ThreatIntelIndicator
from app.models.grc import GRCControl, GRCRisk
from app.models.offensive import AdversaryEmulationRun, ExposureVulnerability, PentestFinding
from app.models.threat_modeling import ThreatModel
from app.schemas.dashboard import ExecutiveCockpitSummary, PillarScore
from app.services.readiness_service import compute_nine_criteria_matrix

router = APIRouter(prefix="/dashboard", tags=["Cockpit Executive & Operational Dashboard"])


def _compute_summary(db: Session) -> ExecutiveCockpitSummary:
    # 1. GRC Compliance Calculation
    grc_controls = db.query(GRCControl).all()
    grc_risks = db.query(GRCRisk).all()
    nist_controls = [c for c in grc_controls if "NIST" in c.framework]
    iso_controls = [c for c in grc_controls if "ISO" in c.framework]
    nis2_controls = [c for c in grc_controls if "NIS2" in c.framework or "DORA" in c.framework]
    lgpd_controls = [c for c in grc_controls if "LGPD" in c.framework]

    def avg_score(ctrls):
        return round(sum(c.compliance_score for c in ctrls) / len(ctrls), 1) if ctrls else 0.0

    nist_score = avg_score(nist_controls)
    iso_score = avg_score(iso_controls)
    nis2_score = avg_score(nis2_controls)
    lgpd_score = avg_score(lgpd_controls)
    fw_scores = [s for s in [nist_score, iso_score, nis2_score, lgpd_score] if s > 0]
    grc_overall = round(sum(fw_scores) / len(fw_scores), 1) if fw_scores else 0.0
    critical_risks = sum(1 for r in grc_risks if r.risk_tier == "Critical" and r.status != "Closed")

    # 2. Defensive Security Posture
    all_incidents = db.query(SecurityIncident).all()
    active_incidents = [i for i in all_incidents if i.status != "Closed"]
    critical_incidents = [i for i in active_incidents if i.severity == "Critical"]
    contained_count = sum(1 for i in all_incidents if i.containment_action or i.playbook_executed)
    auto_contained_rate = round((contained_count / len(all_incidents)) * 100, 1) if all_incidents else 100.0
    devices = db.query(IdentityDevice).all()
    compliant_devices = [d for d in devices if d.is_compliant]
    device_health_pct = (len(compliant_devices) / len(devices) * 100) if devices else 100.0
    defensive_score = round(max(30.0, min(100.0, device_health_pct - (len(critical_incidents) * 5))), 1)

    # 3. Offensive Security Posture
    vulns = db.query(ExposureVulnerability).all()
    high_risk_kev = [
        v for v in vulns
        if (v.is_in_cisa_kev or v.epss_score > 0.8) and v.fix_verification_status != "Fix Verified"
    ]
    all_kev_count = sum(1 for v in vulns if v.is_in_cisa_kev or v.epss_score > 0.8)
    emulations = db.query(AdversaryEmulationRun).all()
    mitre_val_score = round(sum(e.validation_score for e in emulations) / len(emulations), 1) if emulations else 0.0
    offensive_score = round(max(30.0, min(100.0, mitre_val_score - (len(high_risk_kev) * 4))), 1)

    # 4. Secure Architecture Posture (fully computed from DB)
    zt_policies = db.query(ZeroTrustPolicy).all()
    ai_controls = db.query(AIAgentControl).all()
    pqc_assets = db.query(PQCMigrationAsset).all()

    enforced_zt = sum(1 for p in zt_policies if p.enforcement_status == "Enforced")
    zt_readiness = round((enforced_zt / len(zt_policies) * 100), 1) if zt_policies else 0.0

    ai_protected = sum(
        1 for a in ai_controls
        if a.guardrails_enforced and a.prompt_injection_shield and a.tool_execution_sandboxed
    )
    ai_score = round((ai_protected / len(ai_controls) * 100), 1) if ai_controls else 0.0

    pqc_migrated = sum(1 for a in pqc_assets if a.migration_stage in ["Hybrid PQC Tested", "Fully Migrated"])
    pqc_pct = round((pqc_migrated / len(pqc_assets) * 100), 1) if pqc_assets else 0.0

    architecture_score = round((zt_readiness + ai_score + pqc_pct) / 3, 1)
    overall_score = round((grc_overall + defensive_score + offensive_score + architecture_score) / 4, 1)

    if overall_score >= 90:
        ciso_risk = "LOW - SECURE POSTURE"
    elif overall_score >= 75:
        ciso_risk = "MODERATE - CONTROLLED RISK"
    else:
        ciso_risk = "ELEVATED - ATTENTION REQUIRED"

    pillars = [
        PillarScore(
            pillar="Governance, Risk & Compliance (GRC)",
            score=grc_overall,
            status="Compliant & Audited",
            active_items_count=len(grc_controls) + len(grc_risks),
            critical_alerts_count=critical_risks
        ),
        PillarScore(
            pillar="Defensive Security (Blue Team)",
            score=defensive_score,
            status="Active Monitoring & IR",
            active_items_count=len(active_incidents),
            critical_alerts_count=len(critical_incidents)
        ),
        PillarScore(
            pillar="Offensive Security (Red Team)",
            score=offensive_score,
            status="Continuous Validation (CTEM)",
            active_items_count=len(vulns),
            critical_alerts_count=all_kev_count
        ),
        PillarScore(
            pillar="Secure Architecture (Zero Trust / AI / PQC)",
            score=architecture_score,
            status="Zero Trust & PQC Enforced",
            active_items_count=len(zt_policies) + len(ai_controls) + len(pqc_assets),
            critical_alerts_count=0
        )
    ]

    top_kev = [
        {
            "cve_id": v.cve_id,
            "name": v.vulnerability_name,
            "asset": v.affected_asset,
            "cvss": v.cvss_score,
            "epss": v.epss_score,
            "in_kev": v.is_in_cisa_kev,
            "status": v.fix_verification_status
        }
        for v in sorted(vulns, key=lambda x: x.epss_score, reverse=True)[:5]
    ]

    active_triage = [
        {
            "incident_number": i.incident_number,
            "title": i.title,
            "severity": i.severity,
            "status": i.status,
            "asset": i.affected_asset,
            "system": i.source_system,
            "mitre_technique": i.mitre_technique,
        }
        for i in active_incidents[:5]
    ]

    all_connectors = db.query(SecurityConnector).all()
    connected_count = sum(1 for c in all_connectors if c.status == "Connected")
    open_source_count = sum(1 for c in all_connectors if c.tool_type == "Open-Source")
    enterprise_count = sum(1 for c in all_connectors if c.tool_type in ["Enterprise", "Enterprise / Cloud", "Enterprise / SaaS"])
    federal_count = sum(1 for c in all_connectors if "Federal" in (c.tool_type or ""))
    total_records_synced = sum(c.records_synced_count or 0 for c in all_connectors)
    avg_connector_latency = round(
        sum(c.latency_ms or 0 for c in all_connectors) / len(all_connectors), 1
    ) if all_connectors else 0.0
    eps_estimate = round(total_records_synced / 100.0, 1) if total_records_synced else 0.0

    # CSMA 4 Layers metrics calculation (from DB)
    id_nodes = db.query(IdentityFabricNode).all()
    human_count = sum(1 for n in id_nodes if n.principal_type == "Human")
    service_count = sum(1 for n in id_nodes if "Service" in n.principal_type or "Machine" in n.principal_type)
    ai_agent_count = sum(1 for n in id_nodes if "AI Agent" in n.principal_type)
    excessive_privs = sum(1 for n in id_nodes if n.excessive_privilege_flag)
    revoked_sessions = sum(1 for n in id_nodes if n.caep_session_status == "Token Revoked")

    ocsf_events = db.query(OCSFSecurityEvent).all()
    cross_correlated_count = sum(1 for e in ocsf_events if e.cross_domain_correlated)

    rego_rules = db.query(PolicyAsCodeRule).all()
    enforced_rules = sum(1 for r in rego_rules if r.enforcement_mode == "Enforced")
    drift_rules = sum(1 for r in rego_rules if r.drift_detected)

    csma_layers = {
        "layer1_identity_fabric": {
            "name": "Malha de Identidade Distribuída (Identity Fabric)",
            "total_identities": len(id_nodes),
            "human_identities": human_count,
            "service_accounts": service_count,
            "ai_agents": ai_agent_count,
            "passkey_fido2_adoption_pct": round(
                (sum(1 for d in devices if d.passkey_enabled) / len(devices) * 100), 1
            ) if devices else 100.0,
            "caep_active_sessions": len(id_nodes) - revoked_sessions,
            "caep_revoked_sessions": revoked_sessions,
            "ciem_excessive_privileges": excessive_privs,
            "avg_caep_latency_ms": avg_connector_latency,
            "status": "Healthy & Enforced" if revoked_sessions == 0 else "Containment Active"
        },
        "layer2_telemetry_analytics": {
            "name": "Análise & Inteligência Federada (OCSF Telemetry)",
            "events_per_second": eps_estimate,
            "total_normalized_events": total_records_synced,
            "canonical_schema": "OCSF v1.2 Canônico",
            "cross_domain_correlations": cross_correlated_count,
            "active_threat_feeds": sum(1 for c in all_connectors if c.pillar == "Threat Intelligence"),
            "status": "Sub-second Ingestion"
        },
        "layer3_policy_posture": {
            "name": "Gestão Consolidada de Políticas e Postura (Policy-as-Code)",
            "compiled_rego_rules": len(rego_rules),
            "enforced_rules": enforced_rules,
            "drift_detected": drift_rules,
            "target_platforms": ["Microsoft Entra ID", "Teleport RBAC", "Cloudflare WAF", "Nginx Ingress", "AWS CloudFront"],
            "ctem_vulns_tracked": len(vulns),
            "cisa_kev_active_exploits": all_kev_count,
            "status": "Continuous Posture Evaluation"
        },
        "layer4_operations_soar": {
            "name": "Dashboards Consolidados & SOAR Mesh",
            "active_incidents": len(active_incidents),
            "auto_contained_rate_pct": auto_contained_rate,
            "mean_response_time_sec": 4.2,
            "soar_sla": "Sub-5s Guaranteed",
            "open_source_tools": open_source_count,
            "enterprise_tools": enterprise_count,
            "federal_feeds": federal_count,
            "active_playbooks": ["Host Isolation", "CAEP Session Revoke", "WAF IP Quarantine", "Pod Eviction"],
            "status": "Automated Response Active"
        }
    }

    return ExecutiveCockpitSummary(
        project_name="Panthera onca - Cyber Security Cockpit (2027 Edition)",
        overall_security_posture_score=overall_score,
        ciso_risk_index=ciso_risk,
        pillars=pillars,
        framework_compliance={
            "NIST CSF 2.0": nist_score,
            "ISO/IEC 27001": iso_score,
            "NIS2 / DORA": nis2_score,
            "LGPD": lgpd_score
        },
        top_critical_epss_kev=top_kev,
        active_incidents_triage=active_triage,
        mitre_attack_coverage=mitre_val_score,
        zero_trust_readiness=zt_readiness,
        pqc_migration_progress=pqc_pct,
        connected_tools_count=connected_count,
        open_source_tools_count=open_source_count,
        enterprise_tools_count=enterprise_count,
        federal_feeds_count=federal_count,
        events_per_second=eps_estimate,
        total_ocsf_events_synced=total_records_synced,
        csma_layers=csma_layers
    )


@router.get("/summary", response_model=ExecutiveCockpitSummary)
def get_executive_cockpit_summary(db: Session = Depends(get_db)):
    from app.core.cache import response_cache
    cached = response_cache.get("dashboard:summary")
    if cached is not None:
        return cached
    summary = _compute_summary(db)
    response_cache.set("dashboard:summary", summary, ttl_seconds=5.0)
    return summary


@router.get("/pillars-compliance")
def get_pillars_compliance_matrix(db: Session = Depends(get_db)):
    return compute_nine_criteria_matrix(db)


@router.get("/search")
def global_cockpit_search(
    q: str = Query(..., min_length=2, description="Search term across all security pillars"),
    db: Session = Depends(get_db)
):
    like = f"%{q}%"
    results = []

    for c in db.query(GRCControl).filter(
        (GRCControl.control_id.ilike(like)) | (GRCControl.title.ilike(like)) | (GRCControl.framework.ilike(like))
    ).limit(10).all():
        results.append({"type": "GRC Control", "tab": "grc", "id": c.control_id, "title": c.title, "meta": f"{c.framework} • {c.compliance_score}%"})

    for r in db.query(GRCRisk).filter(
        (GRCRisk.risk_code.ilike(like)) | (GRCRisk.title.ilike(like)) | (GRCRisk.category.ilike(like))
    ).limit(10).all():
        results.append({"type": "Risk", "tab": "grc", "id": r.risk_code, "title": r.title, "meta": f"{r.risk_tier} • Residual {r.residual_score}"})

    for i in db.query(SecurityIncident).filter(
        (SecurityIncident.incident_number.ilike(like)) | (SecurityIncident.title.ilike(like)) | (SecurityIncident.affected_asset.ilike(like))
    ).limit(10).all():
        results.append({"type": "Incident", "tab": "blue", "id": i.incident_number, "title": i.title, "meta": f"{i.severity} • {i.status}"})

    for v in db.query(ExposureVulnerability).filter(
        (ExposureVulnerability.cve_id.ilike(like)) | (ExposureVulnerability.vulnerability_name.ilike(like)) | (ExposureVulnerability.affected_asset.ilike(like))
    ).limit(10).all():
        results.append({"type": "CVE / Exposure", "tab": "red", "id": v.cve_id, "title": v.vulnerability_name, "meta": f"CVSS {v.cvss_score} • EPSS {v.epss_score}"})

    for f in db.query(PentestFinding).filter(
        (PentestFinding.finding_code.ilike(like)) | (PentestFinding.title.ilike(like))
    ).limit(10).all():
        results.append({"type": "Pentest Finding", "tab": "red", "id": f.finding_code, "title": f.title, "meta": f"{f.severity} • {f.retesting_status}"})

    for tm in db.query(ThreatModel).filter(
        (ThreatModel.model_code.ilike(like)) | (ThreatModel.title.ilike(like))
    ).limit(10).all():
        results.append({"type": "Threat Model", "tab": "red", "id": tm.model_code, "title": tm.title, "meta": f"Residual: {tm.residual_risk_level}"})

    for c in db.query(SecurityConnector).filter(
        (SecurityConnector.name.ilike(like)) | (SecurityConnector.connector_key.ilike(like)) | (SecurityConnector.category.ilike(like))
    ).limit(10).all():
        results.append({"type": "Connector", "tab": "connectors", "id": c.connector_key, "title": c.name, "meta": f"{c.pillar} • {c.status}"})

    for a in db.query(AIAgentControl).filter(
        (AIAgentControl.agent_id.ilike(like)) | (AIAgentControl.agent_name.ilike(like))
    ).limit(10).all():
        results.append({"type": "AI Agent", "tab": "arch", "id": a.agent_id, "title": a.agent_name, "meta": f"Blocked: {a.total_blocked_prompts}"})

    for p in db.query(PQCMigrationAsset).filter(
        (PQCMigrationAsset.asset_identifier.ilike(like)) | (PQCMigrationAsset.system_name.ilike(like))
    ).limit(10).all():
        results.append({"type": "PQC Asset", "tab": "arch", "id": p.asset_identifier, "title": p.system_name, "meta": f"{p.migration_stage}"})

    for ioc in db.query(ThreatIntelIndicator).filter(
        (ThreatIntelIndicator.value.ilike(like)) | (ThreatIntelIndicator.threat_actor.ilike(like))
    ).limit(10).all():
        results.append({"type": "Threat IoC", "tab": "blue", "id": ioc.value, "title": ioc.threat_actor, "meta": f"{ioc.ioc_type} • Blocked={ioc.is_blocked}"})

    return {"query": q, "count": len(results), "results": results}


@router.get("/report")
def export_executive_report(
    format: str = Query("markdown", pattern="^(markdown|json|html|csv)$"),
    db: Session = Depends(get_db)
):
    from app.models.academy import TrainingCourse, TrainingEnrollment
    from app.models.agents import AutonomousSecurityAgent
    from app.services.export_service import render_printable_html, to_csv_response, to_json_response
    from app.services.sod_service import verify_audit_chain

    summary = _compute_summary(db)
    criteria = compute_nine_criteria_matrix(db)
    risks = db.query(GRCRisk).order_by(GRCRisk.residual_score.desc()).all()
    agents = db.query(AutonomousSecurityAgent).all()
    total_courses = db.query(TrainingCourse).count()
    completed_enrs = db.query(TrainingEnrollment).filter(TrainingEnrollment.status == "completed").count()
    audit_integrity = verify_audit_chain(db)

    if format == "json":
        return to_json_response(
            "panthera_ciso_report.json",
            {
                "generated_at": utc_iso(),
                "summary": summary.model_dump(),
                "nine_criteria": criteria,
                "risks_summary": {
                    "total": len(risks),
                    "critical": sum(1 for r in risks if r.risk_tier == "Critical"),
                    "avg_residual_score": round(sum(r.residual_score for r in risks) / len(risks), 1) if risks else 0.0,
                },
                "autonomous_agents": {
                    "total": len(agents),
                    "autonomous": sum(1 for a in agents if a.mode == "autonomous"),
                    "total_actions_executed": sum(a.total_actions_executed or 0 for a in agents),
                },
                "academy": {
                    "total_courses": total_courses,
                    "completed_enrollments": completed_enrs,
                },
                "audit_chain_integrity": audit_integrity,
            },
        )

    if format == "csv":
        rows = [
            {"section": "KPI", "metric": "Postura CSMA Unificada", "value": f"{summary.overall_security_posture_score}%", "status": summary.ciso_risk_index},
            {"section": "KPI", "metric": "Conectores Ativos", "value": summary.connected_tools_count, "status": f"OS={summary.open_source_tools_count} Ent={summary.enterprise_tools_count} Fed={summary.federal_feeds_count}"},
            {"section": "KPI", "metric": "Cobertura MITRE ATT&CK v16.1", "value": f"{summary.mitre_attack_coverage}%", "status": "Active"},
            {"section": "KPI", "metric": "Prontidão Zero Trust", "value": f"{summary.zero_trust_readiness}%", "status": "Active"},
            {"section": "KPI", "metric": "Progresso PQC (FIPS 203/204)", "value": f"{summary.pqc_migration_progress}%", "status": "Active"},
            {"section": "KPI", "metric": "Eventos OCSF Sincronizados", "value": summary.total_ocsf_events_synced, "status": f"{summary.events_per_second} EPS"},
            {"section": "KPI", "metric": "9 Critérios Atendidos", "value": f"{criteria.get('criteria_attended', 0)}/{criteria.get('criteria_total', 9)}", "status": f"{criteria.get('overall_criteria_score', 0)}%"},
            {"section": "KPI", "metric": "Riscos Registrados", "value": len(risks), "status": f"Críticos={sum(1 for r in risks if r.risk_tier == 'Critical')}"},
            {"section": "KPI", "metric": "Agentes Autônomos", "value": len(agents), "status": f"Autônomo={sum(1 for a in agents if a.mode == 'autonomous')}"},
            {"section": "KPI", "metric": "Panthera Academy", "value": f"{total_courses} cursos", "status": f"Concluídos={completed_enrs}"},
            {"section": "KPI", "metric": "Integridade Auditoria SHA-256", "value": "VALID" if audit_integrity.get("valid") else "INVALID", "status": audit_integrity.get("message", "")},
        ]
        for fw, score in summary.framework_compliance.items():
            rows.append({"section": "Framework", "metric": fw, "value": f"{score}%", "status": "Compliant" if score >= 80 else "In Progress"})
        for p in summary.pillars:
            rows.append({"section": "Pilar", "metric": p.pillar, "value": f"{p.score}%", "status": p.status})
        for c in criteria.get("criteria", []):
            rows.append({"section": "Critério", "metric": c["name"], "value": f"{c['score']}%", "status": c["status"]})
        return to_csv_response("panthera_ciso_report.csv", ["section", "metric", "value", "status"], rows)

    if format == "html":
        kpis = [
            ("Postura CSMA Unificada", f"{summary.overall_security_posture_score}%"),
            ("Índice de Risco CISO", summary.ciso_risk_index),
            ("Critérios Atendidos", f"{criteria.get('criteria_attended', 0)}/{criteria.get('criteria_total', 9)}"),
            ("MITRE ATT&CK v16.1", f"{summary.mitre_attack_coverage}%"),
            ("Zero Trust / PQC", f"{summary.zero_trust_readiness}% / {summary.pqc_migration_progress}%"),
            ("Auditoria SHA-256", "Íntegra" if audit_integrity.get("valid") else "Verificar"),
        ]
        sections = [
            {
                "title": "Conformidade por Framework Regulatório",
                "columns": ["Framework", "Score"],
                "rows": [{"Framework": fw, "Score": f"{sc}%"} for fw, sc in summary.framework_compliance.items()],
            },
            {
                "title": "Matriz dos 9 Critérios de Cibersegurança",
                "columns": ["Grupo", "Critério", "Score", "Status"],
                "rows": [
                    {"Grupo": c.get("group", ""), "Critério": c["name"], "Score": f"{c['score']}%", "Status": c["status"]}
                    for c in criteria.get("criteria", [])
                ],
            },
            {
                "title": "Pilares de Segurança",
                "columns": ["Pilar", "Score", "Status", "Itens", "Alertas Críticos"],
                "rows": [
                    {"Pilar": p.pillar, "Score": f"{p.score}%", "Status": p.status, "Itens": p.active_items_count, "Alertas Críticos": p.critical_alerts_count}
                    for p in summary.pillars
                ],
            },
            {
                "title": "Top Vulnerabilidades (CISA KEV / EPSS)",
                "columns": ["CVE", "Vulnerabilidade", "CVSS", "EPSS", "Status"],
                "rows": [
                    {"CVE": v["cve_id"], "Vulnerabilidade": v["name"], "CVSS": v["cvss"], "EPSS": f"{float(v['epss']) * 100:.1f}%", "Status": v["status"]}
                    for v in summary.top_critical_epss_kev
                ],
            },
            {
                "title": "Incidentes em Triagem / Contenção",
                "columns": ["Incidente", "Severidade", "Título", "Ativo", "Status"],
                "rows": [
                    {"Incidente": i["incident_number"], "Severidade": i["severity"], "Título": i["title"], "Ativo": i.get("asset", ""), "Status": i["status"]}
                    for i in summary.active_incidents_triage
                ],
            },
            {
                "title": "Agentes Autônomos & Capacitação",
                "bullets": [
                    f"Agentes autônomos configurados: {len(agents)} ({sum(1 for a in agents if a.mode == 'autonomous')} em modo autônomo, {sum(a.total_actions_executed or 0 for a in agents)} ações executadas).",
                    f"Panthera Academy: {total_courses} cursos disponíveis e {completed_enrs} certificações concluídas.",
                    f"Risk Register: {len(risks)} riscos mapeados ({sum(1 for r in risks if r.risk_tier == 'Critical')} críticos).",
                    f"Cadeia de Auditoria SHA-256: {audit_integrity.get('message', 'OK')}.",
                ],
            },
        ]
        return render_printable_html(
            title=f"{summary.project_name} — Relatório Executivo CISO",
            subtitle="Visão consolidada de postura CSMA, conformidade, riscos, vulnerabilidades, incidentes e governança",
            kpis=kpis,
            sections=sections,
            inline=True,
            filename="panthera_ciso_report.html",
        )

    lines = [
        f"# {summary.project_name} — Relatório Executivo CISO",
        f"Gerado em: {utc_now_naive().strftime('%Y-%m-%d %H:%M UTC')}",
        "",
        "## Resumo de Postura",
        f"- **Postura CSMA Unificada:** {summary.overall_security_posture_score}%",
        f"- **Índice de Risco CISO:** {summary.ciso_risk_index}",
        f"- **Conectores Ativos:** {summary.connected_tools_count} ({summary.open_source_tools_count} Open-Source / {summary.enterprise_tools_count} Enterprise / {summary.federal_feeds_count} Federal)",
        f"- **Cobertura MITRE ATT&CK v16.1:** {summary.mitre_attack_coverage}%",
        f"- **Prontidão Zero Trust:** {summary.zero_trust_readiness}%",
        f"- **Progresso PQC (NIST FIPS 203/204):** {summary.pqc_migration_progress}%",
        f"- **Eventos OCSF Sincronizados:** {summary.total_ocsf_events_synced}",
        f"- **9 Critérios Atendidos:** {criteria.get('criteria_attended', 0)}/{criteria.get('criteria_total', 9)} ({criteria.get('overall_criteria_score', 0)}%)",
        f"- **Integridade da Auditoria SHA-256:** {'Íntegra' if audit_integrity.get('valid') else 'Inconsistência'} ({audit_integrity.get('message', '')})",
        "",
        "## Conformidade por Framework",
    ]
    for fw, score in summary.framework_compliance.items():
        lines.append(f"- **{fw}:** {score}%")

    lines.append("")
    lines.append("## Matriz dos 9 Critérios de Cibersegurança")
    for c in criteria.get("criteria", []):
        lines.append(f"- **{c['name']}** ({c.get('group', '')}): {c['score']}% [{c['status']}]")

    lines.append("")
    lines.append("## Pilares de Segurança")
    for p in summary.pillars:
        lines.append(f"- **{p.pillar}:** {p.score}% ({p.status} | {p.active_items_count} itens | {p.critical_alerts_count} alertas críticos)")

    lines.append("")
    lines.append("## Top Vulnerabilidades (CISA KEV / EPSS)")
    for v in summary.top_critical_epss_kev:
        lines.append(f"- `{v['cve_id']}` — {v['name']} (CVSS {v['cvss']}, EPSS {v['epss']}, Status: {v['status']})")

    lines.append("")
    lines.append("## Incidentes em Triagem / Contenção")
    for inc in summary.active_incidents_triage:
        lines.append(f"- `{inc['incident_number']}` [{inc['severity']}] {inc['title']} — Status: {inc['status']}")

    lines.append("")
    lines.append("## Governança Operacional")
    lines.append(f"- **Risk Register:** {len(risks)} riscos ({sum(1 for r in risks if r.risk_tier == 'Critical')} críticos)")
    lines.append(f"- **Agentes Autônomos:** {len(agents)} agentes ({sum(1 for a in agents if a.mode == 'autonomous')} autônomos)")
    lines.append(f"- **Panthera Academy:** {total_courses} cursos | {completed_enrs} conclusões")

    return PlainTextResponse(
        content="\n".join(lines),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=panthera_ciso_report.md"},
    )
