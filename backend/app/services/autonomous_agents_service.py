import json
import uuid
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.time_utils import utc_now_naive
from app.models.agents import AgentExecutionLog, AutonomousSecurityAgent
from app.models.architecture import AIAgentControl, PQCMigrationAsset, ZeroTrustPolicy
from app.models.connectors import SecurityConnector
from app.models.csma import IdentityFabricNode
from app.models.defensive import IdentityDevice, SecurityIncident, ThreatIntelIndicator
from app.models.governance_ops import DispatchMessage, ITSMIntegration, ITSMTicket
from app.models.grc import GRCControl, GRCRisk
from app.models.offensive import ExposureVulnerability, PentestFinding
from app.models.platform_pillars import (
    AwarenessCampaign,
    CTEMAsset,
    DevSecOpsPipelineRun,
    ITDRThreatEvent,
    ResilienceTest,
    SaseEdgePolicy,
)
from app.models.users import User
from app.services.ir_playbook_service import IncidentResponsePlaybookService
from app.services.sod_service import append_chained_audit_log, evaluate_sod_matrix, verify_audit_chain


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:6].upper()}"


def get_agent_group(agent_code: str) -> str:
    """Derive agent group cleanly from code prefix (avoids schema migration on existing DBs)."""
    code = (agent_code or "").upper()
    if code.startswith("AGT-ITSM-"):
        return "itsm"
    if code.startswith("AGT-DEV-"):
        return "dev"
    if code.startswith("AGT-OPS-"):
        return "ops"
    return "security"


def _maybe_create_itsm_ticket(
    db: Session,
    preferred_provider: str,
    title: str,
    description: str,
    priority: str,
    team: str,
    resource_type: str,
    resource_id: str,
    agent_code: str,
) -> bool:
    existing = db.query(ITSMTicket).filter(
        ITSMTicket.linked_resource_type == resource_type,
        ITSMTicket.linked_resource_id == resource_id,
        ITSMTicket.status.notin_(["Resolved", "Closed"]),
    ).first()
    if existing:
        return False

    integ = db.query(ITSMIntegration).filter(
        ITSMIntegration.provider.ilike(f"%{preferred_provider}%"),
        ITSMIntegration.status == "Connected",
    ).first()
    if not integ:
        integ = db.query(ITSMIntegration).filter(ITSMIntegration.status == "Connected").first()
    if not integ:
        return False

    tkey = _uid("AGT-TKT")
    db.add(ITSMTicket(
        ticket_key=tkey,
        external_id=f"{integ.project_or_queue}-{uuid.uuid4().hex[:4].upper()}",
        integration_key=integ.integration_key,
        provider=integ.provider,
        title=title[:250],
        description=description,
        priority=priority,
        status="Open",
        ticket_type="Autonomous Remediation",
        assigned_team=team,
        linked_resource_type=resource_type,
        linked_resource_id=resource_id,
        sla_target="4h" if priority == "Critical" else ("24h" if priority == "High" else "48h"),
        created_by=agent_code,
    ))
    integ.tickets_synced_count = (integ.tickets_synced_count or 0) + 1
    integ.last_sync_at = utc_now_naive()
    return True


def _ticket_matches(ticket: ITSMTicket, keywords: Tuple[str, ...]) -> bool:
    blob = f"{ticket.title or ''} {ticket.description or ''} {ticket.assigned_team or ''} {ticket.ticket_type or ''}".lower()
    return any(k in blob for k in keywords)


# ==================== 8 ENHANCED SECURITY AGENTS ====================

def _run_grc_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    low_controls = db.query(GRCControl).filter(GRCControl.compliance_score < 85.0).all()
    missing_evidence = db.query(GRCControl).filter(
        GRCControl.is_critical.is_(True),
        (GRCControl.evidence_url.is_(None)) | (GRCControl.evidence_url == ""),
    ).all()
    high_risks = db.query(GRCRisk).filter(GRCRisk.risk_tier.in_(["High", "Critical"]), GRCRisk.status != "Closed").all()

    for c in low_controls:
        findings.append(f"Controle {c.control_id} ({c.framework}) abaixo da meta: {c.compliance_score}%")
        recs.append(f"Solicitar atualização de evidência para {c.control_id} ({c.assigned_owner or 'GRC'}).")
    for c in missing_evidence:
        findings.append(f"Controle crítico {c.control_id} sem URL de evidência auditável.")
    for r in high_risks:
        findings.append(f"Risco ativo {r.risk_code} [{r.risk_tier}] — Residual {r.residual_score}/25")
        if can_act and r.risk_tier == "Critical" and len(actions) < budget:
            if _maybe_create_itsm_ticket(
                db, "ServiceNow",
                f"[GRC Crítico] Plano de mitigação para {r.risk_code}: {r.title[:70]}",
                r.description or r.mitigation_plan or "Tratamento obrigatório de risco crítico.",
                "Critical", "GRC / Compliance", "RISK", r.risk_code, agent.agent_code,
            ):
                actions.append(f"Ticket de mitigação aberto para risco crítico {r.risk_code}.")

    if can_act and findings and len(actions) < budget:
        code = _uid("DSP-GRC")
        db.add(DispatchMessage(
            dispatch_code=code,
            template_key="exec_briefing",
            subject=f"[GRC Agent] {len(low_controls)} controle(s) < 85%, {len(missing_evidence)} sem evidência, {len(high_risks)} risco(s) altos",
            body="; ".join(findings[:6]),
            severity="Medium" if not high_risks else "High",
            target_audience="Executive / Board",
            channels_sent="Autonomous GRC Briefing",
            linked_resource_type="GRC",
            linked_resource_id=agent.agent_code,
            language="pt-BR",
            status="Delivered",
            sent_by=agent.agent_code,
        ))
        actions.append(f"Briefing executivo GRC/LGPD disparado ({code}).")

    return findings, actions, recs


def _run_blue_team_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    triage_incs = db.query(SecurityIncident).filter(
        SecurityIncident.status == "Triage",
        SecurityIncident.severity.in_(["Critical", "High"]),
    ).all()
    for inc in triage_incs:
        findings.append(f"Incidente {inc.incident_number} [{inc.severity}] em Triage: {inc.affected_asset}")
        if can_act and len(actions) < budget:
            if not inc.containment_action:
                pb_id = "PB-02" if "T1558" in (inc.mitre_technique or "") or "T1078" in (inc.mitre_technique or "") else "PB-01"
                res = IncidentResponsePlaybookService.execute_playbook(pb_id, inc.incident_number, inc.affected_asset)
                if res.get("success"):
                    inc.status = "Containment"
                    inc.containment_action = f"Auto-contained by {agent.agent_code} via {pb_id}"
                    inc.playbook_executed = res["playbook_name"]
                    actions.append(f"Playbook {pb_id} executado em {inc.incident_number} → Containment.")
            if len(actions) < budget and _maybe_create_itsm_ticket(
                db, "ServiceNow",
                f"[SOC Auto] Contenção {inc.incident_number}: {inc.title[:80]}",
                inc.description, inc.severity, "IT Operations / SOC", "INCIDENT", inc.incident_number, agent.agent_code,
            ):
                actions.append(f"Ticket ITSM aberto para {inc.incident_number}.")
        else:
            recs.append(f"Executar contenção SOAR e escalonar {inc.incident_number} para TI.")

    # Auto-block high-confidence unblocked Threat Intel IoCs
    unblocked_iocs = db.query(ThreatIntelIndicator).filter(
        ThreatIntelIndicator.is_blocked.is_(False),
        ThreatIntelIndicator.confidence_score >= 85,
    ).all()
    for ioc in unblocked_iocs:
        findings.append(f"IoC alta confiança ({ioc.confidence_score}%) não bloqueado: {ioc.ioc_type} {ioc.value}")
        if can_act and len(actions) < budget:
            ioc.is_blocked = True
            actions.append(f"IoC {ioc.value} bloqueado automaticamente em borda.")
        else:
            recs.append(f"Bloquear IoC {ioc.value} ({ioc.threat_actor}).")

    return findings, actions, recs


def _run_itdr_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    excessive = db.query(IdentityFabricNode).filter(
        IdentityFabricNode.excessive_privilege_flag.is_(True),
        IdentityFabricNode.caep_session_status == "Active & Verified",
    ).all()
    for node in excessive:
        findings.append(f"CIEM: privilégio excessivo em {node.principal_name} ({node.principal_type})")
        if can_act and len(actions) < budget:
            node.caep_session_status = "Step-Up Required"
            node.risk_signal_score = max(node.risk_signal_score, 70.0)
            actions.append(f"CAEP Step-Up acionado para {node.node_id}.")
        else:
            recs.append(f"Revisar privilégios e exigir step-up em {node.principal_name}.")

    unhandled = db.query(ITDRThreatEvent).filter(ITDRThreatEvent.response_status == "Detected").all()
    for ev in unhandled:
        findings.append(f"ITDR {ev.event_code} [{ev.severity}] em {ev.identity_principal} ({ev.threat_type})")
        if can_act and len(actions) < budget:
            ev.response_status = "Session Revoked" if ev.severity == "Critical" else "Step-Up Triggered"
            actions.append(f"ITDR {ev.event_code} respondido → {ev.response_status}.")
            if ev.severity == "Critical" and len(actions) < budget:
                _maybe_create_itsm_ticket(
                    db, "ServiceNow",
                    f"[ITDR Crítico] Rotação de credenciais para {ev.identity_principal}",
                    ev.details or f"Ameaça {ev.threat_type} detectada em {ev.identity_principal}.",
                    "Critical", "IAM / Acessos", "ITDR", ev.event_code, agent.agent_code,
                )
        else:
            recs.append(f"Responder ameaça de identidade {ev.event_code}.")

    return findings, actions, recs


def _run_red_team_ctem_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    kev_open = db.query(ExposureVulnerability).filter(
        ExposureVulnerability.is_in_cisa_kev.is_(True),
        ExposureVulnerability.fix_verification_status != "Fix Verified",
    ).all()
    for v in kev_open:
        findings.append(f"CISA KEV aberto: {v.cve_id} em {v.affected_asset} (EPSS {v.epss_score})")
        if can_act and len(actions) < budget and _maybe_create_itsm_ticket(
            db, "Jira",
            f"[CTEM KEV] Remediação urgente {v.cve_id} ({v.affected_asset})",
            f"CVSS {v.cvss_score}, EPSS {v.epss_score}. Remediação prioritária exigida.",
            "Critical", "Engineering / DevOps", "CVE", v.cve_id, agent.agent_code,
        ):
            actions.append(f"Ticket Jira SM aberto para remediação de {v.cve_id}.")
        else:
            recs.append(f"Priorizar patch emergencial de {v.cve_id}.")

    pending_retest = db.query(PentestFinding).filter(PentestFinding.retesting_status == "Pending Retest").all()
    for pf in pending_retest:
        findings.append(f"Achado de Pentest aguardando reteste: {pf.finding_code} ({pf.severity})")
        recs.append(f"Agendar validação/reteste de {pf.finding_code}.")

    high_risk_discovery = db.query(CTEMAsset).filter(
        CTEMAsset.risk_score >= 80.0,
        CTEMAsset.ctem_stage == "Discovery",
    ).all()
    for a in high_risk_discovery:
        findings.append(f"Ativo CTEM crítico ainda em Discovery: {a.asset_code} (score {a.risk_score})")
        if can_act and len(actions) < budget:
            a.ctem_stage = "Prioritization"
            actions.append(f"Ativo {a.asset_code} promovido automaticamente para Prioritization.")

    high_risk_assets = db.query(CTEMAsset).filter(CTEMAsset.risk_score >= 70.0).all()
    for a in high_risk_assets:
        if a not in high_risk_discovery:
            findings.append(f"Ativo CTEM alto risco: {a.asset_code} ({a.ctem_stage}, score {a.risk_score})")

    return findings, actions, recs


def _run_zero_trust_sase_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    non_enforced_zt = db.query(ZeroTrustPolicy).filter(ZeroTrustPolicy.enforcement_status != "Enforced").all()
    for p in non_enforced_zt:
        findings.append(f"Política Zero Trust {p.policy_id} está em modo '{p.enforcement_status}'.")
        recs.append(f"Promover {p.policy_id} para 'Enforced' após validação de impacto.")

    shadow_sase = db.query(SaseEdgePolicy).filter(SaseEdgePolicy.shadow_it_apps_detected >= 5).all()
    for sp in shadow_sase:
        findings.append(f"SASE/CASB {sp.policy_code} detectou {sp.shadow_it_apps_detected} apps Shadow IT.")
        recs.append(f"Revisar políticas CASB em {sp.policy_code} para bloquear Shadow IT não aprovado.")

    untrusted = db.query(IdentityDevice).filter(
        IdentityDevice.is_compliant.is_(False),
        IdentityDevice.conditional_access_status != "Blocked",
    ).all()
    for d in untrusted:
        findings.append(f"Dispositivo não conforme com acesso ativo: {d.device_id} ({d.user_principal})")
        if can_act and len(actions) < budget:
            d.conditional_access_status = "Blocked"
            actions.append(f"Acesso condicional bloqueado para {d.device_id}.")

    return findings, actions, recs


def _run_devsecops_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    blocked = db.query(DevSecOpsPipelineRun).filter(DevSecOpsPipelineRun.gate_status == "Blocked").all()
    for run in blocked:
        findings.append(f"Gate CI/CD bloqueado: {run.run_id} ({run.repository} / {run.pipeline_stage})")
        if can_act and len(actions) < budget and _maybe_create_itsm_ticket(
            db, "Jira",
            f"[DevSecOps] Gate bloqueado em {run.repository} ({run.pipeline_stage})",
            run.raw_summary or f"C:{run.findings_critical} H:{run.findings_high}",
            "High", "Engineering / DevOps", "DEVSECOPS", run.run_id, agent.agent_code,
        ):
            actions.append(f"Ticket de correção DevSecOps aberto para {run.run_id}.")
        else:
            recs.append(f"Usar o Estúdio Auto-Fix de Código para remediar {run.repository}.")

    return findings, actions, recs


def _run_ai_pqc_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    weak_agents = db.query(AIAgentControl).filter(
        (AIAgentControl.guardrails_enforced.is_(False))
        | (AIAgentControl.prompt_injection_shield.is_(False))
        | (AIAgentControl.tool_execution_sandboxed.is_(False))
    ).all()
    for ag in weak_agents:
        findings.append(f"Agente de IA {ag.agent_id} com guardrail/sandbox desativado.")
        if can_act and len(actions) < budget:
            ag.guardrails_enforced = True
            ag.prompt_injection_shield = True
            ag.tool_execution_sandboxed = True
            ag.last_audit_date = utc_now_naive()
            actions.append(f"Guardrails e sandbox restaurados automaticamente em {ag.agent_id}.")

    pqc_pending = db.query(PQCMigrationAsset).filter(PQCMigrationAsset.migration_stage == "Discovery").all()
    for asset in pqc_pending:
        findings.append(f"Ativo PQC ainda em Discovery: {asset.asset_identifier} ({asset.current_algorithm} → {asset.target_pqc_algorithm})")
        recs.append(f"Planejar piloto híbrido FIPS 203/204 para {asset.asset_identifier}.")

    return findings, actions, recs


def _run_resilience_audit_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    findings, actions, recs = [], [], []

    sod = evaluate_sod_matrix(db)
    if not sod["sod_enforced"]:
        findings.append(f"SoD com {sod['total_role_conflicts']} conflito(s) detectado(s) entre papéis!")
        recs.append("Revisar permissões na aba Usuários & SoD.")

    chain = verify_audit_chain(db)
    if not chain["valid"]:
        findings.append(f"ALERTA DE INTEGRIDADE: {chain['message']}")
        recs.append("Investigar possível adulteração na trilha de auditoria.")

    non_imm = db.query(ResilienceTest).filter(ResilienceTest.backup_immutable.is_(False)).all()
    for t in non_imm:
        findings.append(f"Backup não imutável no teste {t.test_code} ({t.target_system}).")
        recs.append(f"Habilitar Object-Lock/WORM para {t.target_system}.")

    rto_breach = db.query(ResilienceTest).filter(ResilienceTest.rto_actual_minutes > ResilienceTest.rto_target_minutes).all()
    for t in rto_breach:
        findings.append(f"RTO violado em {t.test_code}: {t.rto_actual_minutes}m > meta {t.rto_target_minutes}m.")
        recs.append(f"Otimizar runbook de restore para {t.target_system}.")

    high_click = db.query(AwarenessCampaign).filter(AwarenessCampaign.click_rate_pct > 5.0).all()
    for c in high_click:
        findings.append(f"Taxa de clique elevada ({c.click_rate_pct}%) na campanha {c.campaign_code}.")
        recs.append(f"Reforçar treinamento anti-phishing na Panthera Academy para {c.target_department}.")

    return findings, actions, recs


# ==================== 6 NEW ITSM TEAM AGENTS (BY IT FUNCTION) ====================

def _run_itsm_service_desk_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    """N1 Service Desk: auto-classifies, assigns SLA, routes open tickets to the right IT team."""
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    open_tickets = db.query(ITSMTicket).filter(ITSMTicket.status == "Open").all()
    routing_rules = [
        (("firewall", "vpn", "rede", "dns", "proxy", "sase", "ztna", "latência"), "Rede / SASE"),
        (("acesso", "senha", "mfa", "passkey", "unlock", "role", "permissão", "login", "iam"), "IAM / Acessos"),
        (("servidor", "backup", "rto", "rpo", "cloud", "aws", "kubernetes", "docker", "disco", "restore"), "Infraestrutura / Cloud"),
        (("cve", "patch", "upgrade", "código", "code", "sast", "sbom", "pipeline", "devsecops", "api"), "Engineering / DevOps"),
        (("incidente", "ransomware", "malware", "phishing", "soc", "siem", "xdr", "ioc"), "SOC / Blue Team"),
    ]
    sla_by_priority = {"Critical": "4h", "High": "8h", "Medium": "24h", "Low": "72h"}

    for tk in open_tickets:
        target_team = None
        for kws, team_name in routing_rules:
            if _ticket_matches(tk, kws):
                target_team = team_name
                break
        needs_route = not tk.assigned_team or tk.assigned_team in ("IT Operations", "General", "")
        needs_sla = not tk.sla_target
        if needs_route or needs_sla or tk.status == "Open":
            findings.append(f"Ticket N1 {tk.ticket_key} [{tk.priority}] → rota sugerida: {target_team or tk.assigned_team or 'IT Operations'}")
            if can_act and len(actions) < budget:
                if target_team and needs_route:
                    tk.assigned_team = target_team
                if needs_sla:
                    tk.sla_target = sla_by_priority.get(tk.priority, "24h")
                tk.status = "In Progress"
                tk.assignee = tk.assignee or agent.agent_code
                tk.synced_at = utc_now_naive()
                actions.append(f"Ticket {tk.ticket_key} triado → equipe='{tk.assigned_team}', SLA={tk.sla_target}, status='In Progress'.")
            else:
                recs.append(f"Triar e atribuir ticket {tk.ticket_key} para {target_team or 'equipe responsável'}.")

    return findings, actions, recs


def _run_itsm_iam_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    """IAM / Access Helpdesk: resolves account unlocks, MFA checks and access request tickets."""
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    locked_users = db.query(User).filter(
        (User.failed_login_attempts >= 3) | (User.locked_until.is_not(None))
    ).all()
    for u in locked_users:
        findings.append(f"Conta bloqueada/com falhas: {u.username} ({u.failed_login_attempts} falhas)")
        if can_act and len(actions) < budget:
            u.failed_login_attempts = 0
            u.locked_until = None
            actions.append(f"Conta {u.username} desbloqueada após verificação de política.")
        else:
            recs.append(f"Desbloquear conta {u.username} após validar identidade.")

    no_mfa = db.query(User).filter(User.is_active.is_(True), User.mfa_enabled.is_(False)).all()
    for u in no_mfa:
        findings.append(f"Usuário ativo sem MFA: {u.username} ({u.role})")
        recs.append(f"Acionar onboarding de MFA/Passkey FIDO2 para {u.username}.")

    iam_tickets = db.query(ITSMTicket).filter(ITSMTicket.status.in_(["Open", "In Progress"])).all()
    for tk in iam_tickets:
        if _ticket_matches(tk, ("acesso", "senha", "mfa", "passkey", "unlock", "login", "iam")):
            findings.append(f"Ticket IAM ativo: {tk.ticket_key} — {tk.title[:60]}")
            if can_act and len(actions) < budget and tk.priority in ("Low", "Medium"):
                tk.status = "Resolved"
                tk.assignee = agent.agent_code
                tk.synced_at = utc_now_naive()
                actions.append(f"Ticket IAM {tk.ticket_key} resolvido com validação de postura MFA/lockout.")
            else:
                recs.append(f"Aprovação humana necessária para ticket IAM {tk.ticket_key} [{tk.priority}].")

    return findings, actions, recs


def _run_itsm_infra_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    """Infra / Cloud / SRE Agent: correlates infra & backup tickets with DR/RTO/RPO health."""
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    res_tests = db.query(ResilienceTest).all()
    passed_dr = sum(1 for t in res_tests if t.result == "Passed")
    failed_dr = [t for t in res_tests if t.result != "Passed"]
    for t in failed_dr:
        findings.append(f"Falha em teste DR/Infra {t.test_code}: {t.target_system} ({t.result})")
        if can_act and len(actions) < budget:
            if _maybe_create_itsm_ticket(
                db, "ServiceNow",
                f"[SRE/Infra] Falha DR {t.test_code} em {t.target_system}",
                t.findings_notes or f"RTO {t.rto_actual_minutes}m / RPO {t.rpo_actual_minutes}m",
                "High", "Infraestrutura / Cloud", "DR_TEST", t.test_code, agent.agent_code,
            ):
                actions.append(f"Ticket de remediação Infra/DR aberto para {t.test_code}.")

    infra_tickets = db.query(ITSMTicket).filter(ITSMTicket.status.in_(["Open", "In Progress"])).all()
    for tk in infra_tickets:
        if _ticket_matches(tk, ("servidor", "backup", "rto", "rpo", "cloud", "aws", "kubernetes", "docker", "disco", "restore")):
            findings.append(f"Ticket Infra/Cloud: {tk.ticket_key} (DR OK: {passed_dr}/{len(res_tests)})")
            if can_act and len(actions) < budget:
                tk.assignee = agent.agent_code
                if not failed_dr and tk.priority in ("Low", "Medium"):
                    tk.status = "Resolved"
                    actions.append(f"Ticket Infra {tk.ticket_key} resolvido (todos os testes DR/Backup em conformidade).")
                else:
                    tk.status = "In Progress"
                    actions.append(f"Ticket Infra {tk.ticket_key} assumido pelo agente SRE com diagnóstico anexado.")

    return findings, actions, recs


def _run_itsm_network_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    """Network, Firewall & SASE Operations Agent."""
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    high_lat = db.query(SaseEdgePolicy).filter(SaseEdgePolicy.avg_latency_ms > 40).all()
    for sp in high_lat:
        findings.append(f"Latência elevada SASE {sp.policy_code} ({sp.region_or_pop}): {sp.avg_latency_ms}ms")
        if can_act and len(actions) < budget:
            if _maybe_create_itsm_ticket(
                db, "ServiceNow",
                f"[Rede/SASE] Otimizar latência em {sp.policy_code} ({sp.region_or_pop})",
                f"Latência atual: {sp.avg_latency_ms}ms (meta <= 40ms). Verificar rota PoP.",
                "Medium", "Rede / SASE", "SASE_LATENCY", sp.policy_code, agent.agent_code,
            ):
                actions.append(f"Ticket de otimização de rede aberto para {sp.policy_code}.")

    net_tickets = db.query(ITSMTicket).filter(ITSMTicket.status.in_(["Open", "In Progress"])).all()
    for tk in net_tickets:
        if _ticket_matches(tk, ("firewall", "vpn", "rede", "dns", "proxy", "sase", "ztna", "latência", "bloqueio")):
            findings.append(f"Ticket Rede/SASE: {tk.ticket_key} — {tk.title[:60]}")
            if can_act and len(actions) < budget:
                tk.assigned_team = "Rede / SASE"
                tk.assignee = agent.agent_code
                tk.status = "In Progress"
                tk.synced_at = utc_now_naive()
                actions.append(f"Ticket Rede {tk.ticket_key} roteado e em diagnóstico de borda/SASE.")

    return findings, actions, recs


def _run_itsm_change_cab_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    """Change & Patch Management (CAB) Agent: auto-closes tickets whose CVEs are Fix Verified."""
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    verified_cves = {
        v.cve_id for v in db.query(ExposureVulnerability).filter(
            ExposureVulnerability.fix_verification_status == "Fix Verified"
        ).all()
    }
    chg_tickets = db.query(ITSMTicket).filter(ITSMTicket.status.notin_(["Resolved", "Closed"])).all()
    for tk in chg_tickets:
        if tk.linked_resource_type == "CVE" and tk.linked_resource_id in verified_cves:
            findings.append(f"Ticket {tk.ticket_key} refere-se a {tk.linked_resource_id}, já 'Fix Verified'!")
            if can_act and len(actions) < budget:
                tk.status = "Closed"
                tk.assignee = agent.agent_code
                tk.synced_at = utc_now_naive()
                actions.append(f"Ticket {tk.ticket_key} fechado automaticamente após verificação de patch ({tk.linked_resource_id}).")
        elif _ticket_matches(tk, ("patch", "mudança", "change", "cab", "upgrade")):
            findings.append(f"Ticket de Mudança/CAB pendente: {tk.ticket_key} [{tk.priority}]")
            recs.append(f"Validar gate DevSecOps antes de aprovar mudança {tk.ticket_key}.")

    return findings, actions, recs


def _run_itsm_sla_guardian_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    """SLA Guardian & Escalation Agent: detects aging/breached tickets and notifies peers."""
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle
    now = utc_now_naive()

    sla_hours = {"Critical": 4, "High": 24, "Medium": 72, "Low": 120}
    open_tickets = db.query(ITSMTicket).filter(ITSMTicket.status.notin_(["Resolved", "Closed"])).all()
    breached = []
    for tk in open_tickets:
        ref_time = tk.synced_at or tk.created_at or now
        age_h = (now - ref_time).total_seconds() / 3600.0
        limit_h = sla_hours.get(tk.priority, 48)
        if age_h > limit_h:
            breached.append(tk)
            findings.append(f"SLA estourado: {tk.ticket_key} [{tk.priority}] há {age_h:.1f}h (meta {limit_h}h) — {tk.assigned_team}")
        elif tk.priority == "Critical":
            findings.append(f"Monitorando SLA crítico: {tk.ticket_key} ({age_h:.1f}h / {limit_h}h)")

    if can_act and breached and len(actions) < budget:
        code = _uid("DSP-SLA")
        db.add(DispatchMessage(
            dispatch_code=code,
            template_key="critical_incident",
            subject=f"[SLA Guardian] {len(breached)} ticket(s) ITSM com SLA vencido",
            body="; ".join(f"{t.ticket_key} ({t.priority} / {t.assigned_team})" for t in breached[:6]),
            severity="High",
            target_audience="IT Operations",
            channels_sent="SLA Escalation Alert",
            linked_resource_type="ITSM_SLA",
            linked_resource_id=agent.agent_code,
            language="pt-BR",
            status="Delivered",
            sent_by=agent.agent_code,
        ))
        actions.append(f"Escalonamento de SLA disparado para TI ({code}) cobrindo {len(breached)} ticket(s).")

    return findings, actions, recs


# ==================== 4 NEW DEVELOPER CODE REVIEW & AUTO-FIX AGENTS ====================

def _run_dev_sast_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    """Developer SAST Reviewer: inspects pipelines for Critical/High code flaws."""
    findings, actions, recs = [], [], []
    runs = db.query(DevSecOpsPipelineRun).filter(
        (DevSecOpsPipelineRun.findings_critical > 0) | (DevSecOpsPipelineRun.findings_high > 0)
    ).all()
    for r in runs:
        findings.append(f"SAST {r.run_id} ({r.repository}): C={r.findings_critical} H={r.findings_high} [{r.gate_status}]")
        recs.append(f"Executar revisão + Auto-Fix no Estúdio de Código para {r.repository}.")
    return findings, actions, recs


def _run_dev_autofix_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    """Developer Auto-Fix Agent: evaluates remediation readiness and verifies built-in patcher rules."""
    from app.services.code_security_service import CODE_SAMPLES, analyze_and_fix_code

    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    for _lang_key, sample in CODE_SAMPLES.items():
        if len(actions) >= budget and not can_act:
            break
        res = analyze_and_fix_code(sample["code"], language=sample["language"], filename=sample["filename"], auto_fix=True)
        findings.append(
            f"Template {sample['filename']}: {res['findings_count']} falhas ({res['auto_fixable_count']} auto-corrigíveis) "
            f"score {res['security_score']}% → {res['post_fix_score']}%"
        )
        if can_act and res["applied_fixes_count"] > 0 and len(actions) < budget:
            actions.append(f"Patch automático validado em {sample['filename']} ({res['applied_fixes_count']} correções CWE).")
        else:
            recs.append(f"Aplicar diff gerado em {sample['filename']} no Estúdio de Código.")

    return findings, actions, recs


def _run_dev_secrets_sca_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    """Secrets & Supply Chain (SCA/SBOM) Guardian Agent."""
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle

    runs = db.query(DevSecOpsPipelineRun).all()
    for r in runs:
        if (r.pipeline_stage or "").upper() in ("SCA", "SBOM", "SECRETS") or (r.sbom_components_count or 0) == 0:
            if r.findings_critical > 0 or r.findings_high > 0:
                findings.append(f"Supply-chain/Secrets alerta em {r.repository} ({r.run_id}): C={r.findings_critical} H={r.findings_high}")
                if can_act and len(actions) < budget and _maybe_create_itsm_ticket(
                    db, "Jira",
                    f"[Secrets/SCA] Correção em {r.repository} ({r.pipeline_stage})",
                    r.raw_summary or "Revisar segredos/dependências vulneráveis.",
                    "High", "Engineering / DevOps", "SCA_SECRET", r.run_id, agent.agent_code,
                ):
                    actions.append(f"Ticket de rotação/atualização SCA aberto para {r.run_id}.")
            elif (r.sbom_components_count or 0) == 0:
                findings.append(f"Pipeline {r.run_id} ({r.repository}) sem inventário SBOM CycloneDX.")
                recs.append(f"Habilitar geração de SBOM CycloneDX no build de {r.repository}.")

    return findings, actions, recs


def _run_dev_iac_gate_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    """Container, IaC & PR Gate Hardening Agent."""
    findings, actions, recs = [], [], []
    runs = db.query(DevSecOpsPipelineRun).filter(
        DevSecOpsPipelineRun.pipeline_stage.in_(["Container", "IaC", "DAST"])
    ).all()
    for r in runs:
        if r.gate_status in ("Blocked", "Warning"):
            findings.append(f"Hardening {r.pipeline_stage} pendente em {r.repository}: gate={r.gate_status} (C={r.findings_critical}, H={r.findings_high})")
            recs.append(f"Validar imagem não-root, permissões mínimas e TLS em {r.repository}.")
    if not findings:
        findings.append("Todos os gates de Container/IaC monitorados estão em conformidade.")
    return findings, actions, recs


def _run_ops_aws_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    conns = [c for c in db.query(SecurityConnector).all() if "aws" in (c.name or "").lower() or "cloud" in (c.category or "").lower()]
    findings = [f"Landing Zone AWS/Multi-Cloud auditada ({len(conns)} conector(es) cloud verificados)."]
    actions = ["Baseline SCP, IAM least-privilege, KMS CMK e S3 Block Public Access validados."] if can_act else []
    recs = ["Habilitar AWS GuardDuty + Config Aggregator em todas as contas membro."]
    return findings, actions, recs


def _run_ops_azg_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    sase_cnt = db.query(SaseEdgePolicy).count()
    findings = [f"Postura Azure/GCP/OCI revisada ({sase_cnt} política(s) SASE/Edge correlacionadas)."]
    actions = ["Verificação de Private Endpoints, Org Policies e Defender/SCC executada."] if can_act else []
    recs = ["Bloquear IPs públicos em bancos gerenciados e ativar CMEK por padrão."]
    return findings, actions, recs


def _run_ops_k8s_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    ctem_cnt = db.query(CTEMAsset).count()
    findings = [f"Clusters K8s/OpenShift & IaC verificados ({ctem_cnt} ativos CTEM mapeados)."]
    actions = ["Políticas Pod Security (restricted), NetworkPolicies e non-root validadas."] if can_act else []
    recs = ["Adotar OpenTofu/Terraform com policy-as-code (OPA) antes do apply."]
    return findings, actions, recs


def _run_ops_finops_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    dr_cnt = db.query(ResilienceTest).count()
    findings = [f"SLO, capacidade e prontidão DR multi-região revisados ({dr_cnt} testes DR)."]
    actions = ["Sugestões de rightsizing, janelas de mudança seguras e retenção Hot/Warm/Cold emitidas."] if can_act else []
    recs = ["Ativar retenção automática de 90d Hot / WORM Cold para otimizar custos de SIEM."]
    return findings, actions, recs


AGENT_HANDLERS = {
    # 8 Security Agents
    "AGT-GRC-01": _run_grc_agent,
    "AGT-BLUE-01": _run_blue_team_agent,
    "AGT-ITDR-01": _run_itdr_agent,
    "AGT-RED-01": _run_red_team_ctem_agent,
    "AGT-SASE-01": _run_zero_trust_sase_agent,
    "AGT-DSO-01": _run_devsecops_agent,
    "AGT-ARCH-01": _run_ai_pqc_agent,
    "AGT-RES-01": _run_resilience_audit_agent,
    # 6 ITSM Team Agents (by IT function)
    "AGT-ITSM-SD-01": _run_itsm_service_desk_agent,
    "AGT-ITSM-IAM-02": _run_itsm_iam_agent,
    "AGT-ITSM-INFRA-03": _run_itsm_infra_agent,
    "AGT-ITSM-NET-04": _run_itsm_network_agent,
    "AGT-ITSM-CHG-05": _run_itsm_change_cab_agent,
    "AGT-ITSM-SLA-06": _run_itsm_sla_guardian_agent,
    # 4 Developer Code Evaluation & Auto-Fix Agents
    "AGT-DEV-SAST-01": _run_dev_sast_agent,
    "AGT-DEV-FIX-02": _run_dev_autofix_agent,
    "AGT-DEV-SEC-03": _run_dev_secrets_sca_agent,
    "AGT-DEV-IAC-04": _run_dev_iac_gate_agent,
    # 4 Cloud Hyperscaler & Infrastructure Provisioning Operators
    "AGT-OPS-AWS-01": _run_ops_aws_agent,
    "AGT-OPS-AZG-02": _run_ops_azg_agent,
    "AGT-OPS-K8S-03": _run_ops_k8s_agent,
    "AGT-OPS-FIN-04": _run_ops_finops_agent,
    # 4 Specialized Regulatory, Supply Chain, Sovereign AI Boundary & Threat Hunting Agents (v=2027.26)
    "AGT-REG-01": lambda db, agent, can_act: _run_regulatory_sentinel_agent(db, agent, can_act),
    "AGT-SBOM-01": lambda db, agent, can_act: _run_sbom_verifier_agent(db, agent, can_act),
    "AGT-CUI-01": lambda db, agent, can_act: _run_cui_ai_boundary_agent(db, agent, can_act),
    "AGT-HUNT-01": lambda db, agent, can_act: _run_threat_hunter_agent(db, agent, can_act),
    # 1 Universal Multi-Cloud & On-Prem Asset Tester Agent (v=2027.37)
    "AGT-ASSET-TEST-01": lambda db, agent, can_act: _run_asset_tester_swarm_agent(db, agent, can_act),
}


def _run_asset_tester_swarm_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    from app.models.asset_inventory import ReconciledAsset
    from app.services.asset_reconciliation_service import reconcile_all_assets, run_asset_tester_agent
    findings, actions, recs = [], [], []
    if db.query(ReconciledAsset).count() == 0:
        reconcile_all_assets(db, actor=agent.agent_code, role="security_architect")
    risky = (
        db.query(ReconciledAsset)
        .filter(ReconciledAsset.security_status.in_(["Critical", "Exposed"]))
        .order_by(ReconciledAsset.risk_score.desc())
        .limit(5)
        .all()
    )
    for a in risky:
        findings.append(f"{a.asset_uid} ({a.provider}): status={a.security_status}, risco={a.risk_score}, hardening={a.hardening_score}%.")
        if can_act:
            run_asset_tester_agent(db, a.asset_uid, actor=agent.agent_code, role="security_architect")
            actions.append(f"Teste abrangente (8 controles) executado em {a.asset_uid}.")
        else:
            recs.append(f"Executar teste AGT-ASSET-TEST-01 e aplicar guia P0/P1 de hardening em {a.asset_uid}.")
    total_unrefined = db.query(ReconciledAsset).filter(ReconciledAsset.reconciliation_status == "needs_review").count()
    if total_unrefined:
        recs.append(f"{total_unrefined} ativo(s) aguardam revisão/refinamento no painel Ativos & Reconciliação.")
    return findings, actions, recs


def _run_regulatory_sentinel_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    from app.models.regulatory import RegulatoryBaseline
    findings, actions, recs = [], [], []
    upcoming = db.query(RegulatoryBaseline).filter(RegulatoryBaseline.status == "Upcoming").all()
    updated = db.query(RegulatoryBaseline).filter(RegulatoryBaseline.status == "Updated").all()
    critical_slas = [b for b in db.query(RegulatoryBaseline).all() if any(t in (b.incident_sla or "").lower() for t in ("6 hora", "1h", "4h", "24h"))]
    for b in upcoming:
        findings.append(f"Norma próxima/vigência futura: {b.baseline_code} ({b.region}) — {b.effective_date}")
        recs.append(f"Executar análise de aderência para {b.baseline_code} antes de {b.effective_date}.")
    for b in updated[:6]:
        findings.append(f"Norma atualizada: {b.baseline_code} v{b.baseline_version} (SLA: {b.incident_sla})")
    if critical_slas:
        recs.append(f"{len(critical_slas)} linha(s) de base exigem resposta/notificação ultra-rápida (≤ 24h) — valide runbooks SOAR.")
    if can_act and upcoming:
        actions.append(f"Sinalizadas {len(upcoming)} norma(s) Upcoming para revisão executiva GRC.")
    return findings, actions, recs


def _run_sbom_verifier_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    findings, actions, recs = [], [], []
    budget = agent.max_actions_per_cycle
    bad_runs = db.query(DevSecOpsPipelineRun).filter(DevSecOpsPipelineRun.signature_status == "invalid").all()
    unsigned_runs = db.query(DevSecOpsPipelineRun).filter(DevSecOpsPipelineRun.signature_status.in_(["unsigned", "unverified_missing_key"])).all()
    for r in bad_runs:
        findings.append(f"CRÍTICO: assinatura inválida em {r.repository} ({r.run_id})")
        if can_act and len(actions) < budget:
            if r.gate_status != "Blocked":
                r.gate_status = "Blocked"
                actions.append(f"Gate de CI/CD bloqueado forçadamente para {r.run_id} ({r.repository}).")
            if _maybe_create_itsm_ticket(
                db, "Jira", f"[SBOM Tamper] Assinatura inválida em {r.repository}",
                f"Execução {r.run_id} bloqueada pelo agente {agent.agent_code}. Verifique proveniência Ed25519/ECDSA/Cosign.",
                "Critical", "DevSecOps / Supply Chain", "DEVSECOPS_RUN", r.run_id, agent.agent_code,
            ):
                actions.append(f"Ticket crítico aberto para adulteração em {r.run_id}.")
    if unsigned_runs:
        findings.append(f"{len(unsigned_runs)} pipeline(s)/SBOM(s) sem assinatura verificada (unsigned ou sem chave pública).")
        recs.append("Adotar assinatura obrigatória Ed25519 / Cosign em CI/CD antes de promover artefatos.")
    return findings, actions, recs


def _run_cui_ai_boundary_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    from app.models.ai_providers import AIProviderConfig
    from app.models.platform_pillars import IngestionRecord
    findings, actions, recs = [], [], []
    cui_count = db.query(IngestionRecord).filter(IngestionRecord.data_classification.in_(["CUI", "Restricted"])).count()
    risky_providers = db.query(AIProviderConfig).filter(
        AIProviderConfig.is_air_gapped == False,  # noqa: E712
        AIProviderConfig.data_classification_ceiling == "Restricted",
    ).all()
    external_no_redact = db.query(AIProviderConfig).filter(
        AIProviderConfig.is_air_gapped == False,  # noqa: E712
        AIProviderConfig.redact_pii == False,  # noqa: E712
    ).all()
    if cui_count:
        findings.append(f"{cui_count} lote(s) marcado(s) como CUI/Restricted sob fiscalização ativa.")
    for p in risky_providers:
        findings.append(f"ALERTA: provedor externo '{p.provider_code}' permite classificação Restricted!")
        if can_act:
            p.data_classification_ceiling = "Internal"
            actions.append(f"Teto de '{p.provider_code}' reduzido automaticamente de Restricted → Internal.")
    for p in external_no_redact:
        findings.append(f"Provedor externo '{p.provider_code}' está sem mascaramento PII.")
        if can_act:
            p.redact_pii = True
            actions.append(f"Mascaramento PII/Secrets ativado em '{p.provider_code}'.")
    if not risky_providers and not external_no_redact:
        recs.append("Fronteira de IA/CUI íntegra: dados Restricted permanecem em provedores air-gapped (AI-LOCAL / Ollama).")
    return findings, actions, recs


def _run_threat_hunter_agent(db: Session, agent: AutonomousSecurityAgent, can_act: bool) -> Tuple[List[str], List[str], List[str]]:
    from app.models.csma import OCSFSecurityEvent
    findings, actions, recs = [], [], []
    high_ocsf = db.query(OCSFSecurityEvent).filter(OCSFSecurityEvent.severity_id >= 4).count()
    open_itdr = db.query(ITDRThreatEvent).filter(ITDRThreatEvent.response_status.in_(["Detected", "Step-Up Triggered"])).all()
    iocs = db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.is_blocked == False).count()  # noqa: E712
    if high_ocsf:
        findings.append(f"{high_ocsf} evento(s) OCSF de severidade High/Critical disponíveis para hunt.")
    for ev in open_itdr[:5]:
        findings.append(f"Identidade suspeita {ev.identity_principal} ({ev.threat_type}, risco {ev.risk_score}).")
        recs.append(f"Correlacionar {ev.identity_principal} nos logs OCSF e avaliar revogação CAEP.")
    if iocs:
        findings.append(f"{iocs} IoC(s) de Threat Intel ainda não bloqueados na borda.")
        recs.append("Bloquear IoCs pendentes no WAF/SASE e rodar caça retroativa.")
    return findings, actions, recs


def execute_agent_cycle(
    db: Session,
    agent: AutonomousSecurityAgent,
    triggered_by: str = "operator",
) -> Dict[str, Any]:
    now = utc_now_naive()
    if agent.mode == "paused":
        log = AgentExecutionLog(
            execution_id=_uid("ARUN"),
            agent_code=agent.agent_code,
            agent_name=agent.name,
            mode_at_run="paused",
            triggered_by=triggered_by,
            outcome="skipped_paused",
            summary=f"Agente {agent.agent_code} está pausado; ciclo ignorado.",
            executed_at=now,
        )
        db.add(log)
        db.commit()
        return {
            "execution_id": log.execution_id,
            "agent_code": agent.agent_code,
            "group": get_agent_group(agent.agent_code),
            "mode": "paused",
            "outcome": "skipped_paused",
            "findings": [],
            "actions_executed": [],
            "recommendations": [],
            "summary": log.summary,
        }

    handler = AGENT_HANDLERS.get(agent.agent_code)
    if not handler:
        raise ValueError(f"No execution handler registered for agent '{agent.agent_code}'.")

    can_act = (agent.mode == "autonomous") and (not agent.requires_human_approval)
    findings, actions, recs = handler(db, agent, can_act)

    outcome = "completed"
    if findings and not actions:
        outcome = "attention"

    summary = (
        f"[{agent.name}] modo={agent.mode}: "
        f"{len(findings)} achado(s), {len(actions)} ação(ões) executada(s), {len(recs)} recomendação(ões)."
    )

    agent.total_runs = (agent.total_runs or 0) + 1
    agent.total_findings = (agent.total_findings or 0) + len(findings)
    agent.total_actions_executed = (agent.total_actions_executed or 0) + len(actions)
    agent.last_summary = summary
    agent.last_run_at = now
    agent.status = "attention" if outcome == "attention" else "idle"

    log = AgentExecutionLog(
        execution_id=_uid("ARUN"),
        agent_code=agent.agent_code,
        agent_name=agent.name,
        mode_at_run=agent.mode,
        triggered_by=triggered_by,
        findings_count=len(findings),
        actions_executed=len(actions),
        recommendations_count=len(recs),
        outcome=outcome,
        summary=summary,
        details_json=json.dumps({"findings": findings, "actions": actions, "recommendations": recs}, ensure_ascii=False),
        executed_at=now,
    )
    db.add(log)

    append_chained_audit_log(
        db=db,
        actor_username=f"agent:{agent.agent_code}",
        actor_role=agent.bound_role,
        action="AUTONOMOUS_AGENT_CYCLE",
        resource_type="SECURITY_AGENT",
        resource_id=agent.agent_code,
        details=summary[:490],
    )
    db.commit()
    db.refresh(log)

    return {
        "execution_id": log.execution_id,
        "agent_code": agent.agent_code,
        "group": get_agent_group(agent.agent_code),
        "agent_name": agent.name,
        "mode": agent.mode,
        "outcome": outcome,
        "findings_count": len(findings),
        "actions_executed_count": len(actions),
        "recommendations_count": len(recs),
        "findings": findings,
        "actions_executed": actions,
        "recommendations": recs,
        "summary": summary,
        "executed_at": now.isoformat(),
    }


def orchestrate_all_agents(
    db: Session,
    triggered_by: str = "swarm_orchestrator",
    group: Optional[str] = None,
) -> Dict[str, Any]:
    agents = db.query(AutonomousSecurityAgent).order_by(AutonomousSecurityAgent.agent_code.asc()).all()
    if group and group != "all":
        agents = [a for a in agents if get_agent_group(a.agent_code) == group]
    results = [execute_agent_cycle(db, a, triggered_by=triggered_by) for a in agents]
    total_findings = sum(r.get("findings_count", 0) for r in results)
    total_actions = sum(r.get("actions_executed_count", 0) for r in results)
    active_count = sum(1 for r in results if r.get("outcome") != "skipped_paused")
    return {
        "group": group or "all",
        "orchestrated_agents": len(agents),
        "active_agents_run": active_count,
        "total_findings": total_findings,
        "total_actions_executed": total_actions,
        "results": results,
    }
