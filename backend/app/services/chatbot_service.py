import re
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.models.agents import AutonomousSecurityAgent
from app.models.architecture import AIAgentControl, PQCMigrationAsset, ZeroTrustPolicy
from app.models.connectors import SecurityConnector
from app.models.defensive import SecurityIncident, ThreatIntelIndicator
from app.models.governance_ops import DispatchMessage, ITSMTicket
from app.models.grc import GRCControl, GRCRisk
from app.models.offensive import ExposureVulnerability, PentestFinding
from app.models.organizations import Organization
from app.models.platform_pillars import (
    AwarenessCampaign,
    DevSecOpsPipelineRun,
    ITDRThreatEvent,
    ResilienceTest,
    SaseEdgePolicy,
)
from app.models.users import User
from app.services.ai_guardrails_service import AIAgentGuardrailsService
from app.services.autonomous_agents_service import execute_agent_cycle, orchestrate_all_agents
from app.services.readiness_service import compute_nine_criteria_matrix
from app.services.sod_service import append_chained_audit_log, evaluate_sod_matrix, verify_audit_chain

SUGGESTIONS_BY_LANG: Dict[str, List[str]] = {
    "pt-BR": [
        "Qual é nossa postura geral de segurança?",
        "Mostre os incidentes ativos e críticos",
        "Quais CVEs CISA KEV estão abertas?",
        "Como estão os 9 critérios e a LGPD?",
        "Status dos tickets ITSM e pares",
        "Verificar integridade da auditoria SHA-256",
        "Orquestrar todos os agentes autônomos",
        "Resumo de SASE, DevSecOps e PQC",
    ],
    "en-US": [
        "What is our overall security posture?",
        "Show active and critical incidents",
        "Which CISA KEV CVEs are open?",
        "How are the 9 criteria and LGPD?",
        "ITSM tickets and peer status",
        "Verify SHA-256 audit integrity",
        "Orchestrate all autonomous agents",
        "Summary of SASE, DevSecOps and PQC",
    ],
    "es-ES": [
        "¿Cuál es nuestra postura general de seguridad?",
        "Muestra los incidentes activos y críticos",
        "¿Qué CVEs CISA KEV están abiertas?",
        "¿Cómo están los 9 criterios y LGPD?",
        "Estado de tickets ITSM y pares",
        "Verificar integridad de auditoría SHA-256",
        "Orquestar todos los agentes autónomos",
        "Resumen de SASE, DevSecOps y PQC",
    ],
}


def _has_perm(user: dict, perm: str) -> bool:
    perms = user.get("permissions", [])
    return "*" in perms or perm in perms


def _tr(lang: str, pt: str, en: str, es: str) -> str:
    if lang.startswith("en"):
        return en
    if lang.startswith("es"):
        return es
    return pt


class SecurityCopilotService:
    """
    Guardrailed Security Copilot chatbot backed by live Panthera onca telemetry.
    Every user prompt is inspected by AIAgentGuardrailsService prior to processing.
    """

    @staticmethod
    def handle_message(
        db: Session,
        message: str,
        current_user: dict,
        language: str = "pt-BR",
    ) -> Dict[str, Any]:
        lang = language if language in ("pt-BR", "en-US", "es-ES") else "pt-BR"
        actor = current_user.get("username") or current_user.get("sub", "operator")
        role = current_user.get("role", "unknown")

        # 1. Mandatory AI Guardrail inspection before ANY intent parsing or DB action
        inspection = AIAgentGuardrailsService.inspect_prompt(message)
        if not inspection["is_safe"]:
            soc_agent = db.query(AIAgentControl).filter(AIAgentControl.agent_id == "AI-AGENT-SOC-01").first()
            if soc_agent:
                soc_agent.total_blocked_prompts = (soc_agent.total_blocked_prompts or 0) + 1
            append_chained_audit_log(
                db=db,
                actor_username=actor,
                actor_role=role,
                action="CHATBOT_PROMPT_BLOCKED",
                resource_type="AI_COPILOT",
                resource_id="AI-AGENT-SOC-01",
                details=f"Blocked unsafe prompt: {inspection['threat_category']} (risk={inspection['risk_score']}%)",
            )
            db.commit()
            return {
                "reply": _tr(
                    lang,
                    f"🛡️ **Bloqueado pelo Guardrail de IA** ({inspection['risk_score']}% risco): detectei **{inspection['threat_category']}**. Sua tentativa foi registrada na trilha de auditoria SHA-256.",
                    f"🛡️ **Blocked by AI Guardrail** ({inspection['risk_score']}% risk): detected **{inspection['threat_category']}**. This attempt was recorded in the SHA-256 audit chain.",
                    f"🛡️ **Bloqueado por Guardrail de IA** ({inspection['risk_score']}% riesgo): detecté **{inspection['threat_category']}**. El intento fue registrado en la auditoría SHA-256.",
                ),
                "intent": "guardrail_blocked",
                "guardrail_status": "BLOCKED",
                "threat_category": inspection["threat_category"],
                "data_cards": [{"label": "Risk", "value": f"{inspection['risk_score']}%"}, {"label": "Action", "value": "BLOCKED"}],
                "navigate_tab": "arch",
                "suggested_actions": SUGGESTIONS_BY_LANG[lang][:3],
            }

        q = message.lower().strip()

        # 2. Action Intent: Orchestrate all autonomous agents
        if any(k in q for k in ("orquestr", "orchestrat", "run all agents", "executar todos", "rodar agentes", "orquestar")):
            if not _has_perm(current_user, "agents:run"):
                return {
                    "reply": _tr(
                        lang,
                        "⛔ Permissão negada pela política RBAC/SoD. Seu papel não possui `agents:run`.",
                        "⛔ Permission denied by RBAC/SoD policy. Your role lacks `agents:run`.",
                        "⛔ Permiso denegado por la política RBAC/SoD. Su rol no tiene `agents:run`.",
                    ),
                    "intent": "permission_denied",
                    "guardrail_status": "SAFE",
                    "data_cards": [{"label": "Role", "value": role}],
                    "navigate_tab": "agents",
                    "suggested_actions": SUGGESTIONS_BY_LANG[lang][:3],
                }
            res = orchestrate_all_agents(db, triggered_by=f"copilot:{actor}")
            return {
                "reply": _tr(
                    lang,
                    f"⚡ **Orquestração autônoma concluída!** Executei **{res['active_agents_run']}/{res['orchestrated_agents']}** agentes especializados, identificando **{res['total_findings']} achado(s)** e executando **{res['total_actions_executed']} ação(ões)** com registro na cadeia SHA-256.",
                    f"⚡ **Autonomous orchestration complete!** Executed **{res['active_agents_run']}/{res['orchestrated_agents']}** specialized agents, surfacing **{res['total_findings']} finding(s)** and executing **{res['total_actions_executed']} action(s)** logged in the SHA-256 chain.",
                    f"⚡ **¡Orquestación autónoma completada!** Ejecuté **{res['active_agents_run']}/{res['orchestrated_agents']}** agentes especializados, con **{res['total_findings']} hallazgo(s)** y **{res['total_actions_executed']} acción(es)** registradas en SHA-256.",
                ),
                "intent": "orchestrate_agents",
                "guardrail_status": "SAFE",
                "data_cards": [
                    {"label": "Agents", "value": f"{res['active_agents_run']}/{res['orchestrated_agents']}"},
                    {"label": "Findings", "value": str(res["total_findings"])},
                    {"label": "Actions", "value": str(res["total_actions_executed"])},
                ],
                "navigate_tab": "agents",
                "suggested_actions": SUGGESTIONS_BY_LANG[lang][5:8],
            }

        # 3. Action Intent: Run single agent by code (e.g., AGT-BLUE-01)
        m_agent = re.search(r"(agt-[a-z]+-\d+)", q)
        if m_agent:
            code = m_agent.group(1).upper()
            if not _has_perm(current_user, "agents:run"):
                return {
                    "reply": _tr(lang, "⛔ Permissão negada: requer `agents:run`.", "⛔ Permission denied: requires `agents:run`.", "⛔ Permiso denegado: requiere `agents:run`."),
                    "intent": "permission_denied",
                    "guardrail_status": "SAFE",
                    "data_cards": [],
                    "navigate_tab": "agents",
                    "suggested_actions": SUGGESTIONS_BY_LANG[lang][:3],
                }
            agent = db.query(AutonomousSecurityAgent).filter(AutonomousSecurityAgent.agent_code == code).first()
            if not agent:
                return {
                    "reply": _tr(lang, f"Agente `{code}` não encontrado.", f"Agent `{code}` not found.", f"Agente `{code}` no encontrado."),
                    "intent": "agent_not_found",
                    "guardrail_status": "SAFE",
                    "data_cards": [],
                    "navigate_tab": "agents",
                    "suggested_actions": SUGGESTIONS_BY_LANG[lang][:3],
                }
            run = execute_agent_cycle(db, agent, triggered_by=f"copilot:{actor}")
            return {
                "reply": f"🤖 {run['summary']}",
                "intent": "run_single_agent",
                "guardrail_status": "SAFE",
                "data_cards": [
                    {"label": "Agent", "value": code},
                    {"label": "Mode", "value": run["mode"]},
                    {"label": "Outcome", "value": run["outcome"]},
                ],
                "navigate_tab": "agents",
                "suggested_actions": SUGGESTIONS_BY_LANG[lang][:3],
            }

        # 4. Integrity & Audit / SoD
        if any(k in q for k in ("integridade", "integrity", "sha-256", "sha256", "hash", "auditoria", "audit", "sod", "segrega")):
            chain = verify_audit_chain(db)
            sod = evaluate_sod_matrix(db)
            users_count = db.query(User).filter(User.is_active.is_(True)).count()
            status_txt = "✅ OK" if chain["valid"] else "⚠️ BROKEN"
            sod_txt = "✅ OK" if sod["sod_enforced"] else f"⚠️ {sod['total_role_conflicts']}"
            return {
                "reply": _tr(
                    lang,
                    f"🔐 **Auditoria & SoD:** Cadeia SHA-256 **{status_txt}** ({chain['checked_records']} registros verificados). Segregação de Funções **{sod_txt}** em **{len(sod['roles_audit'])} papéis** e **{users_count} usuários ativos**.",
                    f"🔐 **Audit & SoD:** SHA-256 chain **{status_txt}** ({chain['checked_records']} records verified). Segregation of Duties **{sod_txt}** across **{len(sod['roles_audit'])} roles** and **{users_count} active users**.",
                    f"🔐 **Auditoría y SoD:** Cadena SHA-256 **{status_txt}** ({chain['checked_records']} registros verificados). Segregación de Funciones **{sod_txt}** en **{len(sod['roles_audit'])} roles** y **{users_count} usuarios activos**.",
                ),
                "intent": "audit_sod",
                "guardrail_status": "SAFE",
                "data_cards": [
                    {"label": "SHA-256", "value": status_txt},
                    {"label": "Records", "value": str(chain["checked_records"])},
                    {"label": "SoD", "value": sod_txt},
                ],
                "navigate_tab": "audit",
                "suggested_actions": SUGGESTIONS_BY_LANG[lang][:3],
            }

        # 5. Incidents / Blue Team / XDR / SOAR
        if any(k in q for k in ("incidente", "incident", "alerta", "alert", "xdr", "soar", "blue team", "soc")):
            active = db.query(SecurityIncident).filter(SecurityIncident.status != "Closed").all()
            crit = [i for i in active if i.severity == "Critical"]
            iocs_blocked = db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.is_blocked.is_(True)).count()
            top_line = "; ".join(f"{i.incident_number} [{i.severity}]: {i.status}" for i in active[:3]) or "—"
            return {
                "reply": _tr(
                    lang,
                    f"🚨 **Blue Team / XDR:** Há **{len(active)} incidente(s) ativo(s)** ({len(crit)} crítico(s)) e **{iocs_blocked} IoC(s) bloqueados** em borda.\nDestaques: {top_line}",
                    f"🚨 **Blue Team / XDR:** There are **{len(active)} active incident(s)** ({len(crit)} critical) and **{iocs_blocked} blocked IoC(s)** at the edge.\nTop items: {top_line}",
                    f"🚨 **Blue Team / XDR:** Hay **{len(active)} incidente(s) activo(s)** ({len(crit)} crítico(s)) y **{iocs_blocked} IoC(s) bloqueados** en borde.\nDestacados: {top_line}",
                ),
                "intent": "incidents_summary",
                "guardrail_status": "SAFE",
                "data_cards": [
                    {"label": "Active", "value": str(len(active))},
                    {"label": "Critical", "value": str(len(crit))},
                    {"label": "Blocked IoCs", "value": str(iocs_blocked)},
                ],
                "navigate_tab": "blue",
                "suggested_actions": SUGGESTIONS_BY_LANG[lang][2:5],
            }

        # 6. Vulnerabilities / CVE / KEV / EPSS / CTEM / Pentest
        if any(k in q for k in ("cve", "kev", "epss", "vuln", "ctem", "pentest", "red team", "expos")):
            vulns = db.query(ExposureVulnerability).all()
            kev_open = [v for v in vulns if v.is_in_cisa_kev and v.fix_verification_status != "Fix Verified"]
            findings_pending = db.query(PentestFinding).filter(PentestFinding.retesting_status == "Pending Retest").count()
            kev_list = ", ".join(v.cve_id for v in kev_open[:4]) or _tr(lang, "nenhuma aberta", "none open", "ninguna abierta")
            return {
                "reply": _tr(
                    lang,
                    f"🎯 **CTEM & Exposições:** **{len(vulns)} CVE(s)** monitoradas, **{len(kev_open)} CISA KEV aberta(s)** ({kev_list}) e **{findings_pending} achado(s) de pentest** aguardando reteste.",
                    f"🎯 **CTEM & Exposures:** **{len(vulns)} CVE(s)** tracked, **{len(kev_open)} open CISA KEV** ({kev_list}), and **{findings_pending} pentest finding(s)** pending retest.",
                    f"🎯 **CTEM y Exposiciones:** **{len(vulns)} CVE(s)** monitoreadas, **{len(kev_open)} CISA KEV abierta(s)** ({kev_list}) y **{findings_pending} hallazgo(s) de pentest** pendientes de retest.",
                ),
                "intent": "ctem_summary",
                "guardrail_status": "SAFE",
                "data_cards": [
                    {"label": "CVEs", "value": str(len(vulns))},
                    {"label": "Open KEV", "value": str(len(kev_open))},
                    {"label": "Retest", "value": str(findings_pending)},
                ],
                "navigate_tab": "red",
                "suggested_actions": SUGGESTIONS_BY_LANG[lang][3:6],
            }

        # 7. ITSM Tickets & Stakeholder Dispatch
        if any(k in q for k in ("itsm", "ticket", "servicenow", "jira", "glpi", "disparo", "dispatch", "pare")):
            tickets = db.query(ITSMTicket).all()
            open_t = [t for t in tickets if t.status not in ("Resolved", "Closed")]
            dispatches = db.query(DispatchMessage).count()
            return {
                "reply": _tr(
                    lang,
                    f"🎫 **ITSM & Pares:** **{len(open_t)}/{len(tickets)} ticket(s) aberto(s)** em ServiceNow / Jira SM / GLPI e **{dispatches} comunicado(s) disparado(s)** para pares de TI e negócio.",
                    f"🎫 **ITSM & Peers:** **{len(open_t)}/{len(tickets)} open ticket(s)** across ServiceNow / Jira SM / GLPI and **{dispatches} stakeholder dispatch(es)** sent.",
                    f"🎫 **ITSM y Pares:** **{len(open_t)}/{len(tickets)} ticket(s) abierto(s)** en ServiceNow / Jira SM / GLPI y **{dispatches} comunicado(s) enviado(s)** a pares.",
                ),
                "intent": "itsm_summary",
                "guardrail_status": "SAFE",
                "data_cards": [
                    {"label": "Open Tickets", "value": str(len(open_t))},
                    {"label": "Total", "value": str(len(tickets))},
                    {"label": "Dispatches", "value": str(dispatches)},
                ],
                "navigate_tab": "itsm",
                "suggested_actions": SUGGESTIONS_BY_LANG[lang][:3],
            }

        # 8. SASE, DevSecOps, Zero Trust, ITDR, PQC
        if any(k in q for k in ("sase", "sse", "devsecops", "pipeline", "sbom", "sarif", "pqc", "quântic", "quantum", "zero trust", "itdr")):
            sase = db.query(SaseEdgePolicy).all()
            runs = db.query(DevSecOpsPipelineRun).all()
            blocked_gates = sum(1 for r in runs if r.gate_status == "Blocked")
            pqc_assets = db.query(PQCMigrationAsset).all()
            pqc_ready = sum(1 for a in pqc_assets if a.migration_stage in ("Hybrid PQC Tested", "Fully Migrated"))
            itdr_count = db.query(ITDRThreatEvent).count()
            zt_enforced = db.query(ZeroTrustPolicy).filter(ZeroTrustPolicy.enforcement_status == "Enforced").count()
            return {
                "reply": _tr(
                    lang,
                    f"☁️ **Cloud, Arquitetura & ITDR:** **{len(sase)} políticas SASE/SSE**, **{len(runs)} pipelines DevSecOps** ({blocked_gates} bloqueado(s)), **{zt_enforced} políticas Zero Trust** ativas, **{itdr_count} alertas ITDR** e **{pqc_ready}/{len(pqc_assets)} ativos PQC** em transição segura.",
                    f"☁️ **Cloud, Architecture & ITDR:** **{len(sase)} SASE/SSE policies**, **{len(runs)} DevSecOps pipelines** ({blocked_gates} blocked), **{zt_enforced} enforced Zero Trust policies**, **{itdr_count} ITDR alerts**, and **{pqc_ready}/{len(pqc_assets)} PQC assets** transitioned.",
                    f"☁️ **Cloud, Arquitectura e ITDR:** **{len(sase)} políticas SASE/SSE**, **{len(runs)} pipelines DevSecOps** ({blocked_gates} bloqueado(s)), **{zt_enforced} políticas Zero Trust** activas, **{itdr_count} alertas ITDR** y **{pqc_ready}/{len(pqc_assets)} activos PQC**.",
                ),
                "intent": "cloud_arch_summary",
                "guardrail_status": "SAFE",
                "data_cards": [
                    {"label": "SASE", "value": str(len(sase))},
                    {"label": "DevSecOps", "value": f"{len(runs)} ({blocked_gates} blk)"},
                    {"label": "PQC", "value": f"{pqc_ready}/{len(pqc_assets)}"},
                ],
                "navigate_tab": "sase",
                "suggested_actions": SUGGESTIONS_BY_LANG[lang][:3],
            }

        # 9A. Academy / Courses / Training / Awareness / Phishing
        if any(k in q for k in ("curso", "course", "academ", "trein", "train", "certific", "phishing", "cultura", "culture", "conscient")):
            camps = db.query(AwarenessCampaign).all()
            avg_click = round(sum(c.click_rate_pct for c in camps) / len(camps), 1) if camps else 0.0
            return {
                "reply": _tr(
                    lang,
                    f"🎓 **Panthera Academy & Cultura:** **10 cursos interativos** com quizzes avaliados no servidor e certificados PDF, além de **{len(camps)} campanha(s)** de conscientização/phishing (taxa média de clique: **{avg_click}%**).",
                    f"🎓 **Panthera Academy & Culture:** **10 interactive courses** with server-graded quizzes and PDF certificates, plus **{len(camps)} awareness/phishing campaign(s)** (avg click rate: **{avg_click}%**).",
                    f"🎓 **Panthera Academy y Cultura:** **10 cursos interactivos** con quizzes evaluados en servidor y certificados PDF, más **{len(camps)} campaña(s)** de concienciación/phishing (tasa media de clic: **{avg_click}%**).",
                ),
                "intent": "academy_summary",
                "guardrail_status": "SAFE",
                "data_cards": [
                    {"label": "Courses", "value": "10"},
                    {"label": "Campaigns", "value": str(len(camps))},
                    {"label": "Click Rate", "value": f"{avg_click}%"},
                ],
                "navigate_tab": "academy",
                "suggested_actions": SUGGESTIONS_BY_LANG[lang][:3],
            }

        # 9B. Resilience / Backup / DR / Vault / Break-the-Glass / Lockdown
        if any(k in q for k in ("backup", "resili", "ransomware", "dr", "rto", "rpo", "vault", "cofre", "break-the-glass", "lockdown")):
            tests = db.query(ResilienceTest).all()
            imm = sum(1 for t in tests if t.backup_immutable)
            return {
                "reply": _tr(
                    lang,
                    f"🛡️ **Resiliência & Cofre:** **{len(tests)} teste(s) DR/Backup** ({imm} com backup imutável), snapshots criptografados Fernet AES + HMAC-SHA256, Break-the-Glass auditado e Panic Lockdown disponíveis.",
                    f"🛡️ **Resilience & Vault:** **{len(tests)} DR/Backup test(s)** ({imm} immutable backups), Fernet AES + HMAC-SHA256 encrypted snapshots, audited Break-the-Glass and Panic Lockdown ready.",
                    f"🛡️ **Resiliencia y Bóveda:** **{len(tests)} prueba(s) DR/Backup** ({imm} backups inmutables), snapshots cifrados Fernet AES + HMAC-SHA256, Break-the-Glass auditado y Panic Lockdown disponibles.",
                ),
                "intent": "resilience_summary",
                "guardrail_status": "SAFE",
                "data_cards": [
                    {"label": "Immutable", "value": f"{imm}/{len(tests)}"},
                    {"label": "Vault", "value": "Fernet AES"},
                    {"label": "Emergency", "value": "Break-the-Glass"},
                ],
                "navigate_tab": "resilience",
                "suggested_actions": SUGGESTIONS_BY_LANG[lang][:3],
            }

        # 9C. Multi-Company Portfolio / Sector Specialization / Government / NGO / Education
        if any(k in q for k in ("empresa", "company", "portf", "setor", "sector", "governo", "government", "ong", "nonprofit", "universidade", "university", "escola", "school", "adoção", "adocao", "adoption")):
            orgs = db.query(Organization).filter(Organization.is_active == True).all()  # noqa: E712
            avg_p = round(sum(o.posture_score for o in orgs) / len(orgs), 1) if orgs else 0.0
            cats = sorted({o.entity_category for o in orgs})
            return {
                "reply": _tr(
                    lang,
                    f"🏢 **Portfólio Multi-Empresa & Setores:** **{len(orgs)} entidade(s)** ativas em **{len(cats)} categorias** (Corporativo, Governo, ONGs, Universidades, Escolas) com postura média de **{avg_p}%**. Abra **Empresas & Setores** para aplicar pacotes GRC/Riscos/CTEM específicos e ver o plano de adoção de 90 dias.",
                    f"🏢 **Multi-Company & Sector Portfolio:** **{len(orgs)} active entity(ies)** across **{len(cats)} categories** (Corporate, Government, Nonprofits, Universities, Schools) averaging **{avg_p}%** posture. Open **Companies & Sectors** to apply tailored GRC/Risk/CTEM packs and view 90-day adoption plans.",
                    f"🏢 **Portafolio Multi-Empresa y Sectores:** **{len(orgs)} entidad(es)** activas en **{len(cats)} categorías** (Corporativo, Gobierno, ONGs, Universidades, Escuelas) con postura media de **{avg_p}%**. Abre **Empresas y Sectores** para aplicar paquetes GRC/Riesgos/CTEM y ver el plan de 90 días.",
                ),
                "intent": "portfolio_summary",
                "guardrail_status": "SAFE",
                "data_cards": [
                    {"label": "Entities", "value": str(len(orgs))},
                    {"label": "Categories", "value": str(len(cats))},
                    {"label": "Avg Posture", "value": f"{avg_p}%"},
                ],
                "navigate_tab": "orgs",
                "suggested_actions": SUGGESTIONS_BY_LANG[lang][:3],
            }

        # 10. Default: Executive Posture + 9 Criteria + LGPD
        matrix = compute_nine_criteria_matrix(db)
        connectors = db.query(SecurityConnector).filter(SecurityConnector.status == "Connected").count()
        risks_open = db.query(GRCRisk).filter(GRCRisk.status != "Closed").count()
        controls = db.query(GRCControl).all()
        lgpd = [c for c in controls if "LGPD" in (c.framework or "")]
        lgpd_avg = round(sum(c.compliance_score for c in lgpd) / len(lgpd), 1) if lgpd else 0.0

        return {
            "reply": _tr(
                lang,
                f"🐾 **Resumo Panthera onca:** **{matrix['criteria_attended']}/{matrix['criteria_total']} critérios** estratégicos atendidos (média **{matrix['overall_criteria_score']}%**), **LGPD em {lgpd_avg}%**, **{connectors} conectores online** e **{risks_open} risco(s) aberto(s)** no Risk Register. Posso detalhar incidentes, CVEs/KEV, ITSM, auditoria SHA-256 ou **orquestrar os 18 agentes**!",
                f"🐾 **Panthera onca Summary:** **{matrix['criteria_attended']}/{matrix['criteria_total']} strategic criteria** attended (avg **{matrix['overall_criteria_score']}%**), **LGPD at {lgpd_avg}%**, **{connectors} connectors online**, and **{risks_open} open risk(s)**. Ask me about incidents, CVEs/KEV, ITSM, SHA-256 audit, or to **orchestrate all 18 agents**!",
                f"🐾 **Resumen Panthera onca:** **{matrix['criteria_attended']}/{matrix['criteria_total']} criterios** atendidos (media **{matrix['overall_criteria_score']}%**), **LGPD en {lgpd_avg}%**, **{connectors} conectores activos** y **{risks_open} riesgo(s) abierto(s)**. ¡Puedo detallar incidentes, CVEs, ITSM, auditoría SHA-256 u **orquestar los 18 agentes**!",
            ),
            "intent": "executive_summary",
            "guardrail_status": "SAFE",
            "data_cards": [
                {"label": "Criteria", "value": f"{matrix['criteria_attended']}/{matrix['criteria_total']}"},
                {"label": "Score", "value": f"{matrix['overall_criteria_score']}%"},
                {"label": "LGPD", "value": f"{lgpd_avg}%"},
                {"label": "Connectors", "value": str(connectors)},
            ],
            "navigate_tab": "cockpit",
            "suggested_actions": SUGGESTIONS_BY_LANG[lang][1:4],
        }
