"""Automatic ITSM ticket generation & contextual IT resolution suggestions."""

import uuid
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.time_utils import utc_now_naive
from app.models.defensive import IdentityDevice, SecurityIncident
from app.models.governance_ops import ITSMIntegration, ITSMTicket
from app.models.grc import GRCRisk
from app.models.offensive import ExposureVulnerability
from app.models.platform_pillars import (
    DevSecOpsPipelineRun,
    ITDRThreatEvent,
    ResilienceTest,
    SaseEdgePolicy,
)
from app.services.sod_service import append_chained_audit_log


def _pick_integration(db: Session, preferred_provider: str) -> Optional[ITSMIntegration]:
    integ = db.query(ITSMIntegration).filter(
        ITSMIntegration.provider.ilike(f"%{preferred_provider}%"),
        ITSMIntegration.status == "Connected",
    ).first()
    if integ:
        return integ
    return db.query(ITSMIntegration).filter(ITSMIntegration.status == "Connected").first()


def _create_if_missing(
    db: Session,
    preferred_provider: str,
    title: str,
    description: str,
    priority: str,
    ticket_type: str,
    assigned_team: str,
    resource_type: str,
    resource_id: str,
    actor: str,
) -> Optional[Dict[str, Any]]:
    existing = db.query(ITSMTicket).filter(
        ITSMTicket.linked_resource_type == resource_type,
        ITSMTicket.linked_resource_id == resource_id,
        ITSMTicket.status.notin_(["Resolved", "Closed"]),
    ).first()
    if existing:
        return None

    integ = _pick_integration(db, preferred_provider)
    if not integ:
        return None

    prefix = "SN" if "ServiceNow" in integ.provider else ("JSM" if "Jira" in integ.provider else "GLPI")
    tkey = f"{prefix}-{uuid.uuid4().hex[:6].upper()}"
    ext_id = f"{integ.project_or_queue}-{uuid.uuid4().hex[:4].upper()}"
    sla_map = {"Critical": "4h", "High": "8h", "Medium": "24h", "Low": "72h"}
    ticket = ITSMTicket(
        ticket_key=tkey,
        external_id=ext_id,
        integration_key=integ.integration_key,
        provider=integ.provider,
        title=title[:250],
        description=description[:2000],
        priority=priority,
        status="Open",
        ticket_type=ticket_type,
        assigned_team=assigned_team,
        linked_resource_type=resource_type,
        linked_resource_id=resource_id,
        sla_target=sla_map.get(priority, "24h"),
        created_by=actor,
        synced_at=utc_now_naive(),
    )
    db.add(ticket)
    integ.tickets_synced_count = (integ.tickets_synced_count or 0) + 1
    integ.last_sync_at = utc_now_naive()
    return {
        "ticket_key": tkey,
        "external_id": ext_id,
        "provider": integ.provider,
        "priority": priority,
        "assigned_team": assigned_team,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "title": title[:120],
    }


def auto_generate_itsm_tickets(
    db: Session,
    actor: str = "itsm_auto_engine",
    actor_role: str = "admin",
    sources: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Scan live platform findings and auto-open deduplicated ITSM tickets routed to IT teams."""
    enabled = set(sources) if sources else {
        "incidents", "cves", "itdr", "devsecops", "resilience", "sase", "risks", "devices",
    }
    created: List[Dict[str, Any]] = []
    skipped = 0

    def record(res: Optional[Dict[str, Any]]):
        nonlocal skipped
        if res:
            created.append(res)
        else:
            skipped += 1

    if "incidents" in enabled:
        for inc in db.query(SecurityIncident).filter(
            SecurityIncident.status.in_(["Triage", "Containment"]),
            SecurityIncident.severity.in_(["Critical", "High"]),
        ).all():
            record(_create_if_missing(
                db, "ServiceNow",
                f"[SOC] {inc.incident_number}: {inc.title}",
                f"Ativo: {inc.affected_asset}. Técnica MITRE: {inc.mitre_technique or 'N/A'}. {inc.description}",
                inc.severity, "Security Incident", "SOC / Blue Team", "INCIDENT", inc.incident_number, actor,
            ))

    if "cves" in enabled:
        for v in db.query(ExposureVulnerability).filter(
            ExposureVulnerability.is_in_cisa_kev.is_(True),
            ExposureVulnerability.fix_verification_status != "Fix Verified",
        ).all():
            record(_create_if_missing(
                db, "Jira",
                f"[CTEM KEV] Remediação urgente {v.cve_id} em {v.affected_asset}",
                f"{v.vulnerability_name} — CVSS {v.cvss_score}, EPSS {round((v.epss_score or 0) * 100, 1)}%. Aplicar patch emergencial.",
                "Critical", "Vulnerability Remediation", "Engineering / DevOps", "CVE", v.cve_id, actor,
            ))

    if "itdr" in enabled:
        for ev in db.query(ITDRThreatEvent).filter(
            ITDRThreatEvent.severity.in_(["Critical", "High"]),
            ITDRThreatEvent.response_status.in_(["Detected", "Step-Up Triggered"]),
        ).all():
            record(_create_if_missing(
                db, "ServiceNow",
                f"[IAM/ITDR] Verificar credencial {ev.identity_principal} ({ev.threat_type})",
                f"Origem IdP: {ev.source_idp}, IP: {ev.source_ip}, MITRE: {ev.mitre_technique}. {ev.details or ''}",
                ev.severity, "Identity Threat", "IAM / Acessos", "ITDR", ev.event_code, actor,
            ))

    if "devsecops" in enabled:
        for r in db.query(DevSecOpsPipelineRun).filter(
            DevSecOpsPipelineRun.gate_status == "Blocked",
        ).all():
            record(_create_if_missing(
                db, "Jira",
                f"[DevSecOps] Gate bloqueado em {r.repository} ({r.pipeline_stage})",
                f"Run {r.run_id} ({r.branch}): C={r.findings_critical}, H={r.findings_high}. {r.raw_summary or ''}",
                "High", "Pipeline Gate Remediation", "Engineering / DevOps", "DEVSECOPS", r.run_id, actor,
            ))

    if "resilience" in enabled:
        for t in db.query(ResilienceTest).filter(
            (ResilienceTest.result != "Passed")
            | (ResilienceTest.backup_immutable.is_(False))
            | (ResilienceTest.rto_actual_minutes > ResilienceTest.rto_target_minutes)
        ).all():
            record(_create_if_missing(
                db, "ServiceNow",
                f"[SRE/DR] Adequar resiliência/backup em {t.target_system} ({t.test_code})",
                f"Resultado={t.result}, Imutável={t.backup_immutable}, RTO={t.rto_actual_minutes}m/{t.rto_target_minutes}m. {t.findings_notes or ''}",
                "High" if t.result != "Passed" else "Medium", "Resilience & DR", "Infraestrutura / Cloud", "DR_TEST", t.test_code, actor,
            ))

    if "sase" in enabled:
        for sp in db.query(SaseEdgePolicy).filter(
            (SaseEdgePolicy.avg_latency_ms > 40) | (SaseEdgePolicy.shadow_it_apps_detected >= 5)
        ).all():
            record(_create_if_missing(
                db, "GLPI",
                f"[Rede/SASE] Revisar {sp.policy_code} ({sp.region_or_pop})",
                f"Latência média: {sp.avg_latency_ms}ms | Shadow IT detectado: {sp.shadow_it_apps_detected} apps.",
                "Medium", "Network & SASE", "Rede / SASE", "SASE", sp.policy_code, actor,
            ))

    if "risks" in enabled:
        for rk in db.query(GRCRisk).filter(
            GRCRisk.risk_tier == "Critical",
            GRCRisk.status != "Closed",
        ).all():
            record(_create_if_missing(
                db, "ServiceNow",
                f"[GRC Crítico] Plano de mitigação {rk.risk_code}: {rk.title}",
                f"Score residual {rk.residual_score}/25. {rk.mitigation_plan or rk.description}",
                "Critical", "Risk Mitigation", "GRC / Compliance", "RISK", rk.risk_code, actor,
            ))

    if "devices" in enabled:
        for d in db.query(IdentityDevice).filter(
            IdentityDevice.is_compliant.is_(False),
            IdentityDevice.conditional_access_status != "Blocked",
        ).all():
            record(_create_if_missing(
                db, "GLPI",
                f"[Endpoint] Remediar dispositivo não conforme {d.device_id} ({d.user_principal})",
                f"SO: {d.os_version}, Trust Score: {d.trust_score}, Passkey: {d.passkey_enabled}.",
                "High", "Endpoint Compliance", "IAM / Acessos", "DEVICE", d.device_id, actor,
            ))

    append_chained_audit_log(
        db=db,
        actor_username=actor,
        actor_role=actor_role,
        action="ITSM_AUTO_GENERATE_TICKETS",
        resource_type="ITSM",
        resource_id="AUTO_ENGINE",
        details=f"Auto-generated {len(created)} ticket(s), skipped {skipped} already open.",
    )
    db.commit()
    return {
        "success": True,
        "created_count": len(created),
        "skipped_existing_count": skipped,
        "created_tickets": created,
        "message": f"{len(created)} ticket(s) gerado(s) automaticamente ({skipped} já existentes em aberto).",
    }


def generate_resolution_suggestion(ticket: ITSMTicket) -> Dict[str, Any]:
    """Generate structured, actionable IT resolution playbook & CLI snippet for a ticket."""
    rtype = (ticket.linked_resource_type or "").upper()
    blob = f"{ticket.title or ''} {ticket.description or ''} {ticket.assigned_team or ''}".lower()

    # Determine playbook template
    if rtype == "CVE" or any(k in blob for k in ("cve-", "kev", "patch", "vulnerabilidade")):
        cve_ref = ticket.linked_resource_id or "CVE-TARGET"
        return {
            "ticket_key": ticket.ticket_key,
            "category": "Patch & Vulnerability Management",
            "target_team": "Engineering / DevOps",
            "estimated_effort_minutes": 45,
            "confidence_pct": 94,
            "auto_resolve_eligible": False,
            "root_cause_hypothesis": f"Componente exposto com vulnerabilidade ativamente explorada ({cve_ref}) sem versão corrigida em produção.",
            "steps": [
                f"Identificar todos os serviços/containers que utilizam o pacote afetado por {cve_ref} via SBOM CycloneDX.",
                "Aplicar o upgrade da dependência ou patch oficial do fornecedor em branch de hotfix.",
                "Executar pipeline DevSecOps (SAST + SCA + Container scan) validando gate = Passed.",
                "Realizar deploy canary com rollback automático monitorando latência e erros HTTP 5xx.",
                "Atualizar status da CVE para 'Fix Verified' na aba Red Team & CTEM para encerramento automático.",
            ],
            "validation_checks": [
                "Re-scan SCA/Trivy retorna 0 achados Critical para a CVE.",
                "Logs de WAF/XDR não registram tentativas de exploração pós-patch.",
                "SLA cumprido dentro da janela prevista.",
            ],
            "cli_snippet": (
                f"# 1. Verificar pacote/imagem afetada por {cve_ref}\n"
                "trivy image --severity CRITICAL,HIGH <seu-registry>/<app>:<tag>\n"
                "# 2. Atualizar imagem base / dependências e validar SBOM\n"
                "pip install --upgrade <pacote> && cyclonedx-py environment -o sbom.json"
            ),
            "related_tab": "red",
        }

    if rtype == "INCIDENT" or any(k in blob for k in ("incidente", "ransomware", "malware", "contenção", "soc")):
        return {
            "ticket_key": ticket.ticket_key,
            "category": "Incident Response & Containment",
            "target_team": "SOC / Blue Team",
            "estimated_effort_minutes": 30,
            "confidence_pct": 92,
            "auto_resolve_eligible": False,
            "root_cause_hypothesis": "Atividade anômala detectada por telemetria XDR/SIEM requerendo contenção, erradicação e lições aprendidas.",
            "steps": [
                "Validar isolamento de rede do endpoint/ativo afetado via EDR/SOAR (Playbook PB-01).",
                "Revogar sessões ativas e rotacionar credenciais/tokens comprometidos via CAEP (Playbook PB-02).",
                "Coletar evidências voláteis e preservar logs normalizados em OCSF v1.2.",
                "Executar bloqueio dos IoCs relacionados na borda (Firewall/SWG/DNS).",
                "Conduzir checklist de recuperação, validar integridade dos backups e encerrar incidente.",
            ],
            "validation_checks": [
                "Zero alertas ativos para o host nas últimas 2h.",
                "Acesso restaurado somente após re-atestação FIDO2/Passkey.",
                "Cadeia de auditoria SHA-256 validada como íntegra.",
            ],
            "cli_snippet": (
                "# Disparar revogação CAEP & checar integridade via API Panthera\n"
                "curl -X POST http://127.0.0.1:8000/api/v1/csma/caep/dispatch-signal \\\n"
                "  -H 'Content-Type: application/json' \\\n"
                "  -d '{\"principal_id\":\"<NODE_ID>\",\"risk_reason\":\"Contenção incidente\"}'"
            ),
            "related_tab": "blue",
        }

    if rtype in ("ITDR", "DEVICE") or any(k in blob for k in ("acesso", "senha", "mfa", "passkey", "credencial", "iam", "unlock", "login")):
        return {
            "ticket_key": ticket.ticket_key,
            "category": "Identity & Access Operations (IAM/ITDR)",
            "target_team": "IAM / Acessos",
            "estimated_effort_minutes": 15,
            "confidence_pct": 95,
            "auto_resolve_eligible": ticket.priority in ("Low", "Medium"),
            "root_cause_hypothesis": "Bloqueio por excesso de tentativas de login, ausência de MFA/Passkey FIDO2 ou comprometimento potencial de credencial.",
            "steps": [
                "Confirmar identidade do solicitante por canal secundário confiável.",
                "Verificar eventos ITDR e falhas recentes de autenticação (IP, geolocalização, user-agent).",
                "Se não houver indício de ataque, desbloquear a conta na aba Usuários & SoD.",
                "Exigir cadastro/ativação de Passkey FIDO2 ou MFA resistente a phishing.",
                "Se houver suspeita de abuso, rotacionar API Keys/tokens e manter sessão revogada.",
            ],
            "validation_checks": [
                "Usuário realiza login com sucesso usando MFA/Passkey.",
                "Contador de falhas zerado e sem conflitos de Segregação de Funções (SoD).",
            ],
            "cli_snippet": (
                "# Desbloquear conta via API IAM Panthera (requer admin/token JWT)\n"
                "curl -X PUT http://127.0.0.1:8000/api/v1/admin/users/<USER_ID> \\\n"
                "  -H 'Content-Type: application/json' \\\n"
                "  -d '{\"unlock_account\": true, \"mfa_enabled\": true}'"
            ),
            "related_tab": "iam",
        }

    if rtype in ("DEVSECOPS", "CODE_REVIEW", "SCA_SECRET") or any(k in blob for k in ("devsecops", "pipeline", "gate", "sast", "sbom", "código", "code", "secret")):
        return {
            "ticket_key": ticket.ticket_key,
            "category": "DevSecOps & Automated Code Remediation",
            "target_team": "Engineering / DevOps",
            "estimated_effort_minutes": 25,
            "confidence_pct": 96,
            "auto_resolve_eligible": False,
            "root_cause_hypothesis": "Vulnerabilidade SAST/CWE, segredo exposto no repositório ou gate de container/IaC bloqueando o merge.",
            "steps": [
                "Abrir o Estúdio Dev Auto-Fix na aba Agentes IA e colar o arquivo reportado.",
                "Executar 'Avaliar & Corrigir (Auto-Fix)' para gerar patch unified-diff automático.",
                "Aplicar o diff em branch de correção e rodar testes unitários da aplicação.",
                "Se houve segredo hardcoded, rotacionar imediatamente a chave no cofre/provedor.",
                "Re-executar o pipeline CI/CD confirmando gate = Passed e SBOM atualizado.",
            ],
            "validation_checks": [
                "Score de segurança do arquivo >= 90% e 0 achados Critical.",
                "Scanner de secrets confirma ausência de credenciais no commit.",
            ],
            "cli_snippet": (
                "# Aplicar o patch unified-diff baixado do Estúdio Dev Auto-Fix\n"
                "git checkout -b fix/panthera-autofix\n"
                "git apply ~/Downloads/<arquivo>.autofix.diff\n"
                "git commit -m 'fix(security): apply Panthera Auto-Fix remediations'"
            ),
            "related_tab": "agents",
        }

    if rtype == "SASE" or any(k in blob for k in ("firewall", "vpn", "rede", "sase", "proxy", "dns", "latência", "shadow it")):
        return {
            "ticket_key": ticket.ticket_key,
            "category": "Network, Firewall & SASE Operations",
            "target_team": "Rede / SASE",
            "estimated_effort_minutes": 35,
            "confidence_pct": 90,
            "auto_resolve_eligible": False,
            "root_cause_hypothesis": "Degradação de rota no PoP SASE, latência acima do SLA (>40ms) ou aumento de Shadow IT detectado pelo CASB.",
            "steps": [
                "Validar saúde e RTT dos túneis SD-WAN / PoP afetado.",
                "Verificar regras de inspeção TLS/SWG para evitar loops ou gargalos de CPU.",
                "Revisar lista de aplicativos Shadow IT detectados pelo CASB e categorizar/bloquear não aprovados.",
                "Se necessário, redirecionar tráfego para PoP redundante com menor latência.",
                "Monitorar métricas de latência por 30 minutos após ajuste.",
            ],
            "validation_checks": [
                "Latência média estabilizada <= 40ms.",
                "Inspeção TLS mantida sem degradação de UX.",
            ],
            "cli_snippet": (
                "# Diagnóstico rápido de latência e TLS no endpoint/PoP\n"
                "curl -w 'DNS:%{time_namelookup}s TLS:%{time_appconnect}s Total:%{time_total}s\\n' \\\n"
                "  -o /dev/null -s https://<endpoint-pop>/health"
            ),
            "related_tab": "sase",
        }

    if rtype == "DR_TEST" or any(k in blob for k in ("backup", "rto", "rpo", "servidor", "cloud", "dr", "restore", "infra")):
        return {
            "ticket_key": ticket.ticket_key,
            "category": "Infrastructure, Backup & Cyber Resilience",
            "target_team": "Infraestrutura / Cloud",
            "estimated_effort_minutes": 60,
            "confidence_pct": 91,
            "auto_resolve_eligible": False,
            "root_cause_hypothesis": "Política de backup sem imutabilidade (WORM/Object Lock), falha de restore ou RTO acima da meta definida.",
            "steps": [
                "Habilitar Object-Lock / imutabilidade WORM e retenção air-gapped no bucket/vault.",
                "Executar restauração isolada em sandbox para validar integridade do snapshot.",
                "Otimizar paralelismo/banda do runbook de restore para cumprir o RTO alvo.",
                "Atualizar evidências do teste na aba Resiliência & Cofre.",
            ],
            "validation_checks": [
                "Teste de restore retorna status Passed.",
                "RTO e RPO reais menores ou iguais às metas.",
            ],
            "cli_snippet": (
                "# Exemplo: checar retenção Object-Lock (S3/MinIO compatível)\n"
                "aws s3api get-object-lock-configuration --bucket <backup-vault-bucket>\n"
                "aws s3api put-object-lock-configuration --bucket <backup-vault-bucket> \\\n"
                "  --object-lock-configuration '{\"ObjectLockEnabled\":\"Enabled\"}'"
            ),
            "related_tab": "resilience",
        }

    # General IT / GRC fallback
    return {
        "ticket_key": ticket.ticket_key,
        "category": "IT Operations & Governance",
        "target_team": ticket.assigned_team or "IT Operations",
        "estimated_effort_minutes": 30,
        "confidence_pct": 85,
        "auto_resolve_eligible": ticket.priority == "Low",
        "root_cause_hypothesis": "Pendência operacional ou de conformidade identificada automaticamente pela plataforma Panthera onca.",
        "steps": [
            "Revisar o contexto técnico e os ativos impactados descritos no chamado.",
            "Validar evidências relacionadas nos painéis de GRC, Auditoria ou Conectores.",
            "Executar a mitigação com a equipe responsável registrando a mudança no ITSM.",
            "Anexar evidência objetiva antes de mover o ticket para 'Resolved'.",
        ],
        "validation_checks": [
            "Controle/ativo retorna ao estado conforme no painel Panthera onca.",
            "Evidência anexada e registrada na trilha SHA-256.",
        ],
        "cli_snippet": (
            "# Verificar integridade da trilha de auditoria após remediação\n"
            "curl -s http://127.0.0.1:8000/api/v1/audit/verify-integrity | python3 -m json.tool"
        ),
        "related_tab": "grc" if rtype == "RISK" else "itsm",
    }
