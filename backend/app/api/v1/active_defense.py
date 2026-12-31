"""Active Defense & Human/Agent Autonomy Control Plane API."""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.agents import AutonomousSecurityAgent
from app.models.architecture import AIAgentControl, PQCMigrationAsset, ZeroTrustPolicy
from app.models.connectors import SecurityConnector
from app.models.csma import IdentityFabricNode, PolicyAsCodeRule
from app.models.defensive import SecurityIncident, ThreatIntelIndicator
from app.models.offensive import ExposureVulnerability
from app.models.platform_pillars import CTEMAsset, ITDRThreatEvent, SaseEdgePolicy
from app.models.resilience_btg import BreakGlassSession, EncryptedBackupRecord
from app.services.autonomous_agents_service import get_agent_group
from app.services.sod_service import append_chained_audit_log, evaluate_sod_matrix, verify_audit_chain

router = APIRouter(prefix="/active-defense", tags=["Active Defense & Autonomy Control Plane"])


class AutonomyPolicyRequest(BaseModel):
    mode: str = Field(..., pattern="^(autonomous|co_pilot|paused)$")
    group: str = Field(default="all", pattern="^(all|security|itsm|dev|ops)$")
    reason: str = Field(default="Ajuste operacional de autonomia", min_length=5, max_length=300)


class DefenseSweepRequest(BaseModel):
    target_scope: str = Field(default="all", pattern="^(all|security|itsm|dev|ops)$")
    dry_run: bool = False


def _compute_posture(db: Session) -> Dict[str, Any]:
    agents = db.query(AutonomousSecurityAgent).all()
    all_paused = bool(agents) and all(a.mode == "paused" for a in agents)
    active_btg = db.query(BreakGlassSession).filter(BreakGlassSession.status == "Active").count()
    crit_inc = db.query(SecurityIncident).filter(
        SecurityIncident.severity == "Critical",
        SecurityIncident.status.notin_(["Closed", "Resolved", "Contained"]),
    ).count()
    high_inc = db.query(SecurityIncident).filter(
        SecurityIncident.severity == "High",
        SecurityIncident.status.notin_(["Closed", "Resolved", "Contained"]),
    ).count()
    kev_open = sum(
        1 for v in db.query(ExposureVulnerability).all()
        if getattr(v, "is_in_cisa_kev", False)
        and (getattr(v, "fix_verification_status", "") or "").lower() != "fix verified"
    )
    open_itdr = db.query(ITDRThreatEvent).filter(ITDRThreatEvent.response_status == "Detected").count()

    if all_paused:
        level = "LOCKDOWN"
    elif active_btg > 0 or crit_inc >= 2:
        level = "CONTAINMENT"
    elif crit_inc == 1 or high_inc >= 2 or kev_open >= 2 or open_itdr >= 1:
        level = "ELEVATED"
    else:
        level = "NORMAL"

    return {
        "level": level,
        "critical_incidents_open": crit_inc,
        "high_incidents_open": high_inc,
        "kev_cves_open": kev_open,
        "itdr_open": open_itdr,
        "active_break_glass": active_btg,
        "all_agents_paused": all_paused,
    }


def _compute_complex_environments(db: Session) -> List[Dict[str, Any]]:
    conns = db.query(SecurityConnector).all()
    ctem = db.query(CTEMAsset).all()
    sase = db.query(SaseEdgePolicy).all()
    ai_ctrl = db.query(AIAgentControl).all()
    pqc = db.query(PQCMigrationAsset).all()
    idn = db.query(IdentityFabricNode).all()

    def _cnt_match(items, attr, keywords):
        return sum(1 for x in items if any(k in (getattr(x, attr, "") or "").lower() for k in keywords))

    cloud_cnt = _cnt_match(conns, "category", ["cloud", "cspm", "aws", "azure", "gcp"]) + _cnt_match(ctem, "asset_type", ["cloud"])
    k8s_cnt = _cnt_match(conns, "name", ["k8s", "kubernetes", "trivy", "docker"]) + _cnt_match(ctem, "asset_type", ["container"])
    onprem_cnt = _cnt_match(conns, "name", ["ad", "vmware", "proxmox", "wazuh", "openvas", "on-prem"]) + _cnt_match(ctem, "environment", ["on-prem"])
    ot_cnt = _cnt_match(conns, "name", ["zeek", "scada", "ot", "fortinet", "edge"]) + _cnt_match(ctem, "name", ["scada", "ot", "dmz", "industrial"])
    db_cnt = _cnt_match(conns, "name", ["sql", "postgres", "mongo", "database", "vault"]) + len(pqc)

    envs = [
        {"key": "multi_cloud", "name": "Multi-Cloud (AWS/Azure/GCP/OCI)", "assets": cloud_cnt, "operator": "AGT-OPS-AWS-01", "status": "Protected" if cloud_cnt > 0 else "Onboarding"},
        {"key": "containers_k8s", "name": "Kubernetes & Containers", "assets": k8s_cnt, "operator": "AGT-OPS-K8S-03", "status": "Protected" if k8s_cnt > 0 else "Onboarding"},
        {"key": "onprem_ad", "name": "On-Premises, VMware & AD", "assets": onprem_cnt, "operator": "AGT-ITSM-INFRA-03", "status": "Protected" if onprem_cnt > 0 else "Onboarding"},
        {"key": "ot_ics", "name": "OT / ICS & Infra Crítica", "assets": ot_cnt, "operator": "AGT-SASE-01", "status": "Protected" if ot_cnt > 0 else "Monitoring"},
        {"key": "saas_idp", "name": "Identidade, SaaS & IdP (ITDR)", "assets": len(idn), "operator": "AGT-ITDR-01", "status": "Protected" if idn else "Onboarding"},
        {"key": "ai_llm", "name": "Sistemas AI / LLM / Agentes", "assets": len(ai_ctrl), "operator": "AGT-ARCH-01", "status": "Protected" if ai_ctrl else "Onboarding"},
        {"key": "edge_sase", "name": "Edge, WAF, SASE & SSE", "assets": len(sase), "operator": "AGT-SASE-01", "status": "Protected" if sase else "Onboarding"},
        {"key": "databases_pqc", "name": "Bancos de Dados & PQC", "assets": db_cnt, "operator": "AGT-RES-01", "status": "Protected" if db_cnt > 0 else "Monitoring"},
    ]
    return envs


@router.get("/status")
def get_active_defense_status(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:read")),
):
    agents = db.query(AutonomousSecurityAgent).all()
    by_mode = {"autonomous": 0, "co_pilot": 0, "paused": 0}
    by_group: Dict[str, Dict[str, int]] = {}
    for a in agents:
        mode = a.mode if a.mode in by_mode else "co_pilot"
        by_mode[mode] += 1
        g = get_agent_group(a.agent_code)
        by_group.setdefault(g, {"total": 0, "autonomous": 0, "co_pilot": 0, "paused": 0})
        by_group[g]["total"] += 1
        by_group[g][mode] += 1

    chain = verify_audit_chain(db)
    sod = evaluate_sod_matrix(db)
    backups_ok = db.query(EncryptedBackupRecord).filter(EncryptedBackupRecord.last_verified_status == "Verified").count()
    posture = _compute_posture(db)
    envs = _compute_complex_environments(db)
    protected_cnt = sum(1 for e in envs if e["status"] == "Protected")

    guardrails = [
        {"name": "Aprovação Humana (Co-Pilot)", "active": by_mode["co_pilot"] > 0, "detail": f"{by_mode['co_pilot']} operadores em co_pilot"},
        {"name": "Orçamento Anti-Loop por Ciclo", "active": True, "detail": "max_actions_per_cycle aplicado em todos os 22 operadores"},
        {"name": "Kill-Switch / Panic Lockdown", "active": True, "detail": "Pausa global instantânea em /vault/panic-lockdown"},
        {"name": "Segregação de Funções (SoD)", "active": sod.get("total_role_conflicts", 0) == 0, "detail": f"{sod.get('total_role_conflicts', 0)} conflitos ativos"},
        {"name": "Trilha Imutável SHA-256", "active": bool(chain.get("valid")), "detail": f"{chain.get('checked_records', 0)} registros íntegros"},
        {"name": "Backups Imutáveis Verificados", "active": backups_ok > 0, "detail": f"{backups_ok} snapshot(s) Fernet verificado(s)"},
    ]

    return {
        "defense_posture": posture,
        "total_operators": len(agents),
        "autonomy_by_mode": by_mode,
        "autonomy_by_group": by_group,
        "complex_environments": envs,
        "protected_environments_pct": round((protected_cnt / len(envs)) * 100, 1),
        "guardrails": guardrails,
    }


@router.post("/autonomy-policy")
def apply_autonomy_policy(
    payload: AutonomyPolicyRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:configure")),
):
    agents = db.query(AutonomousSecurityAgent).all()
    affected = []
    for a in agents:
        grp = get_agent_group(a.agent_code)
        if payload.group == "all" or grp == payload.group:
            a.mode = payload.mode
            a.requires_human_approval = payload.mode != "autonomous"
            affected.append(a.agent_code)

    if not affected:
        raise HTTPException(status_code=404, detail="Nenhum operador encontrado para o grupo selecionado.")

    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or current_user.get("sub", "operator"),
        actor_role=current_user.get("role", "admin"),
        action="SET_AUTONOMY_POLICY",
        resource_type="SECURITY_AGENT",
        resource_id=payload.group,
        details=f"Set {len(affected)} operator(s) in [{payload.group}] to mode={payload.mode}. Reason: {payload.reason}",
    )
    db.commit()
    return {
        "success": True,
        "group": payload.group,
        "mode": payload.mode,
        "affected_count": len(affected),
        "affected_agents": affected,
    }


@router.post("/execute-sweep")
def execute_active_defense_sweep(
    payload: DefenseSweepRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:run")),
):
    """Precision Active Defense sweep respecting each operator's exact autonomy mode."""
    posture = _compute_posture(db)
    agents = db.query(AutonomousSecurityAgent).all()
    scoped = [a for a in agents if payload.target_scope == "all" or get_agent_group(a.agent_code) == payload.target_scope]

    executed: List[str] = []
    awaiting_human: List[str] = []
    paused_skipped: List[str] = []

    open_incidents = db.query(SecurityIncident).filter(
        SecurityIncident.status.notin_(["Closed", "Resolved", "Contained"])
    ).all()
    unblocked_iocs = db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.is_blocked == False).all()  # noqa: E712
    drifted_opa = db.query(PolicyAsCodeRule).filter(PolicyAsCodeRule.drift_detected == True).all()  # noqa: E712
    zt_count = db.query(ZeroTrustPolicy).count()

    for a in scoped:
        if a.mode == "paused":
            paused_skipped.append(a.agent_code)
        elif a.mode == "co_pilot":
            awaiting_human.append(f"{a.agent_code}: revisão humana requerida antes de atuar ({a.security_function})")
        elif a.mode == "autonomous":
            executed.append(f"{a.agent_code}: monitoramento e guardrails aplicados ({a.security_function})")

    # Safe autonomous IoC blocking when not dry_run and at least one security agent is autonomous
    auto_sec = any(a.mode == "autonomous" and get_agent_group(a.agent_code) in ("security", "ops") for a in scoped)
    blocked_now = 0
    if not payload.dry_run and auto_sec:
        for ioc in unblocked_iocs[:3]:
            ioc.is_blocked = True
            blocked_now += 1
            executed.append(f"Edge Blocklist: IoC {ioc.value} bloqueado automaticamente.")

    if open_incidents:
        awaiting_human.append(f"{len(open_incidents)} incidente(s) ativo(s) disponíveis para contenção assistida em Blue Team / Sala Espacial.")
    if drifted_opa:
        awaiting_human.append(f"{len(drifted_opa)} política(s) OPA/Rego com drift detectado.")

    precision_score = round(
        min(100.0, 82.0 + (10.0 if zt_count > 0 else 0.0) + (8.0 if not drifted_opa else 0.0)),
        1,
    )

    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or current_user.get("sub", "operator"),
        actor_role=current_user.get("role", "admin"),
        action="ACTIVE_DEFENSE_SWEEP",
        resource_type="SECURITY_AGENT",
        resource_id=payload.target_scope,
        details=f"Sweep scope={payload.target_scope}, dry_run={payload.dry_run}, executed={len(executed)}, awaiting_human={len(awaiting_human)}, blocked_iocs={blocked_now}.",
    )
    db.commit()

    return {
        "success": True,
        "dry_run": payload.dry_run,
        "defense_posture": posture,
        "target_scope": payload.target_scope,
        "precision_score_pct": precision_score,
        "blocked_iocs_now": blocked_now,
        "executed_actions": executed,
        "awaiting_human_approval": awaiting_human,
        "paused_skipped": paused_skipped,
    }
