import json
import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.agents import AgentExecutionLog, AutonomousSecurityAgent
from app.models.platform_pillars import DevSecOpsPipelineRun
from app.services.autonomous_agents_service import (
    _maybe_create_itsm_ticket,
    execute_agent_cycle,
    get_agent_group,
    orchestrate_all_agents,
)
from app.services.code_security_service import CODE_SAMPLES, analyze_and_fix_code
from app.services.sod_service import append_chained_audit_log

router = APIRouter(prefix="/agents", tags=["Autonomous Agents (Security, ITSM & DevSecOps)"])


class AgentConfigUpdate(BaseModel):
    mode: Optional[str] = Field(None, pattern="^(autonomous|co_pilot|paused)$")
    max_actions_per_cycle: Optional[int] = Field(None, ge=1, le=50)
    requires_human_approval: Optional[bool] = None
    schedule_interval_minutes: Optional[int] = Field(None, ge=1, le=1440)


class CodeReviewRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=200000)
    language: Optional[str] = "auto"
    filename: str = "app/module.py"
    repository: str = "panthera/app"
    branch: str = "main"
    auto_fix: bool = True
    persist_to_devsecops: bool = False
    open_ticket_on_critical: bool = False


@router.get("/", response_model=List[dict])
def list_autonomous_agents(
    group: Optional[str] = Query(None, pattern="^(security|itsm|dev|ops|all)$"),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:read")),
):
    agents = db.query(AutonomousSecurityAgent).order_by(AutonomousSecurityAgent.agent_code.asc()).all()
    output = []
    for a in agents:
        grp = get_agent_group(a.agent_code)
        if group and group != "all" and grp != group:
            continue
        output.append({
            "id": a.id,
            "agent_code": a.agent_code,
            "group": grp,
            "name": a.name,
            "security_function": a.security_function,
            "bound_role": a.bound_role,
            "description": a.description,
            "mode": a.mode,
            "status": a.status,
            "max_actions_per_cycle": a.max_actions_per_cycle,
            "requires_human_approval": a.requires_human_approval,
            "schedule_interval_minutes": a.schedule_interval_minutes,
            "capabilities": [c.strip() for c in (a.capabilities_csv or "").split(",") if c.strip()],
            "total_runs": a.total_runs,
            "total_findings": a.total_findings,
            "total_actions_executed": a.total_actions_executed,
            "last_summary": a.last_summary,
            "last_run_at": a.last_run_at.isoformat() if a.last_run_at else None,
        })
    return output


@router.get("/code-samples")
def list_code_review_samples(current_user: dict = Depends(require_permission("agents:read"))):
    return {"samples": CODE_SAMPLES}


@router.post("/code-review")
def run_code_review_and_autofix(
    payload: CodeReviewRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:run")),
):
    result = analyze_and_fix_code(
        code=payload.code,
        language=payload.language,
        filename=payload.filename,
        auto_fix=payload.auto_fix,
    )
    actor = current_user.get("username") or current_user.get("sub", "dev_agent")
    run_id = None
    ticket_created = False

    if payload.persist_to_devsecops:
        run_id = f"SAST-{uuid.uuid4().hex[:6].upper()}"
        sc = result["severity_counts"]
        db.add(DevSecOpsPipelineRun(
            run_id=run_id,
            repository=payload.repository,
            branch=payload.branch,
            commit_sha=uuid.uuid4().hex[:8],
            pipeline_stage="SAST",
            tool_name="Panthera Dev Auto-Fix Agent",
            findings_critical=sc.get("Critical", 0),
            findings_high=sc.get("High", 0),
            findings_medium=sc.get("Medium", 0),
            findings_low=sc.get("Low", 0),
            sbom_components_count=0,
            gate_status=result["gate_status"],
            raw_summary=(
                f"{payload.filename} ({result['language']}): score {result['security_score']}% "
                f"→ pós-fix {result['post_fix_score']}% ({result['applied_fixes_count']} correções aplicadas)."
            ),
        ))

    if payload.open_ticket_on_critical and result["severity_counts"].get("Critical", 0) > 0:
        ticket_created = _maybe_create_itsm_ticket(
            db, "Jira",
            f"[Code Auto-Fix] {result['severity_counts']['Critical']} falha(s) crítica(s) em {payload.filename}",
            f"Score inicial {result['security_score']}% → pós-fix {result['post_fix_score']}%. Patches gerados: {result['applied_fixes_count']}.",
            "Critical", "Engineering / DevOps", "CODE_REVIEW", run_id or payload.filename, "AGT-DEV-FIX-02",
        )

    append_chained_audit_log(
        db=db,
        actor_username=actor,
        actor_role=current_user.get("role", "developer"),
        action="CODE_SECURITY_REVIEW_AUTOFIX",
        resource_type="DEVSECOPS_CODE",
        resource_id=run_id or payload.filename,
        details=f"lang={result['language']} findings={result['findings_count']} fixes={result['applied_fixes_count']} score={result['security_score']}->{result['post_fix_score']}",
    )
    db.commit()

    return {
        **result,
        "devsecops_run_id": run_id,
        "itsm_ticket_created": ticket_created,
    }


@router.put("/{agent_code}")
def update_agent_config(
    agent_code: str,
    payload: AgentConfigUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:configure")),
):
    agent = db.query(AutonomousSecurityAgent).filter(AutonomousSecurityAgent.agent_code == agent_code).first()
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_code}' not found.")
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(agent, k, v)
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or current_user.get("sub", "admin"),
        actor_role=current_user.get("role", "unknown"),
        action="AGENT_CONFIG_UPDATED",
        resource_type="SECURITY_AGENT",
        resource_id=agent_code,
        details=f"mode={agent.mode} budget={agent.max_actions_per_cycle} approval={agent.requires_human_approval}",
    )
    db.commit()
    return {
        "success": True,
        "agent_code": agent.agent_code,
        "group": get_agent_group(agent.agent_code),
        "mode": agent.mode,
        "max_actions_per_cycle": agent.max_actions_per_cycle,
        "requires_human_approval": agent.requires_human_approval,
    }


@router.post("/{agent_code}/run")
def run_single_agent(
    agent_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:run")),
):
    agent = db.query(AutonomousSecurityAgent).filter(AutonomousSecurityAgent.agent_code == agent_code).first()
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_code}' not found.")
    actor = current_user.get("username") or current_user.get("sub", "operator")
    return execute_agent_cycle(db, agent, triggered_by=actor)


@router.post("/orchestrate")
def orchestrate_agents_swarm(
    group: Optional[str] = Query(None, pattern="^(security|itsm|dev|ops|all)$"),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:run")),
):
    actor = current_user.get("username") or current_user.get("sub", "operator")
    return orchestrate_all_agents(db, triggered_by=actor, group=group)


@router.get("/logs", response_model=List[dict])
def list_agent_execution_logs(
    agent_code: Optional[str] = Query(None),
    group: Optional[str] = Query(None, pattern="^(security|itsm|dev|ops|all)$"),
    limit: int = Query(60, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:read")),
):
    q = db.query(AgentExecutionLog)
    if agent_code:
        q = q.filter(AgentExecutionLog.agent_code == agent_code)
    logs = q.order_by(AgentExecutionLog.executed_at.desc(), AgentExecutionLog.id.desc()).limit(limit * 2 if group and group != "all" else limit).all()
    results = []
    for log in logs:
        grp = get_agent_group(log.agent_code)
        if group and group != "all" and grp != group:
            continue
        try:
            details = json.loads(log.details_json or "{}")
        except json.JSONDecodeError:
            details = {}
        results.append({
            "execution_id": log.execution_id,
            "agent_code": log.agent_code,
            "group": grp,
            "agent_name": log.agent_name,
            "mode_at_run": log.mode_at_run,
            "triggered_by": log.triggered_by,
            "findings_count": log.findings_count,
            "actions_executed": log.actions_executed,
            "recommendations_count": log.recommendations_count,
            "outcome": log.outcome,
            "summary": log.summary,
            "details": details,
            "executed_at": log.executed_at.isoformat() if log.executed_at else None,
        })
        if len(results) >= limit:
            break
    return results
