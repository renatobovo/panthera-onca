import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.csma import IdentityFabricNode
from app.models.platform_pillars import (
    AwarenessCampaign,
    CTEMAsset,
    DevSecOpsPipelineRun,
    ITDRThreatEvent,
    ResilienceTest,
    SaseEdgePolicy,
)
from app.models.users import AuditLog
from app.schemas.pillars import (
    AwarenessCampaignCreate,
    CTEMAssetCreate,
    CTEMAssetUpdate,
    DevSecOpsPipelineCreate,
    ITDRResponseUpdate,
    ITDRThreatCreate,
    ResilienceTestCreate,
    SaseEdgePolicyCreate,
    SaseEdgePolicyUpdate,
)
from app.services.readiness_service import compute_nine_criteria_matrix

router = APIRouter(prefix="/pillars", tags=["Platform Pillars (SASE, DevSecOps, CTEM, ITDR, Culture & Resilience)"])


@router.get("/readiness")
def get_nine_criteria_readiness(db: Session = Depends(get_db)):
    return compute_nine_criteria_matrix(db)


# --- SASE & SSE ---
@router.get("/sase", response_model=List[dict])
def list_sase_policies(
    component: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    q = db.query(SaseEdgePolicy)
    if component:
        q = q.filter(SaseEdgePolicy.component == component)
    items = q.order_by(SaseEdgePolicy.component.asc(), SaseEdgePolicy.policy_code.asc()).all()
    return [
        {
            "id": p.id,
            "policy_code": p.policy_code,
            "component": p.component,
            "name": p.name,
            "region_or_pop": p.region_or_pop,
            "target_scope": p.target_scope,
            "enforcement_mode": p.enforcement_mode,
            "shadow_it_apps_detected": p.shadow_it_apps_detected,
            "blocked_threats_24h": p.blocked_threats_24h,
            "encrypted_inspection_pct": p.encrypted_inspection_pct,
            "avg_latency_ms": p.avg_latency_ms,
            "status": p.status,
        }
        for p in items
    ]


@router.post("/sase", status_code=status.HTTP_201_CREATED)
def create_sase_policy(
    payload: SaseEdgePolicyCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("architecture:write"))
):
    if db.query(SaseEdgePolicy).filter(SaseEdgePolicy.policy_code == payload.policy_code).first():
        raise HTTPException(status_code=409, detail=f"SASE policy {payload.policy_code} already exists.")
    item = SaseEdgePolicy(**payload.model_dump())
    db.add(item)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "architect"),
        action="SASE_POLICY_CREATED",
        resource_type="SASE_POLICY",
        resource_id=payload.policy_code,
        details=f"Created [{payload.component}] policy: {payload.name}."
    ))
    db.commit()
    db.refresh(item)
    return {"success": True, "policy_code": item.policy_code, "component": item.component}


@router.put("/sase/{policy_code}")
def update_sase_policy(
    policy_code: str,
    payload: SaseEdgePolicyUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("architecture:write"))
):
    item = db.query(SaseEdgePolicy).filter(SaseEdgePolicy.policy_code == policy_code).first()
    if not item:
        raise HTTPException(status_code=404, detail="SASE policy not found.")
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(item, k, v)
    db.commit()
    return {"success": True, "policy_code": item.policy_code, "enforcement_mode": item.enforcement_mode}


# --- DevSecOps & Shift-Left ---
@router.get("/devsecops", response_model=List[dict])
def list_devsecops_runs(
    stage: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    q = db.query(DevSecOpsPipelineRun)
    if stage:
        q = q.filter(DevSecOpsPipelineRun.pipeline_stage == stage)
    runs = q.order_by(DevSecOpsPipelineRun.executed_at.desc(), DevSecOpsPipelineRun.id.desc()).all()
    return [
        {
            "id": r.id,
            "run_id": r.run_id,
            "repository": r.repository,
            "branch": r.branch,
            "commit_sha": r.commit_sha,
            "pipeline_stage": r.pipeline_stage,
            "tool_name": r.tool_name,
            "findings_critical": r.findings_critical,
            "findings_high": r.findings_high,
            "findings_medium": r.findings_medium,
            "findings_low": r.findings_low,
            "sbom_components_count": r.sbom_components_count,
            "gate_status": r.gate_status,
            "raw_summary": r.raw_summary,
            "executed_at": r.executed_at.isoformat() if r.executed_at else None,
        }
        for r in runs
    ]


@router.post("/devsecops", status_code=status.HTTP_201_CREATED)
def create_devsecops_run(
    payload: DevSecOpsPipelineCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:write"))
):
    if db.query(DevSecOpsPipelineRun).filter(DevSecOpsPipelineRun.run_id == payload.run_id).first():
        raise HTTPException(status_code=409, detail=f"Pipeline run {payload.run_id} already exists.")
    data = payload.model_dump()
    if not data.get("gate_status"):
        data["gate_status"] = "Blocked" if payload.findings_critical > 0 else ("Warning" if payload.findings_high > 0 else "Passed")
    item = DevSecOpsPipelineRun(**data)
    db.add(item)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "devsecops"),
        action="DEVSECOPS_RUN_RECORDED",
        resource_type="DEVSECOPS",
        resource_id=payload.run_id,
        details=f"{payload.pipeline_stage} on {payload.repository}: gate={data['gate_status']}."
    ))
    db.commit()
    db.refresh(item)
    return {"success": True, "run_id": item.run_id, "gate_status": item.gate_status}


# --- CTEM Assets (5-stage cycle) ---
@router.get("/ctem-assets", response_model=List[dict])
def list_ctem_assets(
    stage: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    q = db.query(CTEMAsset)
    if stage:
        q = q.filter(CTEMAsset.ctem_stage == stage)
    items = q.order_by(CTEMAsset.risk_score.desc()).all()
    return [
        {
            "id": a.id,
            "asset_code": a.asset_code,
            "name": a.name,
            "asset_type": a.asset_type,
            "environment": a.environment,
            "exposure_surface": a.exposure_surface,
            "ctem_stage": a.ctem_stage,
            "risk_score": a.risk_score,
            "open_exposures_count": a.open_exposures_count,
            "owner": a.owner,
            "source_tool": a.source_tool,
        }
        for a in items
    ]


@router.post("/ctem-assets", status_code=status.HTTP_201_CREATED)
def create_ctem_asset(
    payload: CTEMAssetCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:write"))
):
    if db.query(CTEMAsset).filter(CTEMAsset.asset_code == payload.asset_code).first():
        raise HTTPException(status_code=409, detail=f"Asset {payload.asset_code} already exists.")
    item = CTEMAsset(**payload.model_dump())
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"success": True, "asset_code": item.asset_code, "ctem_stage": item.ctem_stage}


@router.put("/ctem-assets/{asset_code}")
def update_ctem_asset(
    asset_code: str,
    payload: CTEMAssetUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:write"))
):
    item = db.query(CTEMAsset).filter(CTEMAsset.asset_code == asset_code).first()
    if not item:
        raise HTTPException(status_code=404, detail="CTEM asset not found.")
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(item, k, v)
    db.commit()
    return {"success": True, "asset_code": item.asset_code, "ctem_stage": item.ctem_stage}


# --- ITDR (Human + Machine/API/Bot/AI Identities) ---
@router.get("/itdr", response_model=List[dict])
def list_itdr_events(
    identity_type: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    q = db.query(ITDRThreatEvent)
    if identity_type:
        q = q.filter(ITDRThreatEvent.identity_type == identity_type)
    items = q.order_by(ITDRThreatEvent.detected_at.desc(), ITDRThreatEvent.id.desc()).all()
    return [
        {
            "id": e.id,
            "event_code": e.event_code,
            "identity_principal": e.identity_principal,
            "identity_type": e.identity_type,
            "threat_type": e.threat_type,
            "severity": e.severity,
            "source_idp": e.source_idp,
            "source_ip": e.source_ip,
            "risk_score": e.risk_score,
            "response_status": e.response_status,
            "mitre_technique": e.mitre_technique,
            "details": e.details,
            "detected_at": e.detected_at.isoformat() if e.detected_at else None,
        }
        for e in items
    ]


@router.post("/itdr", status_code=status.HTTP_201_CREATED)
def create_itdr_event(
    payload: ITDRThreatCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:write"))
):
    code = payload.event_code or f"ITDR-{uuid.uuid4().hex[:6].upper()}"
    if db.query(ITDRThreatEvent).filter(ITDRThreatEvent.event_code == code).first():
        raise HTTPException(status_code=409, detail=f"ITDR event {code} already exists.")
    resp_status = "Detected"
    if payload.auto_respond:
        if payload.severity == "Critical":
            resp_status = "Session Revoked"
        elif payload.severity == "High":
            resp_status = "Step-Up Triggered"

    item = ITDRThreatEvent(
        event_code=code,
        identity_principal=payload.identity_principal,
        identity_type=payload.identity_type,
        threat_type=payload.threat_type,
        severity=payload.severity,
        source_idp=payload.source_idp,
        source_ip=payload.source_ip,
        risk_score=payload.risk_score,
        response_status=resp_status,
        mitre_technique=payload.mitre_technique,
        details=payload.details,
    )
    db.add(item)
    node = db.query(IdentityFabricNode).filter(IdentityFabricNode.principal_name == payload.identity_principal).first()
    if node and payload.auto_respond:
        node.risk_signal_score = max(node.risk_signal_score, payload.risk_score)
        if payload.severity == "Critical":
            node.caep_session_status = "Token Revoked"
    db.commit()
    db.refresh(item)
    return {"success": True, "event_code": item.event_code, "response_status": item.response_status}


@router.put("/itdr/{event_code}")
def update_itdr_response(
    event_code: str,
    payload: ITDRResponseUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:contain"))
):
    item = db.query(ITDRThreatEvent).filter(ITDRThreatEvent.event_code == event_code).first()
    if not item:
        raise HTTPException(status_code=404, detail="ITDR event not found.")
    item.response_status = payload.response_status
    if payload.details:
        item.details = payload.details
    db.add(AuditLog(
        actor_username=current_user.get("sub", "soc"),
        action="ITDR_RESPONSE_UPDATED",
        resource_type="ITDR",
        resource_id=event_code,
        details=f"ITDR status set to [{payload.response_status}]."
    ))
    db.commit()
    return {"success": True, "event_code": item.event_code, "response_status": item.response_status}


# --- Culture / Awareness ---
@router.get("/awareness", response_model=List[dict])
def list_awareness_campaigns(db: Session = Depends(get_db)):
    items = db.query(AwarenessCampaign).order_by(AwarenessCampaign.id.desc()).all()
    return [
        {
            "id": c.id,
            "campaign_code": c.campaign_code,
            "title": c.title,
            "campaign_type": c.campaign_type,
            "target_department": c.target_department,
            "participants_count": c.participants_count,
            "completed_count": c.completed_count,
            "completion_pct": round(c.completed_count / max(1, c.participants_count) * 100, 1),
            "click_rate_pct": c.click_rate_pct,
            "report_rate_pct": c.report_rate_pct,
            "status": c.status,
        }
        for c in items
    ]


@router.post("/awareness", status_code=status.HTTP_201_CREATED)
def create_awareness_campaign(
    payload: AwarenessCampaignCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write"))
):
    if db.query(AwarenessCampaign).filter(AwarenessCampaign.campaign_code == payload.campaign_code).first():
        raise HTTPException(status_code=409, detail=f"Campaign {payload.campaign_code} already exists.")
    item = AwarenessCampaign(**payload.model_dump())
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"success": True, "campaign_code": item.campaign_code}


# --- Cyber Resilience / Immutable Backups / DR ---
@router.get("/resilience", response_model=List[dict])
def list_resilience_tests(db: Session = Depends(get_db)):
    items = db.query(ResilienceTest).order_by(ResilienceTest.id.desc()).all()
    return [
        {
            "id": t.id,
            "test_code": t.test_code,
            "title": t.title,
            "test_type": t.test_type,
            "target_system": t.target_system,
            "backup_immutable": t.backup_immutable,
            "air_gapped": t.air_gapped,
            "rto_target_minutes": t.rto_target_minutes,
            "rto_actual_minutes": t.rto_actual_minutes,
            "rpo_target_minutes": t.rpo_target_minutes,
            "rpo_actual_minutes": t.rpo_actual_minutes,
            "result": t.result,
            "findings_notes": t.findings_notes,
            "tested_at": t.tested_at.isoformat() if t.tested_at else None,
        }
        for t in items
    ]


@router.post("/resilience", status_code=status.HTTP_201_CREATED)
def create_resilience_test(
    payload: ResilienceTestCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write"))
):
    if db.query(ResilienceTest).filter(ResilienceTest.test_code == payload.test_code).first():
        raise HTTPException(status_code=409, detail=f"Resilience test {payload.test_code} already exists.")
    data = payload.model_dump()
    if not data.get("result"):
        data["result"] = "Passed" if (
            payload.rto_actual_minutes <= payload.rto_target_minutes
            and payload.rpo_actual_minutes <= payload.rpo_target_minutes
        ) else "Passed with Observations"
    item = ResilienceTest(**data)
    db.add(item)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "resilience"),
        action="RESILIENCE_TEST_LOGGED",
        resource_type="RESILIENCE",
        resource_id=payload.test_code,
        details=f"{payload.test_type} on {payload.target_system}: result={data['result']}, immutable={payload.backup_immutable}."
    ))
    db.commit()
    db.refresh(item)
    return {"success": True, "test_code": item.test_code, "result": item.result}
