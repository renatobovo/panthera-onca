import datetime
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.rbac import require_permission
from app.core.time_utils import utc_now_naive
from app.models.architecture import ZeroTrustPolicy, AIAgentControl, PQCMigrationAsset
from app.models.users import AuditLog
from app.schemas.architecture import (
    ZeroTrustPolicyCreate,
    ZeroTrustPolicyUpdate,
    ZeroTrustPolicyResponse,
    AIAgentControlCreate,
    AIAgentControlUpdate,
    AIAgentControlResponse,
    AIAgentTestPromptRequest,
    AIAgentTestPromptResponse,
    PQCMigrationAssetCreate,
    PQCMigrationAssetUpdate,
    PQCMigrationAssetResponse
)
from app.services.ai_guardrails_service import AIAgentGuardrailsService
from app.services.pqc_scanner_service import PQCScannerService
from app.services.zero_trust_service import ZeroTrustService

router = APIRouter(prefix="/architecture", tags=["Secure Architecture (Zero Trust / AI Controls / PQC)"])


# --- 1. Zero Trust Architecture ---
@router.get("/zero-trust-policies", response_model=List[ZeroTrustPolicyResponse])
def list_zero_trust_policies(db: Session = Depends(get_db)):
    return db.query(ZeroTrustPolicy).order_by(ZeroTrustPolicy.policy_id.asc()).all()


@router.post("/zero-trust-policies", response_model=ZeroTrustPolicyResponse, status_code=status.HTTP_201_CREATED)
def create_zero_trust_policy(
    payload: ZeroTrustPolicyCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("architecture:write"))
):
    if db.query(ZeroTrustPolicy).filter(ZeroTrustPolicy.policy_id == payload.policy_id).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Policy {payload.policy_id} already exists.")
    policy = ZeroTrustPolicy(**payload.model_dump())
    db.add(policy)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "architect"),
        action="ZERO_TRUST_POLICY_CREATED",
        resource_type="ZERO_TRUST_POLICY",
        resource_id=payload.policy_id,
        details=f"Created Zero Trust policy [{payload.name}] status=[{payload.enforcement_status}]."
    ))
    db.commit()
    db.refresh(policy)
    return policy


@router.put("/zero-trust-policies/{policy_id}", response_model=ZeroTrustPolicyResponse)
def update_zero_trust_policy(
    policy_id: str,
    payload: ZeroTrustPolicyUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("architecture:write"))
):
    policy = db.query(ZeroTrustPolicy).filter(ZeroTrustPolicy.policy_id == policy_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Zero Trust policy not found.")
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(policy, key, value)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "architect"),
        action="ZERO_TRUST_POLICY_UPDATED",
        resource_type="ZERO_TRUST_POLICY",
        resource_id=policy_id,
        details=f"Updated policy enforcement_status=[{policy.enforcement_status}]."
    ))
    db.commit()
    db.refresh(policy)
    return policy


@router.post("/zero-trust/verify-access")
def test_zero_trust_access(
    user_has_passkey: bool = True,
    device_trust_score: float = 95.0,
    is_known_device: bool = True
):
    return ZeroTrustService.evaluate_access_request(
        user_has_passkey=user_has_passkey,
        device_trust_score=device_trust_score,
        is_known_device=is_known_device
    )


# --- 2. AI Agent Controls & Guardrails ---
@router.get("/ai-agent-controls", response_model=List[AIAgentControlResponse])
def list_ai_agent_controls(db: Session = Depends(get_db)):
    return db.query(AIAgentControl).order_by(AIAgentControl.agent_id.asc()).all()


@router.post("/ai-agent-controls", response_model=AIAgentControlResponse, status_code=status.HTTP_201_CREATED)
def create_ai_agent_control(
    payload: AIAgentControlCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("architecture:write"))
):
    if db.query(AIAgentControl).filter(AIAgentControl.agent_id == payload.agent_id).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"AI Agent {payload.agent_id} already exists.")
    agent = AIAgentControl(**payload.model_dump())
    db.add(agent)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "architect"),
        action="AI_AGENT_REGISTERED",
        resource_type="AI_AGENT",
        resource_id=payload.agent_id,
        details=f"Registered AI Agent [{payload.agent_name}] model=[{payload.llm_model}]."
    ))
    db.commit()
    db.refresh(agent)
    return agent


@router.put("/ai-agent-controls/{agent_id}", response_model=AIAgentControlResponse)
def update_ai_agent_control(
    agent_id: str,
    payload: AIAgentControlUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("architecture:write"))
):
    agent = db.query(AIAgentControl).filter(AIAgentControl.agent_id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="AI Agent not found.")
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(agent, key, value)
    agent.last_audit_date = utc_now_naive()
    db.add(AuditLog(
        actor_username=current_user.get("sub", "architect"),
        action="AI_AGENT_UPDATED",
        resource_type="AI_AGENT",
        resource_id=agent_id,
        details=f"Updated guardrails={agent.guardrails_enforced}, shield={agent.prompt_injection_shield}, sandbox={agent.tool_execution_sandboxed}."
    ))
    db.commit()
    db.refresh(agent)
    return agent


@router.post("/ai-agent/inspect-prompt", response_model=AIAgentTestPromptResponse)
def inspect_ai_agent_prompt(
    payload: AIAgentTestPromptRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("architecture:read"))
):
    agent = db.query(AIAgentControl).filter(AIAgentControl.agent_id == payload.agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="AI Agent not found.")

    inspection = AIAgentGuardrailsService.inspect_prompt(payload.test_prompt)

    if not inspection["is_safe"]:
        agent.total_blocked_prompts += 1
        agent.last_audit_date = utc_now_naive()
        audit = AuditLog(
            actor_username=current_user.get("sub", "ai_guardrail"),
            action="AI_AGENT_PROMPT_INJECTION_BLOCKED",
            resource_type="AI_AGENT",
            resource_id=payload.agent_id,
            details=f"Blocked prompt for agent [{agent.agent_name}]. Reason: {inspection['threat_category']}"
        )
        db.add(audit)
        db.commit()

    return AIAgentTestPromptResponse(
        is_safe=inspection["is_safe"],
        threat_category=inspection["threat_category"],
        confidence=inspection["confidence"],
        action_taken=inspection["action_taken"],
        risk_score=inspection.get("risk_score", 0.0),
        matched_rules=inspection.get("matched_rules", []),
        details=inspection.get("details"),
    )


# --- 3. Post-Quantum Cryptography (PQC) Migration ---
@router.get("/pqc-migration-assets", response_model=List[PQCMigrationAssetResponse])
def list_pqc_migration_assets(db: Session = Depends(get_db)):
    return db.query(PQCMigrationAsset).order_by(PQCMigrationAsset.asset_identifier.asc()).all()


@router.post("/pqc-migration-assets", response_model=PQCMigrationAssetResponse, status_code=status.HTTP_201_CREATED)
def create_pqc_migration_asset(
    payload: PQCMigrationAssetCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("architecture:write"))
):
    if db.query(PQCMigrationAsset).filter(PQCMigrationAsset.asset_identifier == payload.asset_identifier).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"PQC asset {payload.asset_identifier} already exists.")
    asset = PQCMigrationAsset(**payload.model_dump())
    db.add(asset)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "architect"),
        action="PQC_ASSET_CREATED",
        resource_type="PQC_ASSET",
        resource_id=payload.asset_identifier,
        details=f"Added PQC asset [{payload.system_name}] stage=[{payload.migration_stage}]."
    ))
    db.commit()
    db.refresh(asset)
    return asset


@router.put("/pqc-migration-assets/{asset_identifier}", response_model=PQCMigrationAssetResponse)
def update_pqc_migration_asset(
    asset_identifier: str,
    payload: PQCMigrationAssetUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("architecture:write"))
):
    asset = db.query(PQCMigrationAsset).filter(PQCMigrationAsset.asset_identifier == asset_identifier).first()
    if not asset:
        raise HTTPException(status_code=404, detail="PQC migration asset not found.")
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(asset, key, value)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "architect"),
        action="PQC_ASSET_UPDATED",
        resource_type="PQC_ASSET",
        resource_id=asset_identifier,
        details=f"Updated PQC migration stage to [{asset.migration_stage}]."
    ))
    db.commit()
    db.refresh(asset)
    return asset


@router.get("/pqc-posture-summary")
def get_pqc_posture_summary(db: Session = Depends(get_db)):
    assets = db.query(PQCMigrationAsset).all()
    assets_data = [
        {"migration_stage": a.migration_stage, "current_algo": a.current_algorithm}
        for a in assets
    ]
    return PQCScannerService.evaluate_crypto_posture(assets_data)
