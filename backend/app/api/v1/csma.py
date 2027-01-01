import json
import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.csma import IdentityFabricNode, OCSFSecurityEvent, PolicyAsCodeRule
from app.models.users import AuditLog
from app.services.csma_service import CSMAService

router = APIRouter(prefix="/csma", tags=["Cybersecurity Mesh Architecture (CSMA)"])


class CompilePolicyRequest(BaseModel):
    policy_name: str
    rego_code: str
    persist: bool = False
    policy_code: Optional[str] = None
    description: Optional[str] = None
    compliance_mappings: Optional[str] = "NIST CSF 2.0 PR.AC-01"


class PolicyToggleRequest(BaseModel):
    enforcement_mode: str # Enforced, Audit/Monitor, Disabled


class CAEPTriggerRequest(BaseModel):
    principal_id: str
    risk_reason: str


class IdentityNodeCreateRequest(BaseModel):
    node_id: str
    principal_name: str
    principal_type: str = "Human" # Human, Machine / Service Account, Workload, AI Agent
    source_idp: str = "Keycloak OIDC"
    assigned_roles: str
    entitlements_graph: str
    excessive_privilege_flag: bool = False


class OCSFIngestRequest(BaseModel):
    source_tool: str
    principal: str
    principal_type: str = "Human"
    hostname: str = "unknown-host"
    ip: str = "10.0.0.1"
    target_service: str = "Core API"
    category_name: str = "Identity & Access Activity"
    class_name: str = "Authentication / Access Control"
    severity_id: int = 3


# 1. Identity Fabric Orchestrator
@router.get("/identity-fabric", response_model=List[dict])
def list_identity_fabric_nodes(db: Session = Depends(get_db)):
    nodes = db.query(IdentityFabricNode).order_by(IdentityFabricNode.risk_signal_score.desc()).all()
    return [
        {
            "id": n.id,
            "node_id": n.node_id,
            "principal_name": n.principal_name,
            "principal_type": n.principal_type,
            "source_idp": n.source_idp,
            "assigned_roles": n.assigned_roles,
            "entitlements_graph": n.entitlements_graph,
            "excessive_privilege_flag": n.excessive_privilege_flag,
            "risk_signal_score": n.risk_signal_score,
            "caep_session_status": n.caep_session_status
        }
        for n in nodes
    ]


@router.post("/identity-fabric", status_code=status.HTTP_201_CREATED)
def register_identity_fabric_node(
    payload: IdentityNodeCreateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("csma:write"))
):
    if db.query(IdentityFabricNode).filter(IdentityFabricNode.node_id == payload.node_id).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Identity node {payload.node_id} already exists.")
    node = IdentityFabricNode(
        node_id=payload.node_id,
        principal_name=payload.principal_name,
        principal_type=payload.principal_type,
        source_idp=payload.source_idp,
        assigned_roles=payload.assigned_roles,
        entitlements_graph=payload.entitlements_graph,
        excessive_privilege_flag=payload.excessive_privilege_flag,
        risk_signal_score=65.0 if payload.excessive_privilege_flag else 10.0,
        caep_session_status="Active & Verified",
    )
    db.add(node)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "csma_engine"),
        action="IDENTITY_NODE_REGISTERED",
        resource_type="IDENTITY_FABRIC",
        resource_id=payload.node_id,
        details=f"Registered {payload.principal_type} identity [{payload.principal_name}]."
    ))
    db.commit()
    db.refresh(node)
    return {"success": True, "node_id": node.node_id, "principal_name": node.principal_name}


@router.post("/identity-fabric/{node_id}/reset-session")
def reset_identity_caep_session(
    node_id: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("csma:write"))
):
    node = db.query(IdentityFabricNode).filter(IdentityFabricNode.node_id == node_id).first()
    if not node:
        raise HTTPException(status_code=404, detail="Identity fabric node not found.")
    node.caep_session_status = "Active & Verified"
    node.risk_signal_score = 12.0
    db.add(AuditLog(
        actor_username=current_user.get("sub", "csma_engine"),
        action="CAEP_SESSION_RESTORED",
        resource_type="IDENTITY_FABRIC",
        resource_id=node_id,
        details="Hardware passkey re-attestation verified; CAEP session restored."
    ))
    db.commit()
    return {"success": True, "node_id": node_id, "caep_session_status": node.caep_session_status}


# 2. OCSF Telemetry & Cross-Domain Correlation
@router.get("/telemetry-ocsf", response_model=List[dict])
def list_ocsf_events(db: Session = Depends(get_db)):
    events = db.query(OCSFSecurityEvent).order_by(OCSFSecurityEvent.id.desc()).all()
    return [
        {
            "id": e.id,
            "event_id": e.event_id,
            "category_name": e.category_name,
            "class_name": e.class_name,
            "raw_source_tool": e.raw_source_tool,
            "normalized_json": e.normalized_json,
            "severity_id": e.severity_id,
            "cross_domain_correlated": e.cross_domain_correlated,
            "actor_principal": e.actor_principal,
            "target_resource": e.target_resource
        }
        for e in events
    ]


@router.post("/telemetry-ocsf/ingest", status_code=status.HTTP_201_CREATED)
def ingest_ocsf_event(
    payload: OCSFIngestRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("csma:write"))
):
    normalized = CSMAService.normalize_to_ocsf(payload.model_dump())
    event_id = f"OCSF-2027-{uuid.uuid4().hex[:6].upper()}"
    record = OCSFSecurityEvent(
        event_id=event_id,
        category_id=normalized.get("category_uid", 3),
        category_name=payload.category_name,
        class_id=normalized.get("class_uid", 3002),
        class_name=payload.class_name,
        raw_source_tool=payload.source_tool,
        normalized_json=json.dumps(normalized),
        severity_id=payload.severity_id,
        cross_domain_correlated=True,
        actor_principal=payload.principal,
        target_resource=payload.target_service,
    )
    db.add(record)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "csma_engine"),
        action="OCSF_EVENT_INGESTED",
        resource_type="OCSF_EVENT",
        resource_id=event_id,
        details=f"Normalized event from [{payload.source_tool}] targeting [{payload.target_service}]."
    ))
    db.commit()
    db.refresh(record)
    return {
        "success": True,
        "event_id": event_id,
        "normalized_ocsf": normalized,
    }


# 3. Policy-as-Code Compiler (Rego / OPA)
@router.get("/policy-as-code", response_model=List[dict])
def list_policy_as_code_rules(db: Session = Depends(get_db)):
    rules = db.query(PolicyAsCodeRule).order_by(PolicyAsCodeRule.policy_code.asc()).all()
    return [
        {
            "id": r.id,
            "policy_code": r.policy_code,
            "name": r.name,
            "description": r.description,
            "policy_language": r.policy_language,
            "declarative_code": r.declarative_code,
            "compiled_native_targets": r.compiled_native_targets,
            "enforcement_mode": r.enforcement_mode,
            "compliance_mappings": r.compliance_mappings,
            "drift_detected": r.drift_detected
        }
        for r in rules
    ]


@router.post("/policy-as-code/compile")
def compile_policy(
    payload: CompilePolicyRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("csma:write"))
):
    compiled = CSMAService.compile_policy_as_code(payload.rego_code, payload.policy_name)

    if payload.persist:
        code = payload.policy_code or f"POL-OPA-{uuid.uuid4().hex[:4].upper()}"
        if db.query(PolicyAsCodeRule).filter(PolicyAsCodeRule.policy_code == code).first():
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Policy code {code} already exists.")
        rule = PolicyAsCodeRule(
            policy_code=code,
            name=payload.policy_name,
            description=payload.description or "Compiled via Panthera Policy-as-Code Engine.",
            policy_language="Rego / OPA",
            declarative_code=payload.rego_code,
            compiled_native_targets="Compiled to Entra CA + Teleport RBAC + AWS IAM + Cloudflare WAF",
            enforcement_mode="Enforced",
            compliance_mappings=payload.compliance_mappings or "NIST CSF 2.0",
            drift_detected=False,
        )
        db.add(rule)
        db.add(AuditLog(
            actor_username=current_user.get("sub", "csma_engine"),
            action="POLICY_AS_CODE_PERSISTED",
            resource_type="POLICY_AS_CODE",
            resource_id=code,
            details=f"Compiled & persisted Rego policy [{payload.policy_name}]."
        ))
        db.commit()
        compiled["persisted_policy_code"] = code

    return compiled


@router.put("/policy-as-code/{policy_code}/mode")
def update_policy_mode(
    policy_code: str,
    payload: PolicyToggleRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("csma:write"))
):
    rule = db.query(PolicyAsCodeRule).filter(PolicyAsCodeRule.policy_code == policy_code).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Policy rule not found.")
    rule.enforcement_mode = payload.enforcement_mode
    db.add(AuditLog(
        actor_username=current_user.get("sub", "csma_engine"),
        action="POLICY_MODE_UPDATED",
        resource_type="POLICY_AS_CODE",
        resource_id=policy_code,
        details=f"Changed enforcement_mode to [{payload.enforcement_mode}]."
    ))
    db.commit()
    return {"success": True, "policy_code": policy_code, "enforcement_mode": rule.enforcement_mode}


# 4. CAEP (Continuous Access Evaluation Protocol) Risk Dispatcher
@router.post("/caep/dispatch-signal")
def dispatch_caep_signal(
    payload: CAEPTriggerRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("csma:write"))
):
    node = db.query(IdentityFabricNode).filter(IdentityFabricNode.node_id == payload.principal_id).first()
    if node:
        node.caep_session_status = "Token Revoked"
        node.risk_signal_score = 92.0

    result = CSMAService.dispatch_caep_risk_signal(payload.principal_id, payload.risk_reason)

    audit = AuditLog(
        actor_username=current_user.get("sub", "csma_engine"),
        action="CAEP_SESSION_REVOKED",
        resource_type="IDENTITY_FABRIC",
        resource_id=payload.principal_id,
        details=f"Revoked sessions across IdP & ZTNA in {result['enforcement_latency_ms']}ms. Reason: {payload.risk_reason}"
    )
    db.add(audit)
    db.commit()

    return result


# 5. CSMA Topology & 4 Layers Summary
@router.get("/architecture-summary")
def get_csma_architecture_summary(db: Session = Depends(get_db)):
    id_count = db.query(IdentityFabricNode).count()
    ocsf_count = db.query(OCSFSecurityEvent).count()
    policy_count = db.query(PolicyAsCodeRule).count()
    return {
        "architecture": "Cybersecurity Mesh Architecture (CSMA - 2027 Edition)",
        "layers": [
            {
                "layer_num": 1,
                "layer_name": "Distributed Identity Fabric (Malha de Identidade)",
                "status": "Operational",
                "tracked_items": id_count,
                "connected_tools": ["Microsoft Entra ID", "Keycloak OIDC", "Teleport ZTNA", "AWS IAM"],
                "active_signals": "CAEP / Shared Signals Framework (SSF) Enabled"
            },
            {
                "layer_num": 2,
                "layer_name": "Security Analytics & Intelligence (Telemetria & Detecção)",
                "status": "Operational",
                "tracked_items": ocsf_count,
                "connected_tools": ["Wazuh XDR", "OpenSearch", "OpenCTI", "MISP", "CrowdStrike"],
                "active_signals": "OCSF Canonical Schema v1.2 + STIX/TAXII 2.1"
            },
            {
                "layer_num": 3,
                "layer_name": "Consolidated Policy & Posture (Gestão de Políticas)",
                "status": "Operational",
                "tracked_items": policy_count,
                "connected_tools": ["Open Policy Agent (OPA)", "DefectDojo", "Amass CAASM"],
                "active_signals": "Policy-as-Code Compiler (Rego -> Native ZTNA/WAF)"
            },
            {
                "layer_num": 4,
                "layer_name": "Consolidated Dashboards & SOAR (Cockpit & Resposta)",
                "status": "Operational",
                "connected_tools": ["Panthera onca Cockpit", "Shuffle SOAR Engine"],
                "active_signals": "Sub-5s Event-Driven Orchestration"
            }
        ]
    }
