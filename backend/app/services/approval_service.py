"""Dual-Control / 4-Eyes Approval Service with Anti-Self-Approval & SHA-256 Audit Chain."""

import datetime
import uuid
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models.approvals import ApprovalRequest
from app.services.sod_service import append_chained_audit_log

SEED_APPROVALS: List[Dict[str, Any]] = [
    {
        "request_code": "APR-2027-001",
        "action_type": "isolate_tier0_host",
        "title": "Isolar host Tier-0 sob investigação (APP-JAVA-TOMCAT-PAY-03)",
        "target_resource": "APP-JAVA-TOMCAT-PAY-03",
        "risk_tier": "Critical",
        "justification": "Mitigação temporária de CVE-2025-24813 (CISA KEV) enquanto patch fora da janela é aplicado.",
        "requested_by": "blue_team_lead",
        "requested_role": "blue_team_soc",
        "status": "pending",
    },
    {
        "request_code": "APR-2027-002",
        "action_type": "publish_tlp_amber_ioc",
        "title": "Publicar pacote STIX 2.1 (TLP:AMBER) para ISAC setorial",
        "target_resource": "TAXII-Global-Collection / TLP:AMBER",
        "risk_tier": "High",
        "justification": "Compartilhar indicadores de campanha AiTM/OAuth com pares do setor financeiro.",
        "requested_by": "red_team_lead",
        "requested_role": "red_team_offensive",
        "status": "pending",
    },
    {
        "request_code": "APR-2027-003",
        "action_type": "revoke_admin_token",
        "title": "Revogar privilégios excessivos em conta de serviço SVC_SQL_REPORT",
        "target_resource": "AD-DC-CORP-01 / SVC_SQL_REPORT",
        "risk_tier": "High",
        "justification": "Achado PT-2027-004 (Kerberoasting RC4) — migração para gMSA aprovada pelo time de AD.",
        "requested_by": "sec_architect",
        "requested_role": "security_architect",
        "status": "approved",
        "approved_by": "ciso_lead",
        "approved_role": "ciso_grc",
        "decision_notes": "Aprovado com janela de manutenção e rollback documentado.",
        "decided_at": datetime.datetime.utcnow(),
    },
    {
        "request_code": "APR-2027-004",
        "action_type": "rotate_vault_key",
        "title": "Rotação programada de segredos BYOK / HMAC Webhook",
        "target_resource": "Panthera Fernet Vault (ITSM + AI BYOK)",
        "risk_tier": "Medium",
        "justification": "Conformidade trimestral ISO/IEC 27001 A.8.24 e BACEN CMN 4.893.",
        "requested_by": "ciso_lead",
        "requested_role": "ciso_grc",
        "status": "executed",
        "approved_by": "admin",
        "approved_role": "admin",
        "decision_notes": "Validação dual-control concluída.",
        "execution_result": "Checklist de rotação registrado e auditado via SHA-256 (execução de chave real requer KMS/env).",
        "decided_at": datetime.datetime.utcnow(),
        "executed_at": datetime.datetime.utcnow(),
    },
]


def seed_approval_requests(db: Session) -> None:
    created = False
    for row in SEED_APPROVALS:
        if not db.query(ApprovalRequest).filter(ApprovalRequest.request_code == row["request_code"]).first():
            db.add(ApprovalRequest(**row))
            created = True
    if created:
        db.commit()


def serialize_approval(r: ApprovalRequest) -> Dict[str, Any]:
    return {
        "request_code": r.request_code,
        "action_type": r.action_type,
        "title": r.title,
        "target_resource": r.target_resource,
        "risk_tier": r.risk_tier,
        "justification": r.justification,
        "requested_by": r.requested_by,
        "requested_role": r.requested_role,
        "required_approvers": r.required_approvers,
        "status": r.status,
        "approved_by": r.approved_by,
        "approved_role": r.approved_role,
        "decision_notes": r.decision_notes,
        "execution_result": r.execution_result,
        "decided_at": r.decided_at.isoformat() if r.decided_at else None,
        "executed_at": r.executed_at.isoformat() if r.executed_at else None,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


def create_approval_request(
    db: Session,
    action_type: str,
    title: str,
    target_resource: str,
    justification: str,
    requested_by: str,
    requested_role: str,
    risk_tier: str = "High",
) -> ApprovalRequest:
    code = f"APR-{datetime.datetime.utcnow().strftime('%Y%m')}-{uuid.uuid4().hex[:5].upper()}"
    req = ApprovalRequest(
        request_code=code,
        action_type=action_type,
        title=title,
        target_resource=target_resource,
        risk_tier=risk_tier,
        justification=justification,
        requested_by=requested_by,
        requested_role=requested_role,
        status="pending",
    )
    db.add(req)
    db.commit()
    db.refresh(req)
    append_chained_audit_log(
        db=db,
        actor_username=requested_by,
        actor_role=requested_role,
        action="APPROVAL_REQUEST_CREATED",
        resource_type="DUAL_CONTROL",
        resource_id=code,
        details=f"[{risk_tier}] {action_type} on {target_resource}: {title}",
    )
    return req


def decide_approval_request(
    db: Session,
    request_code: str,
    decision: str,  # approve | reject
    approver_username: str,
    approver_role: str,
    notes: str = "",
) -> ApprovalRequest:
    req = db.query(ApprovalRequest).filter(ApprovalRequest.request_code == request_code).first()
    if not req:
        raise ValueError("Approval request not found.")
    if req.status != "pending":
        raise RuntimeError(f"Request {request_code} is already '{req.status}'.")
    # Strict 4-Eyes Maker-Checker enforcement: requester CANNOT approve/reject own critical request!
    if approver_username.strip().lower() == (req.requested_by or "").strip().lower():
        raise PermissionError(
            f"Violação de Segregação de Funções (4-Olhos): '{approver_username}' não pode aprovar a própria solicitação ({request_code})."
        )
    req.status = "approved" if decision == "approve" else "rejected"
    req.approved_by = approver_username
    req.approved_role = approver_role
    req.decision_notes = notes or ("Aprovado via controle dual (4-olhos)." if decision == "approve" else "Rejeitado via revisão 4-olhos.")
    req.decided_at = datetime.datetime.utcnow()
    db.commit()
    db.refresh(req)
    append_chained_audit_log(
        db=db,
        actor_username=approver_username,
        actor_role=approver_role,
        action=f"APPROVAL_{req.status.upper()}",
        resource_type="DUAL_CONTROL",
        resource_id=request_code,
        details=f"Maker={req.requested_by} | Checker={approver_username} ({approver_role}) | {req.decision_notes}",
    )
    return req


def execute_approval_request(
    db: Session,
    request_code: str,
    executor_username: str,
    executor_role: str,
) -> ApprovalRequest:
    req = db.query(ApprovalRequest).filter(ApprovalRequest.request_code == request_code).first()
    if not req:
        raise ValueError("Approval request not found.")
    if req.status != "approved":
        raise PermissionError(f"Apenas solicitações aprovadas podem ser executadas (status atual: '{req.status}').")
    req.status = "executed"
    req.executed_at = datetime.datetime.utcnow()
    req.execution_result = (
        f"Ação '{req.action_type}' em '{req.target_resource}' executada por {executor_username} "
        f"(maker={req.requested_by}, checker={req.approved_by}) com trilha imutável SHA-256."
    )
    db.commit()
    db.refresh(req)
    append_chained_audit_log(
        db=db,
        actor_username=executor_username,
        actor_role=executor_role,
        action="APPROVAL_EXECUTED",
        resource_type="DUAL_CONTROL",
        resource_id=request_code,
        details=req.execution_result,
    )
    return req
