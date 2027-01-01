"""Dual-Control / 4-Eyes Maker-Checker Approval Queue API (v2027.36)."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.approvals import ApprovalRequest
from app.services.approval_service import (
    create_approval_request,
    decide_approval_request,
    execute_approval_request,
    serialize_approval,
)

router = APIRouter(prefix="/approvals", tags=["Dual-Control 4-Eyes Approvals"])


class CreateApprovalPayload(BaseModel):
    action_type: str = Field(..., min_length=3, max_length=60)
    title: str = Field(..., min_length=3, max_length=220)
    target_resource: str = Field(..., min_length=2, max_length=200)
    justification: str = Field(..., min_length=5, max_length=1000)
    risk_tier: str = Field(default="High", pattern="^(Medium|High|Critical)$")


class DecideApprovalPayload(BaseModel):
    decision: str = Field(..., pattern="^(approve|reject)$")
    notes: str = Field(default="", max_length=600)
    # Used strictly in demo mode when testing different reviewer identities from a single cockpit session
    reviewer_username: Optional[str] = Field(default=None, max_length=80)
    reviewer_role: Optional[str] = Field(default=None, max_length=60)


@router.get("/")
def list_approvals(
    status: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    q = db.query(ApprovalRequest)
    if status:
        q = q.filter(ApprovalRequest.status == status)
    rows = q.order_by(ApprovalRequest.id.desc()).all()
    all_rows = db.query(ApprovalRequest).all()
    return {
        "total": len(rows),
        "summary": {
            "pending": sum(1 for r in all_rows if r.status == "pending"),
            "approved": sum(1 for r in all_rows if r.status == "approved"),
            "executed": sum(1 for r in all_rows if r.status == "executed"),
            "rejected": sum(1 for r in all_rows if r.status == "rejected"),
        },
        "requests": [serialize_approval(r) for r in rows],
    }


@router.post("/")
def submit_approval(
    body: CreateApprovalPayload,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    req = create_approval_request(
        db=db,
        action_type=body.action_type,
        title=body.title,
        target_resource=body.target_resource,
        justification=body.justification,
        requested_by=current_user.get("username", "operator"),
        requested_role=current_user.get("role", "blue_team_soc"),
        risk_tier=body.risk_tier,
    )
    return serialize_approval(req)


@router.post("/{request_code}/decide")
def decide_approval(
    request_code: str,
    body: DecideApprovalPayload,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    # Strictly ignore reviewer override in production; allow only in demo mode for interactive SoD testing
    approver = current_user.get("username", "operator")
    role = current_user.get("role", "ciso_grc")
    if settings.demo_mode_enabled and body.reviewer_username:
        approver = body.reviewer_username.strip()
        if body.reviewer_role:
            role = body.reviewer_role.strip()
    try:
        req = decide_approval_request(
            db=db,
            request_code=request_code,
            decision=body.decision,
            approver_username=approver,
            approver_role=role,
            notes=body.notes,
        )
        return serialize_approval(req)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/{request_code}/execute")
def execute_approval(
    request_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    try:
        req = execute_approval_request(
            db=db,
            request_code=request_code,
            executor_username=current_user.get("username", "operator"),
            executor_role=current_user.get("role", "admin"),
        )
        return serialize_approval(req)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
