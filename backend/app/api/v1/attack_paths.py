"""Continuous Attack Path & Blast Radius API (v2027.36)."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.services.approval_service import create_approval_request, serialize_approval
from app.services.attack_path_service import analyze_attack_paths

router = APIRouter(prefix="/attack-paths", tags=["Attack Paths & Blast Radius"])


class ChokeRemediateRequest(BaseModel):
    label: str = Field(..., min_length=3, max_length=220)
    target: str = Field(..., min_length=2, max_length=200)
    recommendation: str = Field(..., min_length=3, max_length=500)
    risk_tier: str = Field(default="High", pattern="^(Medium|High|Critical)$")


@router.get("/analyze")
def get_attack_paths(
    min_score: float = Query(default=0.0, ge=0.0, le=100.0),
    severity: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:read")),
):
    return analyze_attack_paths(db, min_score=min_score, severity=severity, asset_query=q)


@router.post("/choke-points/{choke_id}/remediate")
def request_choke_point_remediation(
    choke_id: str,
    body: ChokeRemediateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:read")),
):
    """Queue a Dual-Control (4-Eyes) remediation request for a critical choke point."""
    try:
        req = create_approval_request(
            db=db,
            action_type="apply_choke_patch",
            title=f"[{choke_id}] {body.label}",
            target_resource=body.target,
            justification=body.recommendation,
            requested_by=current_user.get("username", "operator"),
            requested_role=current_user.get("role", "red_team_offensive"),
            risk_tier=body.risk_tier,
        )
        return {
            "status": "queued_for_dual_control",
            "approval_request": serialize_approval(req),
            "message": f"Choke point {choke_id} enviado para Fila 4-Olhos ({req.request_code}).",
        }
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
