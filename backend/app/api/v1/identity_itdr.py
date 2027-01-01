"""Identity Fabric, OpenID CAEP/SSF 4-Stage Loop & ITDR 4-Vector Connector Hub API (v2027.55)."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.services.identity_fabric_itdr_service import (
    build_identity_itdr_overview,
    connect_itdr_tool,
    simulate_caep_ssf_loop,
)

router = APIRouter(prefix="/identity-itdr", tags=["Identity Fabric, CAEP/SSF & ITDR Hub"])


class CAEPLoopSimulateRequest(BaseModel):
    principal_id: str = Field(..., min_length=2, max_length=120)
    event_type: str = Field(
        default="session-revoked",
        pattern="^(session-revoked|credential-change|device-compliance-change|token-claims-change|assurance-level-change|risc-account-disabled)$",
    )
    source_tool: str = Field(default="EDR", min_length=2, max_length=40)
    reason: Optional[str] = Field(default=None, max_length=280)


@router.get("/overview")
def get_identity_itdr_overview(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return build_identity_itdr_overview(db)


@router.post("/caep/simulate-loop")
def post_simulate_caep_loop(
    payload: CAEPLoopSimulateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("csma:write")),
):
    try:
        return simulate_caep_ssf_loop(
            db,
            principal_id=payload.principal_id,
            event_type=payload.event_type,
            source_tool=payload.source_tool,
            reason=payload.reason,
            actor_username=current_user.get("sub", "csma_engine"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/connectors/{tool_key}/connect")
def post_connect_itdr_tool(
    tool_key: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:write")),
):
    try:
        return connect_itdr_tool(
            db,
            tool_key=tool_key,
            actor_username=current_user.get("sub", "csma_engine"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
