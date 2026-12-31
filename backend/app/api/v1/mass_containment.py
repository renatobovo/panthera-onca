"""War-Room Mass-Attack Containment & Multi-Channel Owner Alerting API (v2027.39)."""

from typing import List, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.services.mass_containment_service import (
    dispatch_owner_alert,
    execute_mass_containment,
    get_war_room_status,
    restore_from_lockdown,
)

router = APIRouter(prefix="/war-room", tags=["War-Room Mass Containment & Owner Alerting"])


class MassContainPayload(BaseModel):
    actions: Optional[List[str]] = None
    dry_run: bool = True
    reason: str = Field(default="Contenção coordenada de ataque em massa", max_length=400)


class OwnerAlertPayload(BaseModel):
    subject: str = Field(..., min_length=3, max_length=240)
    body: str = Field(..., min_length=5, max_length=2000)
    severity: str = Field(default="Critical", pattern="^(Info|Low|Medium|High|Critical)$")
    asset_uids: Optional[List[str]] = None
    hub_code: Optional[str] = None


@router.get("/status")
def war_room_status(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    return get_war_room_status(db)


@router.post("/contain")
def run_mass_containment(
    body: MassContainPayload,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    return execute_mass_containment(
        db=db,
        actions=body.actions,
        dry_run=body.dry_run,
        reason=body.reason,
        actor=current_user.get("username", "ciso_lead"),
        role=current_user.get("role", "ciso_grc"),
    )


@router.post("/restore")
def restore_war_room_lockdown(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    return restore_from_lockdown(
        db=db,
        actor=current_user.get("username", "ciso_lead"),
        role=current_user.get("role", "ciso_grc"),
    )


@router.post("/alert-owners")
def send_owner_alert(
    body: OwnerAlertPayload,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    return dispatch_owner_alert(
        db=db,
        subject=body.subject,
        body=body.body,
        severity=body.severity,
        asset_uids=body.asset_uids,
        hub_code=body.hub_code,
        actor=current_user.get("username", "war_room"),
        role=current_user.get("role", "ciso_grc"),
    )
