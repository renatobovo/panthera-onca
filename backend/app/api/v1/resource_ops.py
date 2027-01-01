"""Role-Based Notifications, Remote Resource Connectors & Agent Recommendations API (v2027.41)."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.asset_inventory import ReconciledAsset
from app.services.resource_remediation_service import (
    REMOTE_ACTIONS,
    REMOTE_CONNECTORS,
    build_role_notifications,
    default_connector_for_provider,
    execute_remote_resource_action,
    recommend_agents_for_asset,
)

router = APIRouter(prefix="/resource-ops", tags=["Notifications, Remote Connectors & Agent Recommendations"])


class RemoteActionPayload(BaseModel):
    connector_key: str = Field(..., min_length=2, max_length=40)
    action_key: str = Field(..., min_length=2, max_length=40)
    dry_run: bool = True


@router.get("/notifications")
def get_role_notifications(
    role: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return build_role_notifications(db, role_filter=role)


@router.get("/connectors-catalog")
def get_remote_connectors_catalog(
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return {"connectors": REMOTE_CONNECTORS, "actions": REMOTE_ACTIONS}


@router.get("/assets/{asset_uid}/recommendations")
def get_asset_agent_recommendations(
    asset_uid: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    asset = db.query(ReconciledAsset).filter(ReconciledAsset.asset_uid == asset_uid).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")
    return {
        "asset_uid": asset.asset_uid,
        "provider": asset.provider,
        "default_connector": default_connector_for_provider(asset.provider),
        "available_connectors": REMOTE_CONNECTORS,
        "available_actions": REMOTE_ACTIONS,
        "recommended_agents": recommend_agents_for_asset(db, asset),
    }


@router.post("/assets/{asset_uid}/remote-action")
def run_remote_resource_action(
    asset_uid: str,
    body: RemoteActionPayload,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    try:
        return execute_remote_resource_action(
            db=db,
            asset_uid=asset_uid,
            connector_key=body.connector_key,
            action_key=body.action_key,
            dry_run=body.dry_run,
            actor=current_user.get("username", "operator"),
            role=current_user.get("role", "security_architect"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
