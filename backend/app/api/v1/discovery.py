"""Universal Cloud Hyperscaler & Infrastructure Discovery API."""

from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.platform_pillars import CTEMAsset
from app.services.infra_discovery_service import get_discovery_catalog, run_component_discovery

router = APIRouter(prefix="/discovery", tags=["Universal Cloud & Infrastructure Discovery"])


class DiscoveryRunRequest(BaseModel):
    provider_key: str = Field(..., min_length=1, max_length=60)
    endpoint_url: str = Field(..., min_length=8, max_length=300)
    region_or_scope: str = Field(default="default", max_length=80)
    environment: str = Field(default="Production", max_length=40)
    auth_method: str = Field(default="IAM Role / OIDC", max_length=80)
    component_scope: str = Field(default="All", max_length=40)
    custom_name: Optional[str] = Field(default=None, max_length=120)
    secret_hint: Optional[str] = Field(default=None, max_length=200)


@router.get("/catalog")
def list_discovery_catalog():
    return get_discovery_catalog()


@router.post("/run")
def execute_initial_discovery(
    payload: DiscoveryRunRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:write")),
):
    actor = current_user.get("username") or current_user.get("sub", "operator")
    role = current_user.get("role", "admin")
    return run_component_discovery(
        db=db,
        provider_key=payload.provider_key,
        endpoint_url=payload.endpoint_url,
        region_or_scope=payload.region_or_scope,
        environment=payload.environment,
        auth_method=payload.auth_method,
        component_scope=payload.component_scope,
        secret_hint=payload.secret_hint,
        custom_name=payload.custom_name,
        actor=actor,
        actor_role=role,
    )


@router.get("/inventory")
def list_discovered_inventory(
    environment: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    q = db.query(CTEMAsset)
    if environment:
        q = q.filter(CTEMAsset.environment.ilike(f"%{environment}%"))
    items = q.order_by(CTEMAsset.id.desc()).limit(limit).all()
    return {
        "total": len(items),
        "items": [
            {
                "asset_code": a.asset_code,
                "name": a.name,
                "asset_type": a.asset_type,
                "environment": a.environment,
                "exposure_surface": a.exposure_surface,
                "ctem_stage": a.ctem_stage,
                "risk_score": a.risk_score,
                "owner": a.owner,
                "source_tool": a.source_tool,
            }
            for a in items
        ],
    }
