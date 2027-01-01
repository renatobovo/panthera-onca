"""Live Operational Process Flows API for every separated capability inside the Security Mesh (v2027.58)."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.services.mesh_flows_service import get_all_mesh_flows, get_mesh_flow_by_tab

router = APIRouter(prefix="/mesh-flows", tags=["CSMA Operational Process Flows"])


@router.get("/")
def list_all_mesh_flows(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return get_all_mesh_flows(db)


@router.get("/{tab_id}")
def get_single_mesh_flow(
    tab_id: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    try:
        return get_mesh_flow_by_tab(db, tab_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
