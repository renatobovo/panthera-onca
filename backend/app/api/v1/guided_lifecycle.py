"""Guided Institutional Security Lifecycle API (Auto-Ingest -> Identify -> Contain -> Remediate)."""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.services.guided_lifecycle_service import (
    build_guided_checklist,
    run_contain_and_remediate,
    smart_auto_ingest,
)

router = APIRouter(prefix="/guided", tags=["Guided Institutional Lifecycle (Ingest → Contain → Remediate)"])


class SmartIngestRequest(BaseModel):
    payload: Any
    source_vendor: str = Field(default="Guided Institutional Import", max_length=120)
    source_type: Optional[str] = Field(default="auto", max_length=40)
    data_classification: Optional[str] = Field(default=None, max_length=30)
    signature_bundle: Optional[Dict[str, Any]] = None
    auto_correlate: bool = True


class ContainRemediateRequest(BaseModel):
    dry_run: bool = False
    open_tickets: bool = True
    harvest_intel: bool = True
    tlp: str = Field(default="TLP:AMBER", max_length=24)


@router.get("/checklist")
def get_guided_checklist(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return build_guided_checklist(db)


@router.post("/auto-ingest", status_code=status.HTTP_201_CREATED)
def smart_auto_ingest_endpoint(
    request: SmartIngestRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("csma:write")),
):
    actor = current_user.get("username") or current_user.get("sub", "operator")
    try:
        return smart_auto_ingest(
            db=db,
            payload=request.payload,
            source_vendor=request.source_vendor,
            source_type=request.source_type,
            data_classification=request.data_classification,
            signature_bundle=request.signature_bundle,
            auto_correlate=request.auto_correlate,
            actor=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/contain-and-remediate")
def guided_contain_and_remediate_endpoint(
    request: ContainRemediateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:contain")),
):
    actor = current_user.get("username") or current_user.get("sub", "soc_operator")
    role = current_user.get("role", "blue_team_soc")
    return run_contain_and_remediate(
        db=db,
        dry_run=request.dry_run,
        actor=actor,
        actor_role=role,
        open_tickets=request.open_tickets,
        harvest_intel=request.harvest_intel,
        tlp=request.tlp,
    )
