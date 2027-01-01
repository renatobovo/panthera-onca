"""Hybrid OCSF Data Plane API (Hot Real-Time Ingestion + Federated Zero-Copy Query)."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.services.hybrid_ocsf_service import (
    FEDERATED_SOURCES,
    classify_event_route,
    get_hybrid_overview,
    register_federated_source,
    run_hybrid_ocsf_query,
    simulate_hybrid_cost,
)

router = APIRouter(prefix="/hybrid-ocsf", tags=["Hybrid OCSF Data Plane (Hot + Federated Zero-Copy)"])


class HybridQueryRequest(BaseModel):
    q: str = Field(default="", max_length=120)
    ocsf_class: str = Field(default="", max_length=60)
    severity_min: int = Field(default=1, ge=1, le=6)
    mode: str = Field(default="hybrid", pattern="^(hybrid|hot_only|federated_only)$")


class CostSimulationRequest(BaseModel):
    daily_gb: float = Field(default=2095.0, ge=10.0, le=500000.0)
    hot_pct: float = Field(default=15.0, ge=5.0, le=100.0)


class RoutePreviewRequest(BaseModel):
    ocsf_class: str = Field(..., min_length=2, max_length=80)
    severity: str = Field(default="Medium", max_length=20)
    is_kev: bool = False


class FederatedSourceCreate(BaseModel):
    source_id: str = Field(..., min_length=4, max_length=60)
    name: str = Field(..., min_length=3, max_length=140)
    vendor: str = Field(default="Custom Data Lake", max_length=80)
    engine: str = Field(default="athena_trino", pattern="^(athena_trino|kql_adx|bigquery_sql|snowflake_sql|iceberg_sql)$")
    location: str = Field(..., min_length=5, max_length=300)
    ocsf_class: str = Field(default="API Activity (6003)", max_length=80)
    daily_gb: float = Field(default=100.0, ge=1.0, le=100000.0)
    retention_days: int = Field(default=180, ge=7, le=3650)
    air_gapped: bool = False


@router.get("/overview")
def hybrid_ocsf_overview(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return get_hybrid_overview(db)


@router.post("/query")
def hybrid_ocsf_query(
    payload: HybridQueryRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return run_hybrid_ocsf_query(
        db=db,
        q=payload.q,
        ocsf_class=payload.ocsf_class,
        severity_min=payload.severity_min,
        mode=payload.mode,
    )


@router.post("/cost-simulator")
def hybrid_ocsf_cost_simulator(
    payload: CostSimulationRequest,
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return simulate_hybrid_cost(daily_gb=payload.daily_gb, hot_pct=payload.hot_pct)


@router.post("/route-preview")
def hybrid_ocsf_route_preview(
    payload: RoutePreviewRequest,
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return classify_event_route(payload.ocsf_class, payload.severity, payload.is_kev)


@router.post("/sources", status_code=status.HTTP_201_CREATED)
def add_federated_source(
    payload: FederatedSourceCreate,
    current_user: dict = Depends(require_permission("connectors:write")),
):
    sid = payload.source_id.upper()
    if any(s["source_id"] == sid for s in FEDERATED_SOURCES):
        raise HTTPException(status_code=409, detail=f"Federated source '{sid}' already exists.")
    return register_federated_source(payload.model_dump())
