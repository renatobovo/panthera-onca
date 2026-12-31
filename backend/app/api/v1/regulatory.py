"""Global Segregated Regulatory Baselines, Evolution Feed & CISO Operation Customizer API."""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.regulatory import OperationProfile, RegulatoryBaseline, RegulatorySyncRun
from app.services.regulatory_engine_service import (
    OPERATIONAL_TIERS,
    REGIONS,
    customize_operation,
    ingest_custom_regulatory_pack,
    seed_regulatory_baselines,
    serialize_baseline,
    serialize_profile,
    sync_curated_baselines,
)

router = APIRouter(prefix="/regulatory", tags=["Global Regulatory Engine & Operation Segregation"])


class CustomPackIngestRequest(BaseModel):
    source_label: str = Field(..., min_length=3, max_length=150)
    baselines: List[Dict[str, Any]] = Field(..., min_length=1)
    signature_bundle: Optional[Dict[str, Any]] = None


class CustomizeOperationRequest(BaseModel):
    operation_name: str = Field(..., min_length=3, max_length=180)
    description: str = Field(..., min_length=10, max_length=2500)
    regions: List[str] = Field(default_factory=list)
    sector_key: Optional[str] = Field(default=None, max_length=40)
    data_types: List[str] = Field(default_factory=list)
    exposure: str = Field(default="Internet-Facing", max_length=40)
    preferred_tier: Optional[str] = Field(default=None, pattern="^(standard|regulated_critical|sovereign_defense)$")
    apply_controls: bool = True


@router.get("/tiers")
def list_operational_tiers(current_user: dict = Depends(require_permission("dashboard:read"))):
    return {
        "tiers": list(OPERATIONAL_TIERS.values()),
        "regions": [{"code": k, "label": v} for k, v in REGIONS.items()],
    }


@router.get("/baselines")
def list_regulatory_baselines(
    region: Optional[str] = Query(default=None),
    sector: Optional[str] = Query(default=None),
    tier: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    seed_regulatory_baselines(db)
    query = db.query(RegulatoryBaseline)
    if region:
        query = query.filter(RegulatoryBaseline.region == region.upper())
    if tier:
        query = query.filter(RegulatoryBaseline.operational_tier == tier)
    rows = query.order_by(RegulatoryBaseline.region.asc(), RegulatoryBaseline.impact_level.asc(), RegulatoryBaseline.baseline_code.asc()).all()

    out = []
    for b in rows:
        if sector:
            secs = {s.strip() for s in (b.sectors_csv or "").split(",")}
            if "all" not in secs and sector not in secs:
                continue
        if q:
            needle = q.lower()
            hay = f"{b.baseline_code} {b.name} {b.authority} {b.delta_summary or ''} {b.privacy_scope or ''} {b.countries_csv or ''}".lower()
            if needle not in hay:
                continue
        out.append(serialize_baseline(b))
    return {"total": len(out), "baselines": out}


@router.get("/evolution")
def get_regulatory_evolution(
    region: Optional[str] = Query(default=None),
    sector: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    seed_regulatory_baselines(db)
    rows = db.query(RegulatoryBaseline).all()
    events: List[Dict[str, Any]] = []
    for b in rows:
        if region and b.region != region.upper():
            continue
        if sector:
            secs = {s.strip() for s in (b.sectors_csv or "").split(",")}
            if "all" not in secs and sector not in secs:
                continue
        sb = serialize_baseline(b)
        for h in sb["evolution_history"]:
            events.append({
                "date": h.get("date", ""),
                "baseline_code": sb["baseline_code"],
                "name": sb["name"],
                "region": sb["region"],
                "operational_tier": sb["operational_tier"],
                "version": h.get("version", ""),
                "note": h.get("note", ""),
                "incident_sla": sb["incident_sla"],
                "status": sb["status"],
                "impact_level": sb["impact_level"],
            })
    events.sort(key=lambda x: x["date"], reverse=True)
    sync_runs = db.query(RegulatorySyncRun).order_by(RegulatorySyncRun.synced_at.desc()).limit(10).all()
    return {
        "total_events": len(events),
        "timeline": events,
        "recent_syncs": [
            {
                "sync_id": s.sync_id,
                "sync_mode": s.sync_mode,
                "source_label": s.source_label,
                "baselines_checked": s.baselines_checked,
                "baselines_added": s.baselines_added,
                "baselines_updated": s.baselines_updated,
                "signature_status": s.signature_status,
                "summary": s.summary,
                "triggered_by": s.triggered_by,
                "synced_at": s.synced_at.isoformat() if s.synced_at else None,
            }
            for s in sync_runs
        ],
    }


@router.post("/sync")
def trigger_regulatory_sync(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write")),
):
    actor = current_user.get("username") or current_user.get("sub", "ciso")
    role = current_user.get("role", "ciso_grc")
    return sync_curated_baselines(db, actor=actor, actor_role=role)


@router.post("/feed/ingest", status_code=status.HTTP_201_CREATED)
def ingest_regulatory_feed_pack(
    payload: CustomPackIngestRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write")),
):
    actor = current_user.get("username") or current_user.get("sub", "ciso")
    role = current_user.get("role", "ciso_grc")
    try:
        return ingest_custom_regulatory_pack(
            db=db,
            source_label=payload.source_label,
            baselines=payload.baselines,
            signature_bundle=payload.signature_bundle,
            actor=actor,
            actor_role=role,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get("/profiles")
def list_operation_profiles(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    rows = db.query(OperationProfile).filter(OperationProfile.is_active == True).order_by(OperationProfile.created_at.desc()).all()  # noqa: E712
    return {"total": len(rows), "profiles": [serialize_profile(p) for p in rows]}


@router.post("/customize-operation", status_code=status.HTTP_201_CREATED)
def create_customized_operation(
    payload: CustomizeOperationRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write")),
):
    seed_regulatory_baselines(db)
    actor = current_user.get("username") or current_user.get("sub", "ciso")
    role = current_user.get("role", "ciso_grc")
    return customize_operation(
        db=db,
        operation_name=payload.operation_name,
        description=payload.description,
        regions=payload.regions,
        sector_key=payload.sector_key,
        data_types=payload.data_types,
        exposure=payload.exposure,
        preferred_tier=payload.preferred_tier,
        apply_controls=payload.apply_controls,
        actor=actor,
        actor_role=role,
    )


@router.delete("/profiles/{profile_code}")
def delete_operation_profile(
    profile_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write")),
):
    prof = db.query(OperationProfile).filter(OperationProfile.profile_code == profile_code).first()
    if not prof:
        raise HTTPException(status_code=404, detail="Perfil operacional não encontrado.")
    db.delete(prof)
    db.commit()
    return {"deleted": True, "profile_code": profile_code}
