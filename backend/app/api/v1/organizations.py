"""Multi-Company Portfolio, Industry Specialization & Complete Operations Visibility API."""

import json
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.organizations import Organization
from app.services.sector_specialization_service import (
    ENTITY_CATEGORIES,
    SECTOR_PROFILES,
    apply_sector_specialization,
    build_adoption_plan,
    compute_full_operations_center,
    compute_portfolio_summary,
    serialize_org,
)
from app.services.sod_service import append_chained_audit_log

router = APIRouter(prefix="/organizations", tags=["Multi-Company Portfolio & Sector Specialization"])


class OrganizationCreateRequest(BaseModel):
    org_code: str = Field(..., min_length=3, max_length=40, pattern="^[A-Za-z0-9_-]+$")
    name: str = Field(..., min_length=2, max_length=200)
    entity_category: str = Field(default="corporate", pattern="^(corporate|government|nonprofit|university|school|defense_aerospace)$")
    sector_key: str = Field(default="technology", max_length=40)
    parent_group: str = Field(default="Portfólio Principal", max_length=120)
    country: str = Field(default="Brasil", max_length=60)
    environment_tier: str = Field(default="Production", max_length=30)
    dpo_contact: Optional[str] = Field(default=None, max_length=160)
    security_lead: Optional[str] = Field(default=None, max_length=160)
    endpoints_count: int = Field(default=250, ge=0, le=5000000)
    users_count: int = Field(default=500, ge=0, le=20000000)
    posture_score: float = Field(default=72.0, ge=0.0, le=100.0)
    compliance_score: float = Field(default=70.0, ge=0.0, le=100.0)
    active_incidents_count: int = Field(default=0, ge=0)
    open_critical_cves: int = Field(default=0, ge=0)
    risk_level: str = Field(default="Medium", pattern="^(Low|Medium|High|Critical)$")
    adoption_status: str = Field(default="Onboarding", pattern="^(Pilot|Onboarding|Operational|Mature)$")
    notes: Optional[str] = Field(default=None, max_length=1000)
    auto_apply_specialization: bool = True


class OrganizationUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=200)
    entity_category: Optional[str] = Field(default=None, pattern="^(corporate|government|nonprofit|university|school|defense_aerospace)$")
    sector_key: Optional[str] = Field(default=None, max_length=40)
    parent_group: Optional[str] = Field(default=None, max_length=120)
    country: Optional[str] = Field(default=None, max_length=60)
    environment_tier: Optional[str] = Field(default=None, max_length=30)
    dpo_contact: Optional[str] = Field(default=None, max_length=160)
    security_lead: Optional[str] = Field(default=None, max_length=160)
    endpoints_count: Optional[int] = Field(default=None, ge=0, le=5000000)
    users_count: Optional[int] = Field(default=None, ge=0, le=20000000)
    posture_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    compliance_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    active_incidents_count: Optional[int] = Field(default=None, ge=0)
    open_critical_cves: Optional[int] = Field(default=None, ge=0)
    risk_level: Optional[str] = Field(default=None, pattern="^(Low|Medium|High|Critical)$")
    adoption_status: Optional[str] = Field(default=None, pattern="^(Pilot|Onboarding|Operational|Mature)$")
    notes: Optional[str] = Field(default=None, max_length=1000)
    is_active: Optional[bool] = None


@router.get("/sectors")
def list_sector_profiles(current_user: dict = Depends(require_permission("dashboard:read"))):
    from app.services.isic_gics_taxonomy_service import SECTOR_TO_ISIC
    enriched = []
    for key, prof in SECTOR_PROFILES.items():
        meta = SECTOR_TO_ISIC.get(key, {"isic_codes": "J", "gics_sector": "Tecnologia da Informação"})
        enriched.append({**prof, "isic_codes": meta["isic_codes"], "gics_sector": meta["gics_sector"]})
    return {
        "categories": list(ENTITY_CATEGORIES.values()),
        "sectors": enriched,
        "total_categories": len(ENTITY_CATEGORIES),
        "total_sectors": len(enriched),
        "taxonomy_standard": "UN ISIC Rev. 4 + GICS (MSCI / S&P)",
    }


@router.get("/portfolio/summary")
def get_portfolio_summary(
    entity_category: Optional[str] = Query(default=None),
    sector_key: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return compute_portfolio_summary(db, entity_category=entity_category, sector_key=sector_key)


@router.get("/operations-center")
def get_operations_center(
    org_code: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    from app.core.cache import response_cache
    ckey = f"orgs:ops:{org_code or 'all'}"
    cached = response_cache.get(ckey)
    if cached is not None:
        return cached
    data = compute_full_operations_center(db, org_code=org_code)
    response_cache.set(ckey, data, ttl_seconds=5.0)
    return data


@router.get("/", response_model=List[dict])
def list_organizations(
    entity_category: Optional[str] = Query(default=None),
    sector_key: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    q = db.query(Organization).filter(Organization.is_active == True)  # noqa: E712
    if entity_category:
        q = q.filter(Organization.entity_category == entity_category)
    if sector_key:
        q = q.filter(Organization.sector_key == sector_key)
    rows = q.order_by(Organization.posture_score.desc(), Organization.name.asc()).all()
    if search:
        s = search.lower()
        rows = [r for r in rows if s in r.name.lower() or s in r.org_code.lower() or s in (r.parent_group or "").lower() or s in r.sector_key.lower()]
    return [serialize_org(o) for o in rows]


@router.get("/{org_code}")
def get_organization(
    org_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    org = db.query(Organization).filter(Organization.org_code == org_code).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organização não encontrada.")
    data = serialize_org(org)
    data["sector_profile"] = SECTOR_PROFILES.get(org.sector_key, SECTOR_PROFILES["technology"])
    data["adoption_plan"] = build_adoption_plan(org)
    return data


@router.post("/", status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: OrganizationCreateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write")),
):
    code = payload.org_code.upper()
    if payload.sector_key not in SECTOR_PROFILES:
        raise HTTPException(status_code=400, detail=f"Setor inválido: {payload.sector_key}")
    if db.query(Organization).filter(Organization.org_code == code).first():
        raise HTTPException(status_code=409, detail=f"Código de organização '{code}' já existe.")

    prof = SECTOR_PROFILES[payload.sector_key]
    org = Organization(
        org_code=code,
        name=payload.name.strip(),
        entity_category=payload.entity_category,
        sector_key=payload.sector_key,
        parent_group=payload.parent_group.strip(),
        country=payload.country.strip(),
        environment_tier=payload.environment_tier.strip(),
        dpo_contact=payload.dpo_contact,
        security_lead=payload.security_lead,
        endpoints_count=payload.endpoints_count,
        users_count=payload.users_count,
        posture_score=payload.posture_score,
        compliance_score=payload.compliance_score,
        active_incidents_count=payload.active_incidents_count,
        open_critical_cves=payload.open_critical_cves,
        risk_level=payload.risk_level,
        adoption_status=payload.adoption_status,
        primary_frameworks_json=json.dumps(prof["frameworks"], ensure_ascii=False),
        notes=payload.notes,
        is_active=True,
    )
    db.add(org)
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("sub", "system"),
        actor_role=current_user.get("role", "system"),
        action="CREATE_ORGANIZATION",
        resource_type="ORGANIZATION",
        resource_id=code,
        details=f"Created {payload.entity_category}/{payload.sector_key} organization: {payload.name}",
    )
    db.commit()
    db.refresh(org)

    spec_result = None
    if payload.auto_apply_specialization:
        spec_result = apply_sector_specialization(
            db, org, current_user.get("sub", "system"), current_user.get("role", "system")
        )
    return {
        "organization": serialize_org(org),
        "specialization": spec_result,
    }


@router.put("/{org_code}")
def update_organization(
    org_code: str,
    payload: OrganizationUpdateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write")),
):
    org = db.query(Organization).filter(Organization.org_code == org_code).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organização não encontrada.")
    updates = payload.model_dump(exclude_unset=True)
    if "sector_key" in updates and updates["sector_key"] not in SECTOR_PROFILES:
        raise HTTPException(status_code=400, detail=f"Setor inválido: {updates['sector_key']}")
    for k, v in updates.items():
        setattr(org, k, v)
    if "sector_key" in updates:
        org.primary_frameworks_json = json.dumps(SECTOR_PROFILES[updates["sector_key"]]["frameworks"], ensure_ascii=False)
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("sub", "system"),
        actor_role=current_user.get("role", "system"),
        action="UPDATE_ORGANIZATION",
        resource_type="ORGANIZATION",
        resource_id=org.org_code,
        details=f"Updated fields: {', '.join(sorted(updates.keys()))}",
    )
    db.commit()
    db.refresh(org)
    return serialize_org(org)


@router.delete("/{org_code}")
def delete_organization(
    org_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write")),
):
    org = db.query(Organization).filter(Organization.org_code == org_code).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organização não encontrada.")
    name = org.name
    db.delete(org)
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("sub", "system"),
        actor_role=current_user.get("role", "system"),
        action="DELETE_ORGANIZATION",
        resource_type="ORGANIZATION",
        resource_id=org_code,
        details=f"Removed organization {name} from multi-company portfolio.",
    )
    db.commit()
    return {"success": True, "deleted_org_code": org_code}


@router.post("/{org_code}/apply-specialization")
def trigger_sector_specialization(
    org_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write")),
):
    org = db.query(Organization).filter(Organization.org_code == org_code).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organização não encontrada.")
    return apply_sector_specialization(
        db, org, current_user.get("sub", "system"), current_user.get("role", "system")
    )


@router.get("/{org_code}/adoption-plan")
def get_organization_adoption_plan(
    org_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    org = db.query(Organization).filter(Organization.org_code == org_code).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organização não encontrada.")
    return build_adoption_plan(org)
