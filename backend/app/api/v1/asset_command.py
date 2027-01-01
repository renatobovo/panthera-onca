"""Command & Vision — Unified Asset Reconciliation, Service Discovery, Tester Agent & Hardening API (v2027.37)."""

import csv
import io
import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.core.validators import sanitize_csv_cell
from app.models.asset_inventory import AssetTestRun, ReconciledAsset
from app.services.asset_reconciliation_service import (
    apply_asset_improvement,
    apply_batch_improvements,
    build_global_asset_map,
    build_hardening_guide,
    discover_services_for_asset,
    reconcile_all_assets,
    resolve_map_hub,
    run_asset_tester_agent,
    serialize_asset,
    serialize_test_run,
)
from app.services.sod_service import append_chained_audit_log

router = APIRouter(prefix="/asset-command", tags=["Asset Command & Vision (Reconciliation & Hardening)"])


class AssetRefinePayload(BaseModel):
    name: Optional[str] = Field(default=None, max_length=220)
    provider: Optional[str] = Field(default=None, max_length=40)
    environment: Optional[str] = Field(default=None, max_length=40)
    asset_category: Optional[str] = Field(default=None, max_length=40)
    region: Optional[str] = Field(default=None, max_length=80)
    owner: Optional[str] = Field(default=None, max_length=120)
    business_unit: Optional[str] = Field(default=None, max_length=120)
    data_classification: Optional[str] = Field(default=None, pattern="^(Public|Internal|CUI|Restricted)$")
    criticality: Optional[str] = Field(default=None, pattern="^(Tier-0|Tier-1|Tier-2|Tier-3)$")
    exposure_surface: Optional[str] = Field(default=None, max_length=40)
    reconciliation_status: Optional[str] = Field(default="refined", pattern="^(reconciled|needs_review|refined|verified)$")
    tags_csv: Optional[str] = Field(default=None, max_length=300)
    notes: Optional[str] = Field(default=None, max_length=2000)


@router.get("/assets")
def list_reconciled_assets(
    q: Optional[str] = Query(default=None),
    provider: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    security_status: Optional[str] = Query(default=None),
    criticality: Optional[str] = Query(default=None),
    hub_code: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    rows = db.query(ReconciledAsset).all()
    if not rows:
        reconcile_all_assets(db, actor="auto_boot", role="system")
        rows = db.query(ReconciledAsset).all()

    all_rows = rows
    filtered = []
    for a in rows:
        if provider and a.provider != provider:
            continue
        if category and a.asset_category != category:
            continue
        if security_status and a.security_status != security_status:
            continue
        if criticality and a.criticality != criticality:
            continue
        if hub_code and resolve_map_hub(a.region, a.provider, a.asset_category) != hub_code:
            continue
        if q:
            needle = q.lower()
            hay = f"{a.asset_uid} {a.name} {a.provider} {a.region} {a.owner} {a.asset_category} {a.discovered_services_json} {a.tags_csv}".lower()
            if needle not in hay:
                continue
        filtered.append(a)

    filtered.sort(key=lambda x: (x.open_cves_count, x.risk_score, -(x.hardening_score or 0)), reverse=True)
    cloud_set = {"aws", "azure", "gcp", "oci", "ibm_cloud", "alibaba", "kubernetes", "saas"}
    avg_hard = round(sum(float(a.hardening_score or 0) for a in all_rows) / len(all_rows), 1) if all_rows else 0.0
    providers_count = {}
    for a in all_rows:
        providers_count[a.provider] = providers_count.get(a.provider, 0) + 1

    return {
        "summary": {
            "total_assets": len(all_rows),
            "filtered_count": len(filtered),
            "cloud_hyperscaler_assets": sum(1 for a in all_rows if a.provider in cloud_set),
            "onprem_edge_ot_assets": sum(1 for a in all_rows if a.provider not in cloud_set),
            "critical_or_exposed": sum(1 for a in all_rows if a.security_status in ("Critical", "Exposed")),
            "needs_review": sum(1 for a in all_rows if a.reconciliation_status == "needs_review"),
            "tested_by_agent": sum(1 for a in all_rows if a.last_tested_at is not None),
            "avg_hardening_score": avg_hard,
            "by_provider": providers_count,
        },
        "assets": [serialize_asset(a) for a in filtered],
    }


@router.post("/reconcile")
def trigger_reconciliation(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return reconcile_all_assets(
        db,
        actor=current_user.get("username", "operator"),
        role=current_user.get("role", "security_architect"),
    )


@router.get("/assets/{asset_uid}")
def get_asset_dossier(
    asset_uid: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    asset = db.query(ReconciledAsset).filter(ReconciledAsset.asset_uid == asset_uid).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")
    latest_run = (
        db.query(AssetTestRun)
        .filter(AssetTestRun.asset_uid == asset_uid)
        .order_by(AssetTestRun.id.desc())
        .first()
    )
    return {
        "asset": serialize_asset(asset),
        "hardening_guide": build_hardening_guide(db, asset),
        "latest_test_run": serialize_test_run(latest_run) if latest_run else None,
    }


@router.patch("/assets/{asset_uid}")
def refine_asset(
    asset_uid: str,
    body: AssetRefinePayload,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    asset = db.query(ReconciledAsset).filter(ReconciledAsset.asset_uid == asset_uid).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")
    updates = body.model_dump(exclude_unset=True)
    for field, value in updates.items():
        if value is not None:
            setattr(asset, field, value)
    if "reconciliation_status" not in updates:
        asset.reconciliation_status = "refined"
    db.commit()
    db.refresh(asset)
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username", "operator"),
        actor_role=current_user.get("role", "security_architect"),
        action="ASSET_REFINED",
        resource_type="ASSET_INVENTORY",
        resource_id=asset.asset_uid,
        details=f"Refined owner={asset.owner}, provider={asset.provider}, criticality={asset.criticality}, class={asset.data_classification}",
    )
    return {"asset": serialize_asset(asset), "hardening_guide": build_hardening_guide(db, asset)}


@router.post("/assets/{asset_uid}/discover-services")
def discover_asset_services(
    asset_uid: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    asset = db.query(ReconciledAsset).filter(ReconciledAsset.asset_uid == asset_uid).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")
    svcs = discover_services_for_asset(asset.provider, asset.asset_category, f"{asset.asset_uid} {asset.name} {asset.notes}")
    asset.discovered_services_json = json.dumps(svcs, ensure_ascii=False)
    db.commit()
    return {"asset_uid": asset.asset_uid, "services_count": len(svcs), "discovered_services": svcs}


@router.post("/assets/{asset_uid}/agent-test")
def execute_single_asset_test(
    asset_uid: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    try:
        return run_asset_tester_agent(
            db,
            asset_uid=asset_uid,
            actor=current_user.get("username", "AGT-ASSET-TEST-01"),
            role=current_user.get("role", "security_architect"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/agent-test-all")
def execute_all_assets_test(
    provider: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    q = db.query(ReconciledAsset)
    if provider:
        q = q.filter(ReconciledAsset.provider == provider)
    assets = q.all()
    if not assets:
        reconcile_all_assets(db, actor="auto_boot", role="system")
        assets = q.all()
    results = []
    for a in assets:
        results.append(run_asset_tester_agent(
            db,
            asset_uid=a.asset_uid,
            actor=current_user.get("username", "AGT-ASSET-TEST-01"),
            role=current_user.get("role", "security_architect"),
        ))
    avg_after = round(sum(r["score_after"] for r in results) / len(results), 1) if results else 0.0
    return {
        "tested_count": len(results),
        "avg_hardening_after": avg_after,
        "total_fails": sum(r["fail_count"] for r in results),
        "runs": results,
    }


class ApplyImprovementPayload(BaseModel):
    mode: str = Field(default="proactive_hardening", pattern="^(proactive_hardening|active_verify|reactive_contain)$")
    action_title: str = Field(default="", max_length=220)


class BatchImprovementPayload(BaseModel):
    hub_code: Optional[str] = Field(default=None, max_length=40)
    provider: Optional[str] = Field(default=None, max_length=40)
    category: Optional[str] = Field(default=None, max_length=40)
    mode: str = Field(default="proactive_hardening", pattern="^(proactive_hardening|active_verify|reactive_contain)$")


@router.get("/global-map")
def get_global_asset_map(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return build_global_asset_map(db)


@router.post("/assets/{asset_uid}/apply-improvement")
def apply_single_asset_improvement(
    asset_uid: str,
    body: ApplyImprovementPayload,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    try:
        return apply_asset_improvement(
            db,
            asset_uid=asset_uid,
            mode=body.mode,
            action_title=body.action_title,
            actor=current_user.get("username", "operator"),
            role=current_user.get("role", "security_architect"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/apply-batch-improvements")
def apply_batch_asset_improvements(
    body: BatchImprovementPayload,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return apply_batch_improvements(
        db,
        hub_code=body.hub_code,
        provider=body.provider,
        category=body.category,
        mode=body.mode,
        actor=current_user.get("username", "operator"),
        role=current_user.get("role", "security_architect"),
    )


@router.get("/export/csv")
def export_reconciled_assets_csv(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    rows = db.query(ReconciledAsset).order_by(ReconciledAsset.risk_score.desc()).all()
    buf = io.StringIO()
    buf.write("\ufeff")
    w = csv.writer(buf)
    w.writerow([
        "Asset UID", "Name", "Provider", "Category", "Region", "Environment", "Criticality",
        "Data Classification", "Exposure", "Owner", "Risk Score", "Hardening Score", "Status",
        "Reconciliation", "Open CVEs", "Open Incidents", "Open Findings", "Services", "Top Priority Action",
    ])
    for a in rows:
        guide = build_hardening_guide(db, a)
        top_act = f"[{guide[0]['priority']}] {guide[0]['action']}" if guide else ""
        try:
            svcs = ", ".join(s["name"] for s in json.loads(a.discovered_services_json or "[]"))
        except Exception:
            svcs = ""
        w.writerow([
            sanitize_csv_cell(a.asset_uid),
            sanitize_csv_cell(a.name),
            sanitize_csv_cell(a.provider),
            sanitize_csv_cell(a.asset_category),
            sanitize_csv_cell(a.region),
            sanitize_csv_cell(a.environment),
            sanitize_csv_cell(a.criticality),
            sanitize_csv_cell(a.data_classification),
            sanitize_csv_cell(a.exposure_surface),
            sanitize_csv_cell(a.owner),
            a.risk_score,
            a.hardening_score,
            sanitize_csv_cell(a.security_status),
            sanitize_csv_cell(a.reconciliation_status),
            a.open_cves_count,
            a.open_incidents_count,
            a.open_findings_count,
            sanitize_csv_cell(svcs),
            sanitize_csv_cell(top_act),
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="panthera-reconciled-assets-hardening.csv"'},
    )
