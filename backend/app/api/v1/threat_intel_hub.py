"""Threat Intelligence Harvesting & Sharing API (STIX 2.1, MISP, CSV, TAXII 2.1)."""

import csv
import io
import json
import urllib.request
from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.core.validators import sanitize_csv_cell, validate_http_url
from app.models.defensive import ThreatIntelIndicator
from app.services.sod_service import append_chained_audit_log
from app.services.threat_intel_hub_service import (
    build_misp_event,
    build_stix21_bundle,
    compute_bundle_sha256,
    get_hub_summary,
    harvest_discoveries_to_threat_intel,
)

router = APIRouter(prefix="/threat-intel-hub", tags=["Threat Intelligence Sharing Hub (STIX 2.1 / MISP / TAXII 2.1)"])


class HarvestRequest(BaseModel):
    dry_run: bool = False
    include_internal_ips: bool = False
    tlp: str = Field(default="TLP:AMBER", max_length=24)
    min_confidence: float = Field(default=65.0, ge=0.0, le=100.0)


class PublishBundleRequest(BaseModel):
    format: str = Field(default="stix21", pattern="^(stix21|misp)$")
    tlp: str = Field(default="TLP:AMBER", max_length=24)
    min_confidence: float = Field(default=70.0, ge=0.0, le=100.0)
    target_webhook_url: Optional[str] = Field(default=None, max_length=300)
    auth_bearer_token: Optional[str] = Field(default=None, max_length=300)


@router.get("/summary")
def threat_intel_hub_summary(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:read")),
):
    return get_hub_summary(db)


@router.post("/harvest")
def harvest_internal_discoveries(
    payload: HarvestRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:write")),
):
    return harvest_discoveries_to_threat_intel(
        db=db,
        actor=current_user.get("username") or current_user.get("sub", "soc"),
        actor_role=current_user.get("role", "blue_team_soc"),
        dry_run=payload.dry_run,
        include_internal_ips=payload.include_internal_ips,
        tlp=payload.tlp,
        min_confidence=payload.min_confidence,
    )


@router.get("/export/stix21")
def export_stix21_feed(
    tlp: str = Query(default="TLP:AMBER"),
    ioc_type: Optional[str] = Query(default=None),
    min_confidence: float = Query(default=0.0, ge=0.0, le=100.0),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:read")),
):
    bundle = build_stix21_bundle(db, tlp=tlp, ioc_type=ioc_type, min_confidence=min_confidence)
    sha = compute_bundle_sha256(bundle)
    return Response(
        content=json.dumps(bundle, ensure_ascii=False, indent=2),
        media_type="application/stix+json;version=2.1",
        headers={
            "Content-Disposition": 'attachment; filename="panthera-threat-intel-stix21.json"',
            "X-Panthera-Bundle-SHA256": sha,
        },
    )


@router.get("/export/misp")
def export_misp_feed(
    tlp: str = Query(default="TLP:AMBER"),
    ioc_type: Optional[str] = Query(default=None),
    min_confidence: float = Query(default=0.0, ge=0.0, le=100.0),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:read")),
):
    event = build_misp_event(db, tlp=tlp, ioc_type=ioc_type, min_confidence=min_confidence)
    sha = compute_bundle_sha256(event)
    return Response(
        content=json.dumps(event, ensure_ascii=False, indent=2),
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="panthera-threat-intel-misp.json"',
            "X-Panthera-Bundle-SHA256": sha,
        },
    )


@router.get("/export/csv")
def export_iocs_csv(
    ioc_type: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:read")),
):
    q = db.query(ThreatIntelIndicator)
    if ioc_type:
        q = q.filter(ThreatIntelIndicator.ioc_type == ioc_type)
    rows = q.order_by(ThreatIntelIndicator.confidence_score.desc()).all()
    buf = io.StringIO()
    buf.write("\ufeff")
    w = csv.writer(buf)
    w.writerow(["ioc_type", "value", "threat_actor", "confidence_score", "source_feed", "tags", "is_blocked"])
    for r in rows:
        w.writerow([
            sanitize_csv_cell(r.ioc_type),
            sanitize_csv_cell(r.value),
            sanitize_csv_cell(r.threat_actor),
            sanitize_csv_cell(r.confidence_score),
            sanitize_csv_cell(r.source_feed),
            sanitize_csv_cell(r.tags),
            sanitize_csv_cell(r.is_blocked),
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="panthera-threat-intel-iocs.csv"'},
    )


@router.get("/taxii2/collections/")
def taxii2_collections(current_user: dict = Depends(require_permission("defensive:read"))):
    return JSONResponse(
        media_type="application/taxii+json;version=2.1",
        content={
            "collections": [
                {
                    "id": "panthera-global",
                    "title": "Panthera onca Global Discovered Indicators",
                    "description": "Deduplicated STIX 2.1 feed generated from internal SOC, ITDR, CTEM, Red Team & SBOM discoveries.",
                    "can_read": True,
                    "can_write": False,
                    "media_types": ["application/stix+json;version=2.1"],
                }
            ]
        },
    )


@router.get("/taxii2/collections/panthera-global/objects/")
def taxii2_collection_objects(
    tlp: str = Query(default="TLP:AMBER"),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:read")),
):
    bundle = build_stix21_bundle(db, tlp=tlp)
    return JSONResponse(
        media_type="application/taxii+json;version=2.1",
        content={"more": False, "objects": bundle["objects"]},
    )


@router.post("/publish")
def publish_threat_intel_bundle(
    payload: PublishBundleRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:write")),
):
    package = (
        build_stix21_bundle(db, tlp=payload.tlp, min_confidence=payload.min_confidence)
        if payload.format == "stix21"
        else build_misp_event(db, tlp=payload.tlp, min_confidence=payload.min_confidence)
    )
    sha256 = compute_bundle_sha256(package)
    items_count = len(package.get("objects", [])) if payload.format == "stix21" else len(package["Event"]["Attribute"])
    dispatch_status = "packaged_local"
    dispatch_note = "Pacote gerado e assinado por SHA-256 localmente (pronto para OpenCTI/MISP/TAXII)."

    if payload.target_webhook_url:
        # Strict SSRF guard blocks metadata, loopback, and RFC1918 targets
        validate_http_url(payload.target_webhook_url, "target_webhook_url", allow_private=False)
        headers = {"Content-Type": "application/json", "X-Panthera-Bundle-SHA256": sha256}
        if payload.auth_bearer_token:
            headers["Authorization"] = f"Bearer {payload.auth_bearer_token}"
        req = urllib.request.Request(  # noqa: S310
            payload.target_webhook_url,
            data=json.dumps(package, ensure_ascii=False).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            # URL already validated by validate_http_url(..., allow_private=False) above
            with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310  # nosec B310
                dispatch_status = f"dispatched_http_{resp.status}"
                dispatch_note = f"Feed enviado para o banco externo (HTTP {resp.status})."
        except Exception as exc:
            dispatch_status = "dispatch_failed"
            dispatch_note = f"Falha ao enviar para webhook externo: {exc}"

    append_chained_audit_log(
        db,
        current_user.get("username") or current_user.get("sub", "soc"),
        current_user.get("role", "blue_team_soc"),
        "THREAT_INTEL_PUBLISH",
        "THREAT_INTEL",
        sha256[:24],
        f"format={payload.format} tlp={payload.tlp} items={items_count} status={dispatch_status}",
    )
    db.commit()
    return {
        "format": payload.format,
        "tlp": payload.tlp,
        "items_count": items_count,
        "bundle_sha256": sha256,
        "dispatch_status": dispatch_status,
        "note": dispatch_note,
    }
