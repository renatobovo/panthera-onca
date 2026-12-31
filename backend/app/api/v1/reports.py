"""Unified reports & exports API router."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.v1.dashboard import export_executive_report
from app.core.database import get_db
from app.core.rbac import get_current_user_token
from app.services.export_service import (
    CSV_INGEST_TEMPLATES,
    REPORT_CATALOG,
    build_report_response,
    fetch_dataset,
    to_csv_response,
)

router = APIRouter(prefix="/reports", tags=["Reports & Unified Exports"])


def _user_has_perm(current_user: dict, required_perm: Optional[str]) -> bool:
    if not required_perm:
        return True
    perms = current_user.get("permissions", [])
    return "*" in perms or required_perm in perms


@router.get("/catalog")
def list_report_catalog(current_user: dict = Depends(get_current_user_token)):
    items = [
        {**entry, "allowed": _user_has_perm(current_user, entry.get("permission"))}
        for entry in REPORT_CATALOG
    ]
    return {"total": len(items), "reports": items}


@router.get("/export/{report_key}")
def export_any_report(
    report_key: str,
    format: str = Query("csv", pattern="^(csv|json|html|markdown|md)$"),
    framework: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    resource_type: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user_token),
):
    entry = next((r for r in REPORT_CATALOG if r["key"] == report_key), None)
    if not entry:
        raise HTTPException(status_code=404, detail=f"Report '{report_key}' not found.")

    perm = entry.get("permission")
    if perm and not _user_has_perm(current_user, perm):
        raise HTTPException(status_code=403, detail=f"Missing required permission: {perm}")

    if report_key == "executive":
        norm_fmt = "markdown" if format == "md" else format
        return export_executive_report(format=norm_fmt, db=db)

    title, subtitle, columns, rows, kpis = fetch_dataset(
        db=db,
        report_key=report_key,
        framework=framework,
        search=search,
        resource_type=resource_type,
    )
    return build_report_response(
        fmt=format,
        base_name=f"panthera_{report_key}",
        title=title,
        subtitle=subtitle,
        columns=columns,
        rows=rows,
        kpis=kpis,
        json_meta={"framework": framework, "search": search, "resource_type": resource_type},
    )


@router.get("/csv-template/{source_type}")
def download_csv_ingest_template(source_type: str):
    tpl = CSV_INGEST_TEMPLATES.get(source_type)
    if not tpl:
        raise HTTPException(
            status_code=404,
            detail=f"Template '{source_type}' not found. Available: {sorted(CSV_INGEST_TEMPLATES.keys())}",
        )
    cols, sample_rows = tpl
    return to_csv_response(f"panthera_template_{source_type}.csv", cols, sample_rows)
