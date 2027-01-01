import csv
import io
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.core.validators import sanitize_csv_cell
from app.models.grc import GRCControl, GRCRisk
from app.models.users import AuditLog
from app.schemas.grc import (
    GRCControlCreate,
    GRCControlResponse,
    GRCControlUpdate,
    GRCRiskCreate,
    GRCRiskResponse,
    GRCRiskUpdate,
)

router = APIRouter(prefix="/grc", tags=["Governance, Risk & Compliance (GRC)"])


def _compute_risk_tier(score: float) -> str:
    if score >= 16:
        return "Critical"
    if score >= 10:
        return "High"
    if score >= 5:
        return "Medium"
    return "Low"


@router.get("/controls", response_model=List[GRCControlResponse])
def list_grc_controls(
    framework: Optional[str] = Query(None, description="Filter by framework: NIST CSF 2.0, ISO/IEC 27001, NIS2 / DORA"),
    status_filter: Optional[str] = Query(None, description="compliant, partial, non_compliant"),
    db: Session = Depends(get_db)
):
    query = db.query(GRCControl)
    if framework:
        query = query.filter(GRCControl.framework.ilike(f"%{framework}%"))
    if status_filter:
        query = query.filter(GRCControl.status == status_filter)
    return query.order_by(GRCControl.control_id.asc()).all()


@router.post("/controls", response_model=GRCControlResponse, status_code=status.HTTP_201_CREATED)
def create_grc_control(
    payload: GRCControlCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write"))
):
    existing = db.query(GRCControl).filter(GRCControl.control_id == payload.control_id).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Control {payload.control_id} already exists."
        )
    control = GRCControl(**payload.model_dump())
    db.add(control)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "analyst"),
        action="CREATE_GRC_CONTROL",
        resource_type="GRC_CONTROL",
        resource_id=payload.control_id,
        details=f"Created control [{payload.control_id}] in [{payload.framework}]."
    ))
    db.commit()
    db.refresh(control)
    return control


@router.get("/frameworks-summary")
def get_frameworks_summary(db: Session = Depends(get_db)):
    controls = db.query(GRCControl).all()
    frameworks = ["NIST CSF 2.0", "ISO/IEC 27001:2022", "NIS2 / DORA", "LGPD (Lei 13.709/2018)"]
    summary = {}

    for fw in frameworks:
        fw_controls = [c for c in controls if fw.split(":")[0] in c.framework]
        if not fw_controls:
            continue
        total = len(fw_controls)
        compliant = sum(1 for c in fw_controls if c.status == "compliant")
        partial = sum(1 for c in fw_controls if c.status == "partial")
        non_compliant = sum(1 for c in fw_controls if c.status == "non_compliant")
        avg_score = round(sum(c.compliance_score for c in fw_controls) / total, 1)

        summary[fw] = {
            "total_controls": total,
            "compliant": compliant,
            "partial": partial,
            "non_compliant": non_compliant,
            "compliance_score_pct": avg_score
        }

    return summary


@router.put("/controls/{control_id}", response_model=GRCControlResponse)
def update_control_evidence(
    control_id: str,
    payload: GRCControlUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write"))
):
    control = db.query(GRCControl).filter(GRCControl.control_id == control_id).first()
    if not control:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Control {control_id} not found.")

    if payload.status is not None:
        control.status = payload.status
    if payload.compliance_score is not None:
        control.compliance_score = payload.compliance_score
    if payload.evidence_url is not None:
        control.evidence_url = payload.evidence_url
    if payload.evidence_notes is not None:
        control.evidence_notes = payload.evidence_notes
    if payload.assigned_owner is not None:
        control.assigned_owner = payload.assigned_owner
    if payload.title is not None:
        control.title = payload.title
    if payload.is_critical is not None:
        control.is_critical = payload.is_critical

    audit = AuditLog(
        actor_username=current_user.get("sub", "analyst"),
        action="UPDATE_GRC_CONTROL",
        resource_type="GRC_CONTROL",
        resource_id=control_id,
        details=f"Updated compliance status to [{control.status}] score [{control.compliance_score}%]."
    )
    db.add(audit)
    db.commit()
    db.refresh(control)
    return control


@router.delete("/controls/{control_id}")
def delete_grc_control(
    control_id: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write"))
):
    control = db.query(GRCControl).filter(GRCControl.control_id == control_id).first()
    if not control:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Control {control_id} not found.")
    db.delete(control)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "analyst"),
        action="DELETE_GRC_CONTROL",
        resource_type="GRC_CONTROL",
        resource_id=control_id,
        details=f"Deleted GRC control [{control_id}]."
    ))
    db.commit()
    return {"success": True, "message": f"Control {control_id} removed."}


@router.get("/export")
def export_grc_controls(
    format: str = Query("csv", pattern="^(csv|json|html|markdown)$"),
    framework: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    from app.services.export_service import build_report_response, fetch_dataset

    if format in ("html", "markdown"):
        title, subtitle, cols, rows, kpis = fetch_dataset(db, "grc_controls", framework=framework)
        return build_report_response(format, "panthera_grc_controls", title, subtitle, cols, rows, kpis=kpis)

    query = db.query(GRCControl)
    if framework:
        query = query.filter(GRCControl.framework.ilike(f"%{framework}%"))
    controls = query.order_by(GRCControl.framework.asc(), GRCControl.control_id.asc()).all()

    if format == "json":
        return [
            {
                "control_id": c.control_id,
                "framework": c.framework,
                "category": c.category,
                "title": c.title,
                "status": c.status,
                "compliance_score": c.compliance_score,
                "assigned_owner": c.assigned_owner,
                "evidence_url": c.evidence_url,
                "evidence_notes": c.evidence_notes,
                "is_critical": c.is_critical,
            }
            for c in controls
        ]

    buffer = io.StringIO()
    buffer.write("\ufeff")
    writer = csv.writer(buffer)
    writer.writerow(["control_id", "framework", "category", "title", "status", "compliance_score", "assigned_owner", "is_critical", "evidence_url"])
    for c in controls:
        writer.writerow([
            sanitize_csv_cell(c.control_id),
            sanitize_csv_cell(c.framework),
            sanitize_csv_cell(c.category),
            sanitize_csv_cell(c.title),
            sanitize_csv_cell(c.status),
            c.compliance_score,
            sanitize_csv_cell(c.assigned_owner or ""),
            c.is_critical,
            sanitize_csv_cell(c.evidence_url or ""),
        ])
    buffer.seek(0)
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=panthera_grc_controls.csv"}
    )


@router.get("/risks/export")
def export_grc_risks(
    format: str = Query("csv", pattern="^(csv|json|html|markdown)$"),
    db: Session = Depends(get_db)
):
    from app.services.export_service import build_report_response, fetch_dataset

    title, subtitle, cols, rows, kpis = fetch_dataset(db, "grc_risks")
    return build_report_response(format, "panthera_grc_risks", title, subtitle, cols, rows, kpis=kpis)


# --- Risk Register ---
@router.get("/risks", response_model=List[GRCRiskResponse])
def list_grc_risks(
    tier: Optional[str] = Query(None, description="Low, Medium, High, Critical"),
    status_filter: Optional[str] = Query(None, description="Open, In Treatment, Accepted, Closed"),
    db: Session = Depends(get_db)
):
    query = db.query(GRCRisk)
    if tier:
        query = query.filter(GRCRisk.risk_tier == tier)
    if status_filter:
        query = query.filter(GRCRisk.status == status_filter)
    return query.order_by(GRCRisk.residual_score.desc(), GRCRisk.inherent_score.desc()).all()


@router.get("/risks-summary")
def get_risks_summary(db: Session = Depends(get_db)):
    risks = db.query(GRCRisk).all()
    if not risks:
        return {"total_risks": 0, "by_tier": {}, "by_status": {}, "avg_residual_score": 0.0}
    by_tier = {}
    by_status = {}
    for r in risks:
        by_tier[r.risk_tier] = by_tier.get(r.risk_tier, 0) + 1
        by_status[r.status] = by_status.get(r.status, 0) + 1
    avg_residual = round(sum(r.residual_score for r in risks) / len(risks), 1)
    return {
        "total_risks": len(risks),
        "by_tier": by_tier,
        "by_status": by_status,
        "avg_residual_score": avg_residual,
    }


@router.post("/risks", response_model=GRCRiskResponse, status_code=status.HTTP_201_CREATED)
def create_grc_risk(
    payload: GRCRiskCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write"))
):
    if db.query(GRCRisk).filter(GRCRisk.risk_code == payload.risk_code).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Risk {payload.risk_code} already exists."
        )
    inherent = float(payload.likelihood * payload.impact)
    residual = float(payload.residual_score) if payload.residual_score is not None else round(inherent * 0.6, 1)
    tier = _compute_risk_tier(residual)

    risk = GRCRisk(
        risk_code=payload.risk_code,
        title=payload.title,
        description=payload.description,
        category=payload.category,
        likelihood=payload.likelihood,
        impact=payload.impact,
        inherent_score=inherent,
        residual_score=residual,
        risk_tier=tier,
        treatment=payload.treatment,
        status=payload.status,
        linked_control_id=payload.linked_control_id,
        owner=payload.owner,
        mitigation_plan=payload.mitigation_plan,
    )
    db.add(risk)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "ciso"),
        action="CREATE_GRC_RISK",
        resource_type="GRC_RISK",
        resource_id=payload.risk_code,
        details=f"Registered risk [{payload.risk_code}] tier=[{tier}] residual=[{residual}]."
    ))
    db.commit()
    db.refresh(risk)
    return risk


@router.put("/risks/{risk_code}", response_model=GRCRiskResponse)
def update_grc_risk(
    risk_code: str,
    payload: GRCRiskUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write"))
):
    risk = db.query(GRCRisk).filter(GRCRisk.risk_code == risk_code).first()
    if not risk:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Risk {risk_code} not found.")

    update_data = payload.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        setattr(risk, key, value)

    risk.inherent_score = float(risk.likelihood * risk.impact)
    risk.risk_tier = _compute_risk_tier(risk.residual_score)

    db.add(AuditLog(
        actor_username=current_user.get("sub", "ciso"),
        action="UPDATE_GRC_RISK",
        resource_type="GRC_RISK",
        resource_id=risk_code,
        details=f"Updated risk [{risk_code}] status=[{risk.status}] tier=[{risk.risk_tier}]."
    ))
    db.commit()
    db.refresh(risk)
    return risk


@router.delete("/risks/{risk_code}")
def delete_grc_risk(
    risk_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("grc:write"))
):
    risk = db.query(GRCRisk).filter(GRCRisk.risk_code == risk_code).first()
    if not risk:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Risk {risk_code} not found.")
    db.delete(risk)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "ciso"),
        action="DELETE_GRC_RISK",
        resource_type="GRC_RISK",
        resource_id=risk_code,
        details=f"Deleted risk [{risk_code}]."
    ))
    db.commit()
    return {"success": True, "message": f"Risk {risk_code} deleted."}
