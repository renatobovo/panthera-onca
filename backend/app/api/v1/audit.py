import csv
import io
from typing import List, Optional
from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.rbac import require_permission
from app.core.validators import sanitize_csv_cell
from app.models.users import AuditLog
from app.services.sod_service import verify_audit_chain

router = APIRouter(prefix="/audit", tags=["Audit Trail & Compliance Logging"])


@router.get("/verify-integrity")
def verify_audit_log_integrity(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read"))
):
    return verify_audit_chain(db)


@router.get("/logs", response_model=List[dict])
def list_audit_logs(
    action: Optional[str] = Query(None, description="Filter by action substring"),
    resource_type: Optional[str] = Query(None, description="Filter by resource type"),
    actor: Optional[str] = Query(None, description="Filter by actor username/email"),
    search: Optional[str] = Query(None, description="Search in details or resource_id"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read"))
):
    query = db.query(AuditLog)
    if action:
        query = query.filter(AuditLog.action.ilike(f"%{action}%"))
    if resource_type:
        query = query.filter(AuditLog.resource_type.ilike(f"%{resource_type}%"))
    if actor:
        query = query.filter(AuditLog.actor_username.ilike(f"%{actor}%"))
    if search:
        like_term = f"%{search}%"
        query = query.filter(
            (AuditLog.details.ilike(like_term))
            | (AuditLog.resource_id.ilike(like_term))
            | (AuditLog.action.ilike(like_term))
        )

    logs = query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).offset(offset).limit(limit).all()
    return [
        {
            "id": log.id,
            "actor_username": log.actor_username,
            "actor_role": log.actor_role,
            "action": log.action,
            "resource_type": log.resource_type,
            "resource_id": log.resource_id,
            "details": log.details,
            "ip_address": log.ip_address,
            "http_method": log.http_method,
            "endpoint_path": log.endpoint_path,
            "status_code": log.status_code,
            "event_hash": log.event_hash,
            "created_at": log.created_at.isoformat() if log.created_at else None,
        }
        for log in logs
    ]


@router.get("/stats")
def get_audit_stats(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read"))
):
    logs = db.query(AuditLog).all()
    by_resource = {}
    by_action = {}
    for log in logs:
        by_resource[log.resource_type] = by_resource.get(log.resource_type, 0) + 1
        by_action[log.action] = by_action.get(log.action, 0) + 1
    top_actions = sorted(by_action.items(), key=lambda x: x[1], reverse=True)[:10]
    return {
        "total_events": len(logs),
        "by_resource_type": by_resource,
        "top_actions": [{"action": k, "count": v} for k, v in top_actions],
    }


@router.get("/export")
def export_audit_logs_csv(
    format: str = Query("csv", pattern="^(csv|json|html|markdown)$"),
    resource_type: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    limit: int = Query(500, ge=1, le=2000),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read"))
):
    from app.services.export_service import build_report_response, to_csv_response

    query = db.query(AuditLog)
    if resource_type:
        query = query.filter(AuditLog.resource_type.ilike(f"%{resource_type}%"))
    if search:
        like_term = f"%{search}%"
        query = query.filter(
            (AuditLog.details.ilike(like_term))
            | (AuditLog.resource_id.ilike(like_term))
            | (AuditLog.action.ilike(like_term))
        )
    logs = query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(limit).all()

    cols = ["id", "created_at", "actor_username", "actor_role", "action", "resource_type", "resource_id", "details", "ip_address", "status_code", "event_hash"]
    if format == "csv":
        rows = [
            {
                "id": log.id,
                "created_at": log.created_at.isoformat() if log.created_at else "",
                "actor_username": log.actor_username,
                "actor_role": log.actor_role or "",
                "action": log.action,
                "resource_type": log.resource_type,
                "resource_id": log.resource_id or "",
                "details": log.details or "",
                "ip_address": log.ip_address or "",
                "status_code": log.status_code if log.status_code is not None else "",
                "event_hash": log.event_hash or "",
            }
            for log in logs
        ]
        return to_csv_response("panthera_audit_logs.csv", cols, rows)

    rows = [
        {
            "id": log.id,
            "created_at": log.created_at.isoformat() if log.created_at else "",
            "actor_username": log.actor_username,
            "actor_role": log.actor_role or "",
            "action": log.action,
            "resource_type": log.resource_type,
            "resource_id": log.resource_id or "",
            "details": log.details or "",
            "ip_address": log.ip_address or "",
            "status_code": log.status_code if log.status_code is not None else "",
            "event_hash": log.event_hash or "",
        }
        for log in logs
    ]
    return build_report_response(
        fmt=format,
        base_name="panthera_audit_logs",
        title="Trilha de Auditoria SHA-256",
        subtitle=f"Filtro recurso: {resource_type or 'Todos'} | Busca: {search or '-'}",
        columns=cols,
        rows=rows,
        kpis=[("Eventos", len(rows)), ("Recurso", resource_type or "Todos")],
    )
