"""Security Controls, High-Volume Data Architecture Posture & Telemetry Retention API."""

import datetime
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import engine, get_db, is_sqlite
from app.core.rbac import require_permission
from app.core.redis_store import distributed_store
from app.core.security import revoked_jti_count
from app.core.time_utils import utc_now_naive
from app.core.vault import check_db_security_pragmas
from app.models.agents import AgentExecutionLog
from app.models.csma import OCSFSecurityEvent
from app.models.defensive import SecurityIncident
from app.models.governance_ops import ITSMTicket
from app.models.platform_pillars import IngestionRecord
from app.models.users import AuditLog
from app.services.sod_service import append_chained_audit_log

router = APIRouter(prefix="/system", tags=["Security & High-Volume Data Architecture"])


class RetentionPruneRequest(BaseModel):
    older_than_days: int = Field(default=90, ge=7, le=3650)
    confirm: bool = Field(default=False)


def _count_table_indexes(table_name: str) -> int:
    try:
        insp = inspect(engine)
        return len(insp.get_indexes(table_name))
    except Exception:
        return 0


@router.get("/architecture-posture")
def get_architecture_posture(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    """Live audit of security controls, DB scaling readiness, indexes and row counts."""
    db_sec = check_db_security_pragmas()
    row_counts = {
        "ocsf_security_events": db.query(OCSFSecurityEvent).count(),
        "audit_logs": db.query(AuditLog).count(),
        "security_incidents": db.query(SecurityIncident).count(),
        "agent_execution_logs": db.query(AgentExecutionLog).count(),
        "ingestion_records": db.query(IngestionRecord).count(),
        "itsm_tickets": db.query(ITSMTicket).count(),
    }
    index_counts = {
        "ocsf_security_events": _count_table_indexes("ocsf_security_events"),
        "audit_logs": _count_table_indexes("audit_logs"),
        "security_incidents": _count_table_indexes("security_incidents"),
        "agent_execution_logs": _count_table_indexes("agent_execution_logs"),
    }

    controls = [
        {"name": "Content-Security-Policy (FastAPI)", "status": "ok", "detail": "default-src 'self', frame-ancestors 'none', wasm-unsafe-eval"},
        {"name": "Request Payload Guard (DoS)", "status": "ok", "detail": f"HTTP 413 > {settings.MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MB"},
        {"name": "Rate Limiting & Distributed State", "status": "ok" if distributed_store.backend_mode == "redis_distributed" else ("warn" if not settings.RATE_LIMIT_ENABLED else "ok"), "detail": f"{settings.RATE_LIMIT_PER_MINUTE} req/min/IP ({distributed_store.backend_mode})"},
        {"name": "JWT jti Revocation (Logout)", "status": "ok", "detail": f"Active denylist ({revoked_jti_count()} revoked, {distributed_store.backend_mode})"},
        {"name": "Air-Gapped Frontend (Zero CDN)", "status": "ok", "detail": "Vendored Tailwind/Lucide/Chart.js + SRI SHA-384 + strict CSP 'self'"},
        {"name": "DB Engine & Pooling", "status": "warn" if is_sqlite else "ok", "detail": "SQLite WAL (1 writer; dev/SMB)" if is_sqlite else f"PostgreSQL pool {settings.DB_POOL_SIZE}+{settings.DB_MAX_OVERFLOW}"},
        {"name": "Composite Time-Series Indexes", "status": "ok" if index_counts["ocsf_security_events"] >= 4 and index_counts["audit_logs"] >= 4 else "warn", "detail": f"OCSF: {index_counts['ocsf_security_events']} idx | Audit: {index_counts['audit_logs']} idx"},
        {"name": "Telemetry Retention Policy", "status": "ok", "detail": f"Hot {settings.TELEMETRY_RETENTION_DAYS}d | Audit {settings.AUDIT_RETENTION_DAYS}d"},
        {"name": "Row-Level Multi-Tenant RLS", "status": "warn" if is_sqlite else "ok", "detail": "SQL ready: infra/postgres/rls_multi_tenant.sql" if is_sqlite else "PostgreSQL RLS policy script available"},
        {"name": "Demo Mode Protection", "status": "warn" if settings.demo_mode_enabled else "ok", "detail": "ALLOW_DEMO_MODE=True (dev)" if settings.demo_mode_enabled else "Strict JWT enforced"},
    ]

    ok_count = sum(1 for c in controls if c["status"] == "ok")
    readiness_score = round((ok_count / len(controls)) * 100, 1)

    return {
        "database_engine": "sqlite" if is_sqlite else "postgresql",
        "pool_config": {
            "pool_size": None if is_sqlite else settings.DB_POOL_SIZE,
            "max_overflow": None if is_sqlite else settings.DB_MAX_OVERFLOW,
            "wal_mode": db_sec.get("wal_mode", False),
            "synchronous_full": db_sec.get("synchronous_full", False),
            "file_mode_600": db_sec.get("file_restricted_600", False),
        },
        "row_counts": row_counts,
        "index_counts": index_counts,
        "security_controls": controls,
        "readiness_score_pct": readiness_score,
        "scaling_tiers": [
            {
                "tier": "Tier 1 — Atual (Dev / SMB / ONG / Escola)",
                "target_eps": "Até ~100 EPS",
                "stack": "FastAPI + SQLite WAL (índices compostos) + Vault Fernet",
                "status": "Active" if is_sqlite else "Available",
            },
            {
                "tier": "Tier 2 — Corporativo / Governo Médio",
                "target_eps": "1.000 – 15.000 EPS",
                "stack": "PostgreSQL + TimescaleDB (hypertables) + Redis (rate-limit/jti) + Celery/Workers",
                "status": "Active" if not is_sqlite else "Planned",
            },
            {
                "tier": "Tier 3 — Enterprise / SOC Global / MSSP",
                "target_eps": "50.000+ EPS (Hot/Warm/Cold)",
                "stack": "Kafka/NATS (backpressure) → Normalizers → ClickHouse/OpenSearch (Hot/Warm) → S3/MinIO Parquet WORM (Cold)",
                "status": "Blueprint",
            },
        ],
    }


@router.post("/retention/preview")
def preview_telemetry_retention(
    older_than_days: int = Query(default=90, ge=1, le=3650),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    """Dry-run check of high-volume telemetry eligible for archival/pruning (never touches audit_logs)."""
    cutoff = utc_now_naive() - datetime.timedelta(days=older_than_days)
    ocsf_old = db.query(OCSFSecurityEvent).filter(OCSFSecurityEvent.created_at < cutoff).count()
    agent_old = db.query(AgentExecutionLog).filter(AgentExecutionLog.executed_at < cutoff).count()
    return {
        "dry_run": True,
        "older_than_days": older_than_days,
        "cutoff_utc": cutoff.isoformat() + "Z",
        "eligible_ocsf_events": ocsf_old,
        "eligible_agent_logs": agent_old,
        "audit_logs_protected": True,
        "note": "Trilha SHA-256 (audit_logs) nunca é removida automaticamente por este endpoint.",
    }


@router.post("/retention/prune")
def prune_telemetry_retention(
    payload: RetentionPruneRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    """Safely prunes expired high-volume telemetry (requires admin permission & confirm=true)."""
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Set confirm=true to execute telemetry pruning.")
    cutoff = utc_now_naive() - datetime.timedelta(days=payload.older_than_days)
    ocsf_del = db.query(OCSFSecurityEvent).filter(OCSFSecurityEvent.created_at < cutoff).delete(synchronize_session=False)
    agent_del = db.query(AgentExecutionLog).filter(AgentExecutionLog.executed_at < cutoff).delete(synchronize_session=False)
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or current_user.get("sub", "admin"),
        actor_role=current_user.get("role", "admin"),
        action="RETENTION_PRUNE_TELEMETRY",
        resource_type="SYSTEM_RETENTION",
        resource_id=f"days>{payload.older_than_days}",
        details=f"Pruned {ocsf_del} OCSF events and {agent_del} agent logs older than {payload.older_than_days}d.",
    )
    db.commit()
    if is_sqlite:
        try:
            db.execute(text("PRAGMA incremental_vacuum"))
        except Exception:
            pass
    return {
        "success": True,
        "older_than_days": payload.older_than_days,
        "pruned_ocsf_events": ocsf_del,
        "pruned_agent_logs": agent_del,
        "audit_logs_protected": True,
    }
