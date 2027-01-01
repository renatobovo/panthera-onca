"""Security Vault, Immutable Encrypted Backups, Break-the-Glass & Panic Lockdown API."""

import datetime
import hashlib
import secrets
import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.rbac import require_permission
from app.core.time_utils import utc_now_naive
from app.core.vault import (
    check_db_security_pragmas,
    create_encrypted_snapshot,
    restore_dry_run_encrypted_snapshot,
    verify_encrypted_snapshot,
)
from app.models.agents import AutonomousSecurityAgent
from app.models.governance_ops import DispatchMessage
from app.models.resilience_btg import BreakGlassSession, EncryptedBackupRecord
from app.services.sod_service import append_chained_audit_log, verify_audit_chain

router = APIRouter(prefix="/vault", tags=["Security Vault, Backups & Break-the-Glass"])


class BreakGlassActivateRequest(BaseModel):
    emergency_scope: str = Field(..., pattern="^(emergency_admin|emergency_soc_contain|emergency_iam_recovery)$")
    justification: str = Field(..., min_length=15, max_length=600)
    linked_incident: str = Field(..., min_length=3, max_length=60)
    ttl_minutes: int = Field(default=30, ge=5, le=120)
    approver_alias: Optional[str] = Field(default=None, max_length=100)


class PanicLockdownRequest(BaseModel):
    reason: str = Field(..., min_length=5, max_length=400)
    release: bool = False


def _expire_stale_sessions(db: Session) -> int:
    now = utc_now_naive()
    stale = db.query(BreakGlassSession).filter(
        BreakGlassSession.status == "Active",
        BreakGlassSession.expires_at <= now,
    ).all()
    for s in stale:
        s.status = "Expired"
        append_chained_audit_log(
            db=db,
            actor_username="system:btg_watchdog",
            actor_role="system",
            action="BREAK_GLASS_EXPIRED",
            resource_type="BREAK_GLASS",
            resource_id=s.session_code,
            details=f"Emergency session expired automatically after {s.ttl_minutes}m.",
        )
    if stale:
        db.commit()
    return len(stale)


@router.get("/posture")
def get_security_vault_posture(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    _expire_stale_sessions(db)
    db_info = check_db_security_pragmas()
    chain = verify_audit_chain(db)
    backups = db.query(EncryptedBackupRecord).order_by(EncryptedBackupRecord.id.desc()).all()
    verified_backups = sum(1 for b in backups if b.last_verified_status == "Verified")
    active_btg = db.query(BreakGlassSession).filter(BreakGlassSession.status == "Active").count()
    agents = db.query(AutonomousSecurityAgent).all()
    all_paused = bool(agents) and all(a.mode == "paused" for a in agents)

    checklist = [
        {"control": "SQLite WAL Crash Resilience", "status": "ok" if db_info["wal_mode"] else "warn", "detail": "journal_mode=WAL"},
        {"control": "Strict Durability (synchronous=FULL)", "status": "ok" if db_info["synchronous_full"] else "warn", "detail": "Zero lost commits on crash"},
        {"control": "Foreign Keys Enforced", "status": "ok" if db_info["foreign_keys"] else "warn", "detail": "Referential integrity ON"},
        {"control": "Secure Delete (Anti-Forensics)", "status": "ok" if db_info["secure_delete"] else "warn", "detail": "Overwrites deleted DB bytes on disk"},
        {"control": "DB Integrity Check", "status": "ok" if db_info["integrity_ok"] else "fail", "detail": "PRAGMA integrity_check"},
        {"control": "DB File Permissions (0o600)", "status": "ok" if db_info["file_restricted_600"] else "warn", "detail": db_info["file_mode_octal"] or "n/a"},
        {"control": "Tamper-Evident SHA-256 Audit Chain", "status": "ok" if chain["valid"] else "fail", "detail": chain["message"]},
        {"control": "Encrypted Immutable Backup Vault", "status": "ok" if backups else "warn", "detail": f"{len(backups)} snapshot(s), {verified_backups} verified"},
        {"control": "Production Strict Auth (Demo Mode Off)", "status": "ok" if not settings.demo_mode_enabled else "warn", "detail": "Set ALLOW_DEMO_MODE=False in prod"},
    ]
    ok_count = sum(1 for c in checklist if c["status"] == "ok")
    score = round((ok_count / len(checklist)) * 100.0, 1)

    return {
        "hardening_score_pct": score,
        "db_security": db_info,
        "audit_chain": chain,
        "backups_total": len(backups),
        "backups_verified": verified_backups,
        "active_break_glass_count": active_btg,
        "lockdown_active": all_paused,
        "checklist": checklist,
        "production_recommendations": [
            "Migrar para PostgreSQL com TLS 1.3 + criptografia em repouso gerenciada por KMS/HSM.",
            "Definir ALLOW_DEMO_MODE=False, SECRET_KEY e PANTHERA_VAULT_KEY exclusivos via cofre (Vault/AWS KMS).",
            "Replicar os backups criptografados para storage WORM/Object-Lock externo (air-gapped).",
            "Enviar logs de auditoria SHA-256 para SIEM externo imutável em tempo real.",
        ],
    }


@router.get("/backups", response_model=List[dict])
def list_encrypted_backups(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    items = db.query(EncryptedBackupRecord).order_by(EncryptedBackupRecord.id.desc()).all()
    return [
        {
            "backup_id": b.backup_id,
            "size_bytes": b.size_bytes,
            "encryption_algo": b.encryption_algo,
            "ciphertext_sha256": b.ciphertext_sha256,
            "is_immutable": b.is_immutable,
            "last_verified_status": b.last_verified_status,
            "last_verification_message": b.last_verification_message,
            "last_verified_at": b.last_verified_at.isoformat() if b.last_verified_at else None,
            "created_by": b.created_by,
            "created_at": b.created_at.isoformat() if b.created_at else None,
        }
        for b in items
    ]


@router.post("/backups/create", status_code=status.HTTP_201_CREATED)
def trigger_encrypted_backup(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    actor = current_user.get("username") or current_user.get("sub", "admin")
    snap = create_encrypted_snapshot()
    rec = EncryptedBackupRecord(
        backup_id=snap["backup_id"],
        file_path=snap["file_path"],
        size_bytes=snap["size_bytes"],
        plaintext_sha256=snap["plaintext_sha256"],
        ciphertext_sha256=snap["ciphertext_sha256"],
        encryption_algo=snap["encryption_algo"],
        is_immutable=True,
        last_verified_status="Pending",
        created_by=actor,
    )
    db.add(rec)
    append_chained_audit_log(
        db=db,
        actor_username=actor,
        actor_role=current_user.get("role", "admin"),
        action="ENCRYPTED_BACKUP_CREATED",
        resource_type="BACKUP_VAULT",
        resource_id=snap["backup_id"],
        details=f"Immutable Fernet snapshot created ({snap['size_bytes']} bytes, sha256:{snap['ciphertext_sha256'][:12]}).",
    )
    db.commit()
    return {
        "success": True,
        "backup_id": rec.backup_id,
        "size_bytes": rec.size_bytes,
        "ciphertext_sha256": rec.ciphertext_sha256,
        "encryption_algo": rec.encryption_algo,
        "is_immutable": True,
    }


@router.post("/backups/{backup_id}/verify")
def verify_backup(
    backup_id: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    rec = db.query(EncryptedBackupRecord).filter(EncryptedBackupRecord.backup_id == backup_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail=f"Backup '{backup_id}' not found.")
    ok, msg = verify_encrypted_snapshot(rec.file_path, rec.ciphertext_sha256, rec.plaintext_sha256)
    rec.last_verified_status = "Verified" if ok else "Failed"
    rec.last_verified_at = utc_now_naive()
    rec.last_verification_message = msg
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or current_user.get("sub", "auditor"),
        actor_role=current_user.get("role", "unknown"),
        action="ENCRYPTED_BACKUP_VERIFIED",
        resource_type="BACKUP_VAULT",
        resource_id=backup_id,
        details=f"Verification={'OK' if ok else 'FAILED'}: {msg[:200]}",
    )
    db.commit()
    return {"success": ok, "backup_id": backup_id, "status": rec.last_verified_status, "message": msg}


@router.post("/backups/{backup_id}/restore-dry-run")
def dry_run_restore_backup(
    backup_id: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    rec = db.query(EncryptedBackupRecord).filter(EncryptedBackupRecord.backup_id == backup_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail=f"Backup '{backup_id}' not found.")
    result = restore_dry_run_encrypted_snapshot(
        rec.file_path,
        rec.ciphertext_sha256,
        rec.plaintext_sha256,
    )
    if result.get("success"):
        rec.last_verified_status = "Verified"
        rec.last_verified_at = utc_now_naive()
        rec.last_verification_message = result["message"]
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or current_user.get("sub", "auditor"),
        actor_role=current_user.get("role", "unknown"),
        action="ENCRYPTED_BACKUP_RESTORE_DRY_RUN",
        resource_type="BACKUP_VAULT",
        resource_id=backup_id,
        details=result.get("message", "dry-run executed")[:220],
    )
    db.commit()
    return {"backup_id": backup_id, **result}


@router.get("/break-glass", response_model=List[dict])
def list_break_glass_sessions(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    _expire_stale_sessions(db)
    items = db.query(BreakGlassSession).order_by(BreakGlassSession.id.desc()).limit(50).all()
    return [
        {
            "session_code": s.session_code,
            "requested_by": s.requested_by,
            "approver_alias": s.approver_alias,
            "emergency_scope": s.emergency_scope,
            "justification": s.justification,
            "linked_incident": s.linked_incident,
            "ttl_minutes": s.ttl_minutes,
            "status": s.status,
            "activated_at": s.activated_at.isoformat() if s.activated_at else None,
            "expires_at": s.expires_at.isoformat() if s.expires_at else None,
            "revoked_at": s.revoked_at.isoformat() if s.revoked_at else None,
            "revoked_by": s.revoked_by,
        }
        for s in items
    ]


@router.post("/break-glass/activate", status_code=status.HTTP_201_CREATED)
def activate_break_glass(
    payload: BreakGlassActivateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    actor = current_user.get("username") or current_user.get("sub", "operator")
    code = f"BTG-{uuid.uuid4().hex[:8].upper()}"
    one_time_token = f"btg_live_{secrets.token_urlsafe(24)}"
    token_hash = hashlib.sha256(one_time_token.encode("utf-8")).hexdigest()
    now = utc_now_naive()
    expires = now + datetime.timedelta(minutes=payload.ttl_minutes)

    sess = BreakGlassSession(
        session_code=code,
        requested_by=actor,
        approver_alias=payload.approver_alias or "Executive On-Call",
        emergency_scope=payload.emergency_scope,
        justification=payload.justification,
        linked_incident=payload.linked_incident,
        token_sha256=token_hash,
        ttl_minutes=payload.ttl_minutes,
        status="Active",
        activated_at=now,
        expires_at=expires,
    )
    db.add(sess)

    # Mandatory high-severity executive & SOC alert
    db.add(DispatchMessage(
        dispatch_code=f"DSP-BTG-{uuid.uuid4().hex[:5].upper()}",
        template_key="critical_incident",
        subject=f"[BREAK-THE-GLASS ATIVADO] {code} — {payload.emergency_scope} ({payload.linked_incident})",
        body=f"Ator: {actor} | TTL: {payload.ttl_minutes}m | Justificativa: {payload.justification}",
        severity="Critical",
        target_audience="Executive / Board",
        channels_sent="Break-the-Glass Mandatory Alert",
        linked_resource_type="BREAK_GLASS",
        linked_resource_id=code,
        language="pt-BR",
        status="Delivered",
        sent_by="system:break_glass",
    ))

    append_chained_audit_log(
        db=db,
        actor_username=actor,
        actor_role=current_user.get("role", "admin"),
        action="BREAK_GLASS_ACTIVATED",
        resource_type="BREAK_GLASS",
        resource_id=code,
        details=f"Scope={payload.emergency_scope} TTL={payload.ttl_minutes}m Inc={payload.linked_incident} | {payload.justification[:180]}",
    )
    db.commit()
    return {
        "success": True,
        "session_code": code,
        "emergency_scope": payload.emergency_scope,
        "expires_at": expires.isoformat(),
        "one_time_emergency_token": one_time_token,
        "warning": "Este token será exibido APENAS UMA VEZ. Armazenado somente como hash SHA-256.",
    }


@router.post("/break-glass/{session_code}/revoke")
def revoke_break_glass(
    session_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    sess = db.query(BreakGlassSession).filter(BreakGlassSession.session_code == session_code).first()
    if not sess:
        raise HTTPException(status_code=404, detail=f"Break-the-Glass session '{session_code}' not found.")
    actor = current_user.get("username") or current_user.get("sub", "admin")
    sess.status = "Revoked"
    sess.revoked_at = utc_now_naive()
    sess.revoked_by = actor
    append_chained_audit_log(
        db=db,
        actor_username=actor,
        actor_role=current_user.get("role", "admin"),
        action="BREAK_GLASS_REVOKED",
        resource_type="BREAK_GLASS",
        resource_id=session_code,
        details=f"Manually revoked emergency session [{session_code}].",
    )
    db.commit()
    return {"success": True, "session_code": session_code, "status": "Revoked"}


@router.post("/panic-lockdown")
def trigger_panic_lockdown(
    payload: PanicLockdownRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    """Emergency kill-switch: pause all autonomous agents immediately (or release back to co_pilot)."""
    actor = current_user.get("username") or current_user.get("sub", "admin")
    agents = db.query(AutonomousSecurityAgent).all()
    new_mode = "co_pilot" if payload.release else "paused"
    for a in agents:
        a.mode = new_mode

    revoked_btg = 0
    if not payload.release:
        active_btg = db.query(BreakGlassSession).filter(BreakGlassSession.status == "Active").all()
        for s in active_btg:
            s.status = "Revoked"
            s.revoked_at = utc_now_naive()
            s.revoked_by = f"PANIC:{actor}"
            revoked_btg += 1

    db.add(DispatchMessage(
        dispatch_code=f"DSP-LCK-{uuid.uuid4().hex[:5].upper()}",
        template_key="critical_incident",
        subject=f"[{'LOCKDOWN LIBERADO' if payload.release else 'PANIC LOCKDOWN ATIVADO'}] {len(agents)} agentes -> {new_mode}",
        body=f"Acionado por {actor}. Motivo: {payload.reason}",
        severity="High" if payload.release else "Critical",
        target_audience="Executive / Board",
        channels_sent="Panic Kill-Switch Alert",
        linked_resource_type="LOCKDOWN",
        linked_resource_id="SWARM",
        language="pt-BR",
        status="Delivered",
        sent_by=actor,
    ))

    append_chained_audit_log(
        db=db,
        actor_username=actor,
        actor_role=current_user.get("role", "admin"),
        action="PANIC_LOCKDOWN_RELEASED" if payload.release else "PANIC_LOCKDOWN_ACTIVATED",
        resource_type="SECURITY_PLATFORM",
        resource_id="LOCKDOWN",
        details=f"Agents set to {new_mode} ({len(agents)}). Revoked BTG={revoked_btg}. Reason: {payload.reason[:200]}",
    )
    db.commit()
    return {
        "success": True,
        "lockdown_active": not payload.release,
        "agents_affected": len(agents),
        "new_agent_mode": new_mode,
        "revoked_break_glass_sessions": revoked_btg,
    }
