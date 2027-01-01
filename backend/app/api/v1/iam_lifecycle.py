"""Enterprise IAM Lifecycle, RBAC Exceptions, SSO/SCIM 2.0, Cache, CDN Avatar & Analytics API (v2027.44)."""

import datetime
import json
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import UserRole, require_permission
from app.core.security import get_password_hash, revoke_jti
from app.core.time_utils import utc_now_naive
from app.models.iam_lifecycle import (
    ProfileAsyncJob,
    SSOIdentityProvider,
    UserPermissionOverride,
    UserSessionRecord,
)
from app.models.users import User
from app.services.iam_lifecycle_service import (
    build_scim_user_resource,
    build_segment_analytics,
    compute_profile_completion,
    create_async_job,
    execute_async_job_sync,
    get_cached_effective_profile,
    resolve_effective_permissions,
    revoke_all_user_sessions,
)
from app.services.profile_cache_service import generate_avatar_presign, profile_cache
from app.services.sod_service import append_chained_audit_log

router = APIRouter(prefix="/iam", tags=["IAM Lifecycle, SCIM 2.0, Cache & Profile Analytics"])


class OverrideCreate(BaseModel):
    permission_key: str = Field(..., min_length=3, max_length=80)
    resource_scope: str = Field(default="*", max_length=160)
    effect: str = Field(default="allow", pattern="^(allow|deny)$")
    reason: str = Field(..., min_length=3, max_length=255)
    expires_days: Optional[int] = Field(default=None, ge=1, le=365)


class AccountStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(active|suspended|locked|deprovisioned)$")
    reason: str = Field(default="Administrative lifecycle update", max_length=255)


class ProgressiveSignupPayload(BaseModel):
    email: EmailStr
    full_name: str = Field(..., min_length=2, max_length=150)
    password: str = Field(..., min_length=8)


class AvatarPresignPayload(BaseModel):
    content_type: str = Field(default="image/png")
    size_bytes: int = Field(default=120_000, ge=1, le=2_097_152)


class AvatarCommitPayload(BaseModel):
    object_key: str = Field(..., min_length=5, max_length=240)
    cdn_url: str = Field(..., min_length=10, max_length=400)
    content_type: str = Field(default="image/png", max_length=60)


class SSOProviderCreate(BaseModel):
    idp_code: str = Field(..., min_length=3, max_length=50)
    name: str = Field(..., min_length=3, max_length=140)
    protocol: str = Field(default="oidc", pattern="^(oidc|saml)$")
    issuer_url: str = Field(..., min_length=8, max_length=300)
    client_id: Optional[str] = Field(default=None, max_length=180)
    scim_enabled: bool = True
    group_role_map: Dict[str, str] = Field(default_factory=dict)


class SCIMUserCreate(BaseModel):
    schemas: List[str] = Field(default_factory=lambda: ["urn:ietf:params:scim:schemas:core:2.0:User"])
    externalId: Optional[str] = None
    userName: str = Field(..., min_length=3, max_length=100)
    displayName: Optional[str] = None
    emails: List[Dict[str, Any]]
    roles: Optional[List[Dict[str, Any]]] = None
    active: bool = True


class SCIMUserPatch(BaseModel):
    active: Optional[bool] = None
    displayName: Optional[str] = None
    role: Optional[str] = None


class AsyncJobCreate(BaseModel):
    job_type: str = Field(..., pattern="^(scim_directory_sync|security_email|permission_reindex)$")
    target_ref: str = Field(default="global", max_length=160)
    run_inline: bool = False


# ── 1. Cached Effective Profiles & Granular RBAC Exceptions ─────────────────────

@router.get("/profiles/{user_id}/effective")
def get_effective_profile(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:read")),
):
    try:
        return get_cached_effective_profile(db, user_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/profiles/{user_id}/overrides")
def list_user_overrides(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:read")),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    return resolve_effective_permissions(db, user)


@router.post("/profiles/{user_id}/overrides", status_code=status.HTTP_201_CREATED)
def add_user_override(
    user_id: int,
    payload: OverrideCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    exp = utc_now_naive() + datetime.timedelta(days=payload.expires_days) if payload.expires_days else None
    ov = UserPermissionOverride(
        user_id=user.id,
        permission_key=payload.permission_key.strip(),
        resource_scope=payload.resource_scope.strip() or "*",
        effect=payload.effect,
        reason=payload.reason.strip(),
        expires_at=exp,
        granted_by=current_user.get("username") or "admin",
        is_active=True,
    )
    db.add(ov)
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or "admin",
        actor_role=current_user.get("role", "admin"),
        action="IAM_PERMISSION_OVERRIDE_ADDED",
        resource_type="USER_PERMISSION",
        resource_id=f"{user.username}:{payload.permission_key}",
        details=f"effect={payload.effect} scope={ov.resource_scope} reason={ov.reason}",
    )
    db.commit()
    profile_cache.invalidate_user(user.id)
    return {"id": ov.id, "effective": resolve_effective_permissions(db, user)}


@router.delete("/overrides/{override_id}")
def revoke_user_override(
    override_id: int,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    ov = db.query(UserPermissionOverride).filter(UserPermissionOverride.id == override_id).first()
    if not ov:
        raise HTTPException(status_code=404, detail="Override not found.")
    ov.is_active = False
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or "admin",
        actor_role=current_user.get("role", "admin"),
        action="IAM_PERMISSION_OVERRIDE_REVOKED",
        resource_type="USER_PERMISSION",
        resource_id=str(override_id),
        details=f"Revoked {ov.effect} {ov.permission_key} for user_id={ov.user_id}",
    )
    db.commit()
    profile_cache.invalidate_user(ov.user_id)
    return {"success": True, "override_id": override_id}


# ── 2. Reversible Account Lifecycle, First-Login Password & Progressive Signup ──

@router.post("/profiles/{user_id}/status")
def update_account_status(
    user_id: int,
    payload: AccountStatusUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    prev = user.account_status or "active"
    user.account_status = payload.status
    user.is_active = payload.status == "active"
    user.suspended_reason = None if payload.status == "active" else payload.reason
    revoked = 0
    if payload.status != "active":
        revoked = revoke_all_user_sessions(db, user.id, reason=f"account_{payload.status}")
    else:
        user.failed_login_attempts = 0
        user.locked_until = None
        profile_cache.invalidate_user(user.id)

    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or "admin",
        actor_role=current_user.get("role", "admin"),
        action=f"IAM_ACCOUNT_{payload.status.upper()}",
        resource_type="USER",
        resource_id=user.username,
        details=f"{prev} -> {payload.status} | sessions_revoked={revoked} | reason={payload.reason}",
    )
    db.commit()
    return {
        "user_id": user.id,
        "username": user.username,
        "previous_status": prev,
        "account_status": user.account_status,
        "is_active": user.is_active,
        "sessions_revoked": revoked,
    }


@router.post("/profiles/{user_id}/require-password-change")
def force_first_login_password_change(
    user_id: int,
    required: bool = Query(default=True),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    user.must_change_password = required
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or "admin",
        actor_role=current_user.get("role", "admin"),
        action="IAM_PASSWORD_RESET_FLAG",
        resource_type="USER",
        resource_id=user.username,
        details=f"must_change_password={required}",
    )
    db.commit()
    profile_cache.invalidate_user(user.id)
    return {"user_id": user.id, "username": user.username, "must_change_password": bool(user.must_change_password)}


@router.post("/progressive-signup", status_code=status.HTTP_201_CREATED)
def progressive_signup(payload: ProgressiveSignupPayload, db: Session = Depends(get_db)):
    """Low-friction onboarding: collects only name, email & password (no upfront theme/alert wall)."""
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=409, detail="Email already registered.")
    base_un = payload.email.split("@")[0].lower().replace(".", "_")[:40]
    username = base_un
    if db.query(User).filter(User.username == username).first():
        username = f"{base_un}_{uuid.uuid4().hex[:4]}"

    user = User(
        email=payload.email,
        username=username,
        full_name=payload.full_name.strip(),
        hashed_password=get_password_hash(payload.password),
        role="viewer",
        department="",
        is_active=True,
        account_status="active",
        mfa_enabled=False,
        passkey_registered=False,
        must_change_password=False,
        password_changed_at=utc_now_naive(),
        provisioned_via="local",
        onboarding_step="role",
    )
    db.add(user)
    append_chained_audit_log(
        db=db,
        actor_username=username,
        actor_role="viewer",
        action="IAM_PROGRESSIVE_SIGNUP",
        resource_type="USER",
        resource_id=username,
        details="Minimal-friction progressive onboarding completed.",
    )
    db.commit()
    db.refresh(user)
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "onboarding_step": user.onboarding_step,
        "completion": compute_profile_completion(user),
    }


# ── 3. Direct-to-Object-Storage Avatar Presign (Media Off the Main API) ─────────

@router.post("/profiles/{user_id}/avatar/presign")
def presign_avatar_upload(
    user_id: int,
    payload: AvatarPresignPayload,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:read")),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    try:
        return generate_avatar_presign(user.id, user.username, payload.content_type, payload.size_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/profiles/{user_id}/avatar/commit")
def commit_avatar_metadata(
    user_id: int,
    payload: AvatarCommitPayload,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    """Persists ONLY object key & CDN URL metadata (zero binary bytes stored in DB)."""
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if not payload.cdn_url.startswith("https://"):
        raise HTTPException(status_code=400, detail="CDN URL must use HTTPS.")
    user.avatar_object_key = payload.object_key
    user.avatar_url = payload.cdn_url
    user.avatar_content_type = payload.content_type
    user.avatar_updated_at = utc_now_naive()
    db.commit()
    profile_cache.invalidate_user(user.id)
    return {
        "user_id": user.id,
        "avatar_url": user.avatar_url,
        "avatar_object_key": user.avatar_object_key,
        "completion": compute_profile_completion(user),
    }


# ── 4. Cache Telemetry, Externalized Sessions & SSO / SCIM 2.0 ─────────────────

@router.get("/cache/status")
def get_cache_status():
    return profile_cache.status_snapshot()


@router.post("/cache/invalidate")
def invalidate_profile_cache(
    user_id: Optional[int] = Query(default=None),
    current_user: dict = Depends(require_permission("users:write")),
):
    if user_id is not None:
        new_ver = profile_cache.invalidate_user(user_id)
        return {"invalidated": "user", "user_id": user_id, "new_version": new_ver}
    cleared = profile_cache.invalidate_all()
    return {"invalidated": "all", "cleared_mem_entries": cleared}


@router.get("/sessions")
def list_sessions(
    status_filter: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:read")),
):
    q = db.query(UserSessionRecord).order_by(UserSessionRecord.last_seen_at.desc())
    if status_filter:
        q = q.filter(UserSessionRecord.status == status_filter)
    rows = q.limit(50).all()
    return {
        "backend_mode": profile_cache.backend_mode,
        "active_count": sum(1 for r in rows if r.status == "active"),
        "sessions": [
            {
                "jti": r.jti,
                "user_id": r.user_id,
                "username": r.username,
                "role": r.role,
                "auth_method": r.auth_method,
                "ip_address": r.ip_address,
                "status": r.status,
                "revoked_reason": r.revoked_reason,
                "last_seen_at": r.last_seen_at.isoformat() if r.last_seen_at else None,
            }
            for r in rows
        ],
    }


@router.post("/sessions/{jti}/revoke")
def revoke_single_session(
    jti: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    rec = db.query(UserSessionRecord).filter(UserSessionRecord.jti == jti).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Session not found.")
    rec.status = "revoked"
    rec.revoked_reason = f"revoked_by_{current_user.get('username', 'admin')}"
    exp_ts = int(rec.expires_at.timestamp()) if rec.expires_at else None
    revoke_jti(rec.jti, exp_ts)
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or "admin",
        actor_role=current_user.get("role", "admin"),
        action="IAM_SESSION_REVOKED",
        resource_type="USER_SESSION",
        resource_id=jti,
        details=f"Revoked session for {rec.username}",
    )
    db.commit()
    profile_cache.invalidate_user(rec.user_id)
    return {"success": True, "jti": jti, "status": "revoked"}


@router.get("/sso-providers")
def list_sso_providers(db: Session = Depends(get_db)):
    rows = db.query(SSOIdentityProvider).order_by(SSOIdentityProvider.idp_code.asc()).all()
    return [
        {
            "id": r.id,
            "idp_code": r.idp_code,
            "name": r.name,
            "protocol": r.protocol,
            "issuer_url": r.issuer_url,
            "client_id": r.client_id,
            "scim_enabled": r.scim_enabled,
            "scim_base_path": r.scim_base_path,
            "group_role_map": json.loads(r.group_role_map_json or "{}"),
            "status": r.status,
            "auto_provision": r.auto_provision,
            "auto_deprovision_orphans": r.auto_deprovision_orphans,
            "synced_users_count": r.synced_users_count,
            "last_sync_at": r.last_sync_at.isoformat() if r.last_sync_at else None,
        }
        for r in rows
    ]


@router.post("/sso-providers", status_code=status.HTTP_201_CREATED)
def create_sso_provider(
    payload: SSOProviderCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    if db.query(SSOIdentityProvider).filter(SSOIdentityProvider.idp_code == payload.idp_code).first():
        raise HTTPException(status_code=409, detail="IdP code already exists.")
    idp = SSOIdentityProvider(
        idp_code=payload.idp_code.upper(),
        name=payload.name,
        protocol=payload.protocol,
        issuer_url=payload.issuer_url,
        client_id=payload.client_id,
        scim_enabled=payload.scim_enabled,
        group_role_map_json=json.dumps(payload.group_role_map),
        status="active",
    )
    db.add(idp)
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or "admin",
        actor_role=current_user.get("role", "admin"),
        action="IAM_SSO_IDP_REGISTERED",
        resource_type="SSO_IDP",
        resource_id=idp.idp_code,
        details=f"Registered {idp.protocol.upper()} IdP: {idp.name}",
    )
    db.commit()
    return {"id": idp.id, "idp_code": idp.idp_code, "protocol": idp.protocol, "scim_base_path": idp.scim_base_path}


# ── SCIM 2.0 (RFC 7643 / 7644) ──────────────────────────────────────────────────

@router.get("/scim/v2/ServiceProviderConfig")
def scim_service_provider_config():
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": False, "maxResults": 100},
        "changePassword": {"supported": True},
        "sort": {"supported": False},
        "etag": {"supported": False},
        "authenticationSchemes": [{"name": "OAuth Bearer Token", "type": "oauthbearertoken", "primary": True}],
    }


@router.get("/scim/v2/Users")
def scim_list_users(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:read")),
):
    users = db.query(User).order_by(User.id.asc()).all()
    resources = [build_scim_user_resource(u) for u in users]
    return {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": len(resources),
        "startIndex": 1,
        "itemsPerPage": len(resources),
        "Resources": resources,
    }


@router.post("/scim/v2/Users", status_code=status.HTTP_201_CREATED)
def scim_create_user(
    payload: SCIMUserCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    primary_email = next((e.get("value") for e in payload.emails if e.get("value")), None)
    if not primary_email:
        raise HTTPException(status_code=400, detail="SCIM user requires at least one email.")
    if db.query(User).filter((User.username == payload.userName) | (User.email == primary_email)).first():
        raise HTTPException(status_code=409, detail="SCIM user already exists.")
    role_val = (payload.roles[0].get("value") if payload.roles else "viewer") or "viewer"
    valid_roles = {r.value for r in UserRole}
    if role_val not in valid_roles:
        role_val = "viewer"
    temp_pwd = uuid.uuid4().hex  # Force change on first local login if ever used
    user = User(
        email=primary_email,
        username=payload.userName,
        full_name=payload.displayName or payload.userName,
        hashed_password=get_password_hash(temp_pwd),
        role=role_val,
        is_active=payload.active,
        account_status="active" if payload.active else "suspended",
        must_change_password=True,
        external_idp_id=payload.externalId or f"scim-{uuid.uuid4().hex[:10]}",
        provisioned_via="scim_v2",
        onboarding_step="verify",
    )
    db.add(user)
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or "scim_client",
        actor_role=current_user.get("role", "admin"),
        action="IAM_SCIM_USER_PROVISIONED",
        resource_type="USER",
        resource_id=user.username,
        details=f"SCIM 2.0 provisioned {user.username} role={role_val} active={payload.active}",
    )
    db.commit()
    db.refresh(user)
    return build_scim_user_resource(user)


@router.patch("/scim/v2/Users/{user_id}")
def scim_patch_user(
    user_id: int,
    payload: SCIMUserPatch,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="SCIM user not found.")
    if payload.displayName:
        user.full_name = payload.displayName
    if payload.role and payload.role in {r.value for r in UserRole}:
        user.role = payload.role
    if payload.active is not None:
        user.is_active = payload.active
        user.account_status = "active" if payload.active else "deprovisioned"
        if not payload.active:
            revoke_all_user_sessions(db, user.id, reason="scim_offboarding")
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or "scim_client",
        actor_role=current_user.get("role", "admin"),
        action="IAM_SCIM_USER_PATCHED",
        resource_type="USER",
        resource_id=user.username,
        details=f"active={user.is_active} role={user.role}",
    )
    db.commit()
    profile_cache.invalidate_user(user.id)
    return build_scim_user_resource(user)


# ── 5. Async Background Worker Queue ────────────────────────────────────────────

@router.get("/jobs")
def list_async_jobs(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:read")),
):
    rows = db.query(ProfileAsyncJob).order_by(ProfileAsyncJob.id.desc()).limit(25).all()
    return [
        {
            "id": r.id,
            "job_code": r.job_code,
            "job_type": r.job_type,
            "target_ref": r.target_ref,
            "status": r.status,
            "attempts": r.attempts,
            "duration_ms": r.duration_ms,
            "result_summary": r.result_summary,
            "created_by": r.created_by,
            "completed_at": r.completed_at.isoformat() if r.completed_at else None,
        }
        for r in rows
    ]


@router.post("/jobs", status_code=status.HTTP_202_ACCEPTED)
def enqueue_async_job(
    payload: AsyncJobCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    job = create_async_job(
        db=db,
        job_type=payload.job_type,
        target_ref=payload.target_ref,
        created_by=current_user.get("username") or "admin",
    )
    if payload.run_inline:
        job = execute_async_job_sync(db, job.id) or job
    else:
        background_tasks.add_task(_run_job_bg, job.id)
    return {
        "job_code": job.job_code,
        "job_type": job.job_type,
        "status": job.status,
        "target_ref": job.target_ref,
        "result_summary": job.result_summary,
    }


def _run_job_bg(job_id: int) -> None:
    from app.core.database import SessionLocal
    bg_db = SessionLocal()
    try:
        execute_async_job_sync(bg_db, job_id)
    finally:
        bg_db.close()


# ── 6. Retention, DAU/MAU & Segment Friction Analytics ─────────────────────────

@router.get("/analytics/segments")
def get_segment_analytics(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:read")),
):
    return build_segment_analytics(db)
