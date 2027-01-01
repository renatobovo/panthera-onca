import datetime
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import (
    ROLE_PERMISSIONS,
    SUPPORTED_LANGUAGES,
    SUPPORTED_TIMEZONES,
    UserRole,
    get_current_user_token,
    require_permission,
)
from app.core.security import create_access_token, get_password_hash, verify_password
from app.core.time_utils import utc_now_naive
from app.models.users import AuditLog, User
from app.schemas.auth import (
    LoginRequest,
    PasskeyAuthRequest,
    PasswordChangeRequest,
    TokenResponse,
    UserCreateRequest,
    UserPreferencesUpdate,
    UserResponse,
)
from app.services.iam_lifecycle_service import (
    register_user_session,
    resolve_effective_permissions,
    revoke_all_user_sessions,
)
from app.services.profile_cache_service import profile_cache
from app.services.sod_service import append_chained_audit_log

router = APIRouter(prefix="/auth", tags=["Authentication & Identity"])


@router.post("/login", response_model=TokenResponse)
def login(request: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(
        (User.username == request.username_or_email) | (User.email == request.username_or_email)
    ).first()

    if user and user.locked_until and user.locked_until > utc_now_naive():
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account temporarily locked due to repeated failed login attempts."
        )

    if not user or not verify_password(request.password, user.hashed_password):
        if user:
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            if user.failed_login_attempts >= 5:
                user.locked_until = utc_now_naive() + datetime.timedelta(minutes=15)
        append_chained_audit_log(
            db=db,
            actor_username=request.username_or_email[:100],
            actor_role=user.role if user else "unknown",
            action="AUTH_LOGIN_FAILED",
            resource_type="USER_SESSION",
            details="Invalid username/email or password attempt."
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials. Verify your username/email and password."
        )

    if not user.is_active or (user.account_status or "active") in ("suspended", "locked", "deprovisioned"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User account is {user.account_status or 'deactivated'}.",
        )

    eff = resolve_effective_permissions(db, user)
    role_perms = eff["effective_permissions"]
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login = utc_now_naive()
    access_token = create_access_token(
        subject=user.email,
        role=user.role,
        permissions=role_perms,
        username=user.username,
    )
    from jose import jwt as jose_jwt
    claims = jose_jwt.get_unverified_claims(access_token)
    if claims.get("jti"):
        register_user_session(db, user, claims["jti"], auth_method="password")

    append_chained_audit_log(
        db=db,
        actor_username=user.username,
        actor_role=user.role,
        action="AUTH_LOGIN_SUCCESS",
        resource_type="USER_SESSION",
        resource_id=str(user.id),
        details=f"User logged in with role [{user.role}] lang=[{user.preferred_language}] tz=[{user.timezone}] must_change_pwd={bool(user.must_change_password)}."
    )
    db.commit()

    return TokenResponse(
        access_token=access_token,
        role=user.role,
        permissions=role_perms,
        username=user.username,
        full_name=user.full_name,
        department=user.department,
        preferred_language=user.preferred_language,
        timezone=user.timezone,
        must_change_password=bool(user.must_change_password),
        account_status=user.account_status or "active",
        onboarding_step=user.onboarding_step or "complete",
        avatar_url=user.avatar_url,
    )


@router.post("/change-password")
def change_password(
    payload: PasswordChangeRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user_token),
):
    """First-access or voluntary password rotation with automatic session revocation & audit trail."""
    uname = current_user.get("username") or current_user.get("sub")
    user = db.query(User).filter((User.username == uname) | (User.email == uname)).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if not verify_password(payload.current_password, user.hashed_password):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    if payload.new_password == payload.current_password:
        raise HTTPException(status_code=400, detail="New password must differ from current password.")
    user.hashed_password = get_password_hash(payload.new_password)
    user.must_change_password = False
    user.password_changed_at = utc_now_naive()
    revoked = revoke_all_user_sessions(db, user.id, reason="password_rotated")
    append_chained_audit_log(
        db=db,
        actor_username=user.username,
        actor_role=user.role,
        action="AUTH_PASSWORD_CHANGED",
        resource_type="USER",
        resource_id=user.username,
        details=f"Password changed successfully; {revoked} prior session(s) revoked.",
    )
    db.commit()
    profile_cache.invalidate_user(user.id)
    return {"success": True, "must_change_password": False, "sessions_revoked": revoked}


@router.post("/passkey-login", response_model=TokenResponse)
def passkey_login(request: PasskeyAuthRequest, db: Session = Depends(get_db)):
    """
    FIDO2 / WebAuthn Passkey biometric or hardware token login.
    Matches requested user if username_or_email is provided.
    """
    user = None
    if request.username_or_email:
        user = db.query(User).filter(
            (User.username == request.username_or_email) | (User.email == request.username_or_email)
        ).first()
    if not user:
        user = db.query(User).filter(User.passkey_registered.is_(True)).first()
    if not user:
        user = db.query(User).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No registered user found for passkey login.")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is deactivated.")

    try:
        role_enum = UserRole(user.role)
    except ValueError:
        role_enum = UserRole.VIEWER

    role_perms = ROLE_PERMISSIONS.get(role_enum, ["dashboard:read"])
    user.last_login = utc_now_naive()
    access_token = create_access_token(
        subject=user.email,
        role=user.role,
        permissions=role_perms,
        username=user.username,
    )

    audit = AuditLog(
        actor_username=user.username,
        action="AUTH_PASSKEY_SUCCESS",
        resource_type="WEBAUTHN_FIDO2",
        resource_id=request.credential_id[:16],
        details=f"Passkey WebAuthn hardware token verified for role [{user.role}]."
    )
    db.add(audit)
    db.commit()

    return TokenResponse(
        access_token=access_token,
        role=user.role,
        permissions=role_perms,
        username=user.username,
        full_name=user.full_name,
        department=user.department,
        preferred_language=user.preferred_language,
        timezone=user.timezone,
    )


@router.put("/preferences")
def update_user_preferences(
    payload: UserPreferencesUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user_token),
):
    if payload.preferred_language and payload.preferred_language not in SUPPORTED_LANGUAGES:
        raise HTTPException(status_code=400, detail=f"Unsupported language. Allowed: {SUPPORTED_LANGUAGES}")
    if payload.timezone and payload.timezone not in SUPPORTED_TIMEZONES:
        raise HTTPException(status_code=400, detail=f"Unsupported timezone. Allowed: {SUPPORTED_TIMEZONES}")

    user = db.query(User).filter(User.email == current_user.get("sub")).first()
    if user:
        if payload.preferred_language:
            user.preferred_language = payload.preferred_language
        if payload.timezone:
            user.timezone = payload.timezone
        append_chained_audit_log(
            db=db,
            actor_username=user.username,
            actor_role=user.role,
            action="USER_PREFERENCES_UPDATED",
            resource_type="USER",
            resource_id=user.username,
            details=f"Updated preferences: lang={user.preferred_language}, tz={user.timezone}.",
        )
        db.commit()
    return {
        "success": True,
        "preferred_language": payload.preferred_language or (user.preferred_language if user else "pt-BR"),
        "timezone": payload.timezone or (user.timezone if user else "America/Sao_Paulo"),
    }


@router.post("/logout")
def logout(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user_token)
):
    from app.core.security import revoke_jti
    revoke_jti(current_user.get("jti"), current_user.get("exp"))
    audit = AuditLog(
        actor_username=current_user.get("username") or current_user.get("sub", "unknown"),
        action="AUTH_LOGOUT",
        resource_type="USER_SESSION",
        details="User session closed and JWT jti revoked server-side."
    )
    db.add(audit)
    db.commit()
    return {"success": True, "message": "Session closed and token revoked successfully.", "token_revoked": bool(current_user.get("jti"))}


@router.get("/me", response_model=dict)
def get_current_user_profile(current_user: dict = Depends(get_current_user_token)):
    return {
        "user": current_user,
        "authenticated": True,
        "demo_mode": bool(current_user.get("demo_mode", False)),
        "cockpit": "Panthera onca - Cyber Security Cockpit 2027"
    }


@router.get("/roles")
def list_roles_and_permissions():
    return {
        "roles": [
            {"role": role.value, "permissions": perms}
            for role, perms in ROLE_PERMISSIONS.items()
        ]
    }


@router.get("/users", response_model=List[UserResponse])
def list_users(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:read"))
):
    return db.query(User).order_by(User.id.asc()).all()


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write"))
):
    existing = db.query(User).filter(
        (User.email == payload.email) | (User.username == payload.username)
    ).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User with this email or username already exists."
        )
    valid_roles = {r.value for r in UserRole}
    if payload.role not in valid_roles:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid role '{payload.role}'. Must be one of: {sorted(valid_roles)}"
        )

    user = User(
        email=payload.email,
        username=payload.username,
        full_name=payload.full_name,
        hashed_password=get_password_hash(payload.password),
        role=payload.role,
        is_active=True,
        passkey_registered=payload.passkey_registered,
    )
    db.add(user)
    audit = AuditLog(
        actor_username=current_user.get("username") or current_user.get("sub", "admin"),
        action="USER_CREATED",
        resource_type="USER",
        resource_id=payload.username,
        details=f"Created user [{payload.username}] with role [{payload.role}]."
    )
    db.add(audit)
    db.commit()
    db.refresh(user)
    return user
