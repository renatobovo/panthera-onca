from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import (
    ROLE_PERMISSIONS,
    SUPPORTED_LANGUAGES,
    SUPPORTED_TIMEZONES,
    UserRole,
    require_permission,
)
from app.core.security import get_password_hash
from app.models.governance_ops import RoleDefinition
from app.models.users import User
from app.schemas.auth import RoleDefinitionUpdate, UserAdminUpdate, UserCreateRequest, UserResponse
from app.services.sod_service import append_chained_audit_log, evaluate_sod_matrix

router = APIRouter(prefix="/admin", tags=["IAM, Roles, Segregation of Duties & Settings"])


@router.get("/metadata")
def get_platform_metadata():
    return {
        "supported_languages": SUPPORTED_LANGUAGES,
        "supported_timezones": SUPPORTED_TIMEZONES,
        "system_roles": [r.value for r in UserRole],
    }


@router.get("/users", response_model=List[UserResponse])
def admin_list_users(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:read")),
):
    return db.query(User).order_by(User.id.asc()).all()


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def admin_create_user(
    payload: UserCreateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    if db.query(User).filter((User.email == payload.email) | (User.username == payload.username)).first():
        raise HTTPException(status_code=409, detail="User with this email or username already exists.")
    valid_roles = {r.value for r in UserRole}
    if payload.role not in valid_roles:
        raise HTTPException(status_code=400, detail=f"Invalid role. Allowed: {sorted(valid_roles)}")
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
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or current_user.get("sub", "admin"),
        actor_role=current_user.get("role", "admin"),
        action="IAM_USER_CREATED",
        resource_type="USER",
        resource_id=payload.username,
        details=f"Created user [{payload.username}] with role [{payload.role}].",
    )
    db.commit()
    db.refresh(user)
    return user


@router.put("/users/{user_id}", response_model=UserResponse)
def admin_update_user(
    user_id: int,
    payload: UserAdminUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    data = payload.model_dump(exclude_unset=True)
    if "role" in data:
        valid_roles = {r.value for r in UserRole}
        if data["role"] not in valid_roles:
            raise HTTPException(status_code=400, detail=f"Invalid role '{data['role']}'.")
        user.role = data["role"]
    if "preferred_language" in data and data["preferred_language"] not in SUPPORTED_LANGUAGES:
        raise HTTPException(status_code=400, detail=f"Unsupported language. Allowed: {SUPPORTED_LANGUAGES}")
    if "timezone" in data and data["timezone"] not in SUPPORTED_TIMEZONES:
        raise HTTPException(status_code=400, detail=f"Unsupported timezone. Allowed: {SUPPORTED_TIMEZONES}")
    if data.get("unlock_account"):
        user.failed_login_attempts = 0
        user.locked_until = None
    if data.get("new_password"):
        user.hashed_password = get_password_hash(data["new_password"])

    for field in ("full_name", "department", "preferred_language", "timezone", "is_active", "mfa_enabled", "passkey_registered"):
        if field in data:
            setattr(user, field, data[field])

    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or current_user.get("sub", "admin"),
        actor_role=current_user.get("role", "admin"),
        action="IAM_USER_UPDATED",
        resource_type="USER",
        resource_id=user.username,
        details=f"Updated user [{user.username}] role={user.role} active={user.is_active}.",
    )
    db.commit()
    db.refresh(user)
    return user


@router.delete("/users/{user_id}")
def admin_deactivate_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    user.is_active = False
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or current_user.get("sub", "admin"),
        actor_role=current_user.get("role", "admin"),
        action="IAM_USER_DEACTIVATED",
        resource_type="USER",
        resource_id=user.username,
        details=f"Deactivated user [{user.username}].",
    )
    db.commit()
    return {"success": True, "username": user.username, "is_active": False}


@router.get("/roles", response_model=List[dict])
def list_role_definitions(db: Session = Depends(get_db)):
    defs = db.query(RoleDefinition).order_by(RoleDefinition.role_key.asc()).all()
    if defs:
        return [
            {
                "role_key": r.role_key,
                "display_name": r.display_name,
                "description": r.description,
                "permissions": [p.strip() for p in (r.permissions_csv or "").split(",") if p.strip()],
                "incompatible_roles": [p.strip() for p in (r.incompatible_roles_csv or "").split(",") if p.strip()],
                "department_scope": r.department_scope,
                "is_system": r.is_system,
            }
            for r in defs
        ]
    return [
        {"role_key": role.value, "display_name": role.value, "permissions": perms, "incompatible_roles": [], "is_system": True}
        for role, perms in ROLE_PERMISSIONS.items()
    ]


@router.put("/roles/{role_key}")
def update_role_definition(
    role_key: str,
    payload: RoleDefinitionUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:write")),
):
    rdef = db.query(RoleDefinition).filter(RoleDefinition.role_key == role_key).first()
    if not rdef:
        raise HTTPException(status_code=404, detail=f"Role '{role_key}' not found.")
    if payload.display_name is not None:
        rdef.display_name = payload.display_name
    if payload.description is not None:
        rdef.description = payload.description
    if payload.department_scope is not None:
        rdef.department_scope = payload.department_scope
    if payload.permissions is not None:
        rdef.permissions_csv = ",".join(payload.permissions)
    if payload.incompatible_roles is not None:
        rdef.incompatible_roles_csv = ",".join(payload.incompatible_roles)

    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or current_user.get("sub", "admin"),
        actor_role=current_user.get("role", "admin"),
        action="IAM_ROLE_UPDATED",
        resource_type="ROLE",
        resource_id=role_key,
        details=f"Updated permissions/SoD for role [{role_key}].",
    )
    db.commit()
    return {"success": True, "role_key": role_key, "sod_matrix": evaluate_sod_matrix(db)}


@router.get("/sod-matrix")
def get_sod_matrix(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("users:read")),
):
    return evaluate_sod_matrix(db)
