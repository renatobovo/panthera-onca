from enum import Enum
from typing import List, Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import settings
from app.core.security import decode_token

security_scheme = HTTPBearer(auto_error=False)


class UserRole(str, Enum):
    ADMIN = "admin"
    CISO = "ciso_grc"
    GRC_AUDITOR = "grc_auditor"
    BLUE_TEAM = "blue_team_soc"
    RED_TEAM = "red_team_offensive"
    SECURITY_ARCHITECT = "security_architect"
    IT_OPS_PEER = "it_ops_peer"
    VIEWER = "viewer"


ROLE_PERMISSIONS = {
    UserRole.ADMIN: ["*"],
    UserRole.CISO: [
        "grc:read", "grc:write", "dashboard:read", "architecture:read",
        "offensive:read", "defensive:read", "audit:read", "csma:read",
        "connectors:read", "users:read", "dispatch:send", "itsm:read", "itsm:write",
        "agents:read", "agents:run", "agents:configure"
    ],
    # Segregation of Duties: Independent Auditor can inspect EVERYTHING read-only
    # and review audit trails, but CANNOT modify technical controls, incidents, or users.
    UserRole.GRC_AUDITOR: [
        "dashboard:read", "grc:read", "defensive:read", "offensive:read",
        "architecture:read", "csma:read", "connectors:read", "audit:read",
        "users:read", "itsm:read", "agents:read"
    ],
    # Segregation of Duties: Blue Team controls detection/IR/SOAR/ITDR & ITSM escalation,
    # but CANNOT alter GRC compliance scores, Red Team pentest findings, or IAM roles.
    UserRole.BLUE_TEAM: [
        "defensive:read", "defensive:write", "defensive:contain",
        "dashboard:read", "grc:read", "connectors:read", "csma:read",
        "csma:write", "audit:read", "dispatch:send", "itsm:read", "itsm:write",
        "agents:read", "agents:run"
    ],
    # Segregation of Duties: Red Team runs pentest/CTEM/emulation/DevSecOps,
    # but CANNOT modify SOC containment, GRC scores, or Zero Trust enforcement.
    UserRole.RED_TEAM: [
        "offensive:read", "offensive:write", "offensive:emulate",
        "dashboard:read", "architecture:read", "connectors:read",
        "csma:read", "itsm:read", "itsm:write", "dispatch:send",
        "agents:read", "agents:run"
    ],
    # Segregation of Duties: Security Architect governs Zero Trust, SASE, AI Guardrails, PQC & CSMA/OPA,
    # but CANNOT close incidents, alter GRC scores, or administer IAM users.
    UserRole.SECURITY_ARCHITECT: [
        "architecture:read", "architecture:write", "grc:read",
        "defensive:read", "offensive:read", "dashboard:read",
        "csma:read", "csma:write", "connectors:read", "connectors:write",
        "audit:read", "itsm:read", "dispatch:send", "agents:read", "agents:run"
    ],
    # Business / IT Ops Peer: view posture summary and work on assigned ITSM tickets.
    UserRole.IT_OPS_PEER: [
        "dashboard:read", "itsm:read", "itsm:write", "grc:read", "agents:read"
    ],
    UserRole.VIEWER: [
        "dashboard:read", "grc:read", "defensive:read",
        "offensive:read", "architecture:read", "csma:read",
        "connectors:read", "itsm:read", "agents:read"
    ]
}

SUPPORTED_LANGUAGES = ["pt-BR", "en-US", "es-ES"]
SUPPORTED_TIMEZONES = [
    "America/Sao_Paulo",
    "UTC",
    "America/New_York",
    "America/Mexico_City",
    "Europe/Lisbon",
    "Europe/Madrid",
    "Europe/London",
    "Asia/Tokyo",
]


def get_current_user_token(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme)
) -> dict:
    if not credentials:
        if settings.demo_mode_enabled:
            # Opt-in developer/demo mode fallback only (disabled by default in production)
            return {
                "sub": "onca-ciso@panthera.sec",
                "role": UserRole.ADMIN.value,
                "permissions": ["*"],
                "username": "Panthera Lead Security Officer",
                "demo_mode": True,
            }
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide a valid Bearer JWT token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token_data = decode_token(credentials.credentials)
    if not token_data:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return token_data


def require_permission(required_perm: str):
    def permission_checker(current_user: dict = Depends(get_current_user_token)):
        user_perms = current_user.get("permissions", [])
        if "*" in user_perms or required_perm in user_perms:
            return current_user
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permission denied. Required: {required_perm}"
        )
    return permission_checker


def require_roles(allowed_roles: List[UserRole]):
    allowed = {r.value for r in allowed_roles}

    def role_checker(current_user: dict = Depends(get_current_user_token)):
        role = current_user.get("role")
        if role == UserRole.ADMIN.value or role in allowed:
            return current_user
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{role}' is not authorized for this action."
        )
    return role_checker
