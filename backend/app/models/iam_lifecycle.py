"""Enterprise IAM Lifecycle Models (v2027.44).

Covers:
- Fine-grained per-user permission overrides (allow/deny exceptions over RBAC base roles)
- Centralized SSO / OIDC / SAML & SCIM 2.0 Identity Provider configurations
- Asynchronous background job queue (SCIM sync, security email, permission reindex)
- Externalizable session tracking (Redis-backed when configured, DB/memory fallback)
"""

from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String, Text

from app.core.time_utils import utc_now_naive
from app.models.base import BaseModel


class UserPermissionOverride(BaseModel):
    """Fine-grained RBAC exception (allow or deny) scoped to a feature or resource pattern."""

    __tablename__ = "user_permission_overrides"

    user_id = Column(Integer, index=True, nullable=False)
    permission_key = Column(String(80), index=True, nullable=False)  # e.g., approvals:decide, assets:remediate
    resource_scope = Column(String(160), default="*")  # e.g., *, org:ORG-CORP-01, asset:WEB-LEGACY-PORTAL-04
    effect = Column(String(10), nullable=False, default="allow")  # allow | deny (deny always wins)
    reason = Column(String(255), nullable=False)
    expires_at = Column(DateTime, nullable=True)
    granted_by = Column(String(100), nullable=False, default="admin")
    is_active = Column(Boolean, default=True, index=True)


class SSOIdentityProvider(BaseModel):
    """Enterprise SSO (OIDC / SAML 2.0) & SCIM 2.0 directory integration metadata."""

    __tablename__ = "sso_identity_providers"

    idp_code = Column(String(50), unique=True, index=True, nullable=False)
    name = Column(String(140), nullable=False)
    protocol = Column(String(20), nullable=False, default="oidc")  # oidc | saml
    issuer_url = Column(String(300), nullable=False)
    client_id = Column(String(180), nullable=True)
    scim_enabled = Column(Boolean, default=True)
    scim_base_path = Column(String(160), default="/api/v1/iam/scim/v2")
    group_role_map_json = Column(Text, default="{}")
    status = Column(String(30), default="active")  # active | paused | draft
    auto_provision = Column(Boolean, default=True)
    auto_deprovision_orphans = Column(Boolean, default=True)
    synced_users_count = Column(Integer, default=0)
    last_sync_at = Column(DateTime, nullable=True)


class ProfileAsyncJob(BaseModel):
    """Persistent async worker queue for heavy identity operations."""

    __tablename__ = "profile_async_jobs"

    job_code = Column(String(50), unique=True, index=True, nullable=False)
    job_type = Column(String(50), index=True, nullable=False)  # scim_directory_sync | security_email | permission_reindex
    target_ref = Column(String(160), default="global")
    status = Column(String(20), index=True, default="queued")  # queued | running | completed | failed
    attempts = Column(Integer, default=0)
    duration_ms = Column(Float, nullable=True)
    payload_json = Column(Text, default="{}")
    result_summary = Column(Text, nullable=True)
    created_by = Column(String(100), default="admin")
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)


class UserSessionRecord(BaseModel):
    """Session inventory for reversible revocation, auditability & stateless Redis offloading."""

    __tablename__ = "user_session_records"

    jti = Column(String(96), unique=True, index=True, nullable=False)
    user_id = Column(Integer, index=True, nullable=False)
    username = Column(String(100), index=True, nullable=False)
    role = Column(String(50), nullable=False)
    auth_method = Column(String(30), default="password")  # password | passkey | sso_oidc | sso_saml
    ip_address = Column(String(64), default="127.0.0.1")
    user_agent = Column(String(255), nullable=True)
    status = Column(String(20), index=True, default="active")  # active | revoked | expired
    revoked_reason = Column(String(160), nullable=True)
    last_seen_at = Column(DateTime, default=utc_now_naive)
    expires_at = Column(DateTime, nullable=True)
