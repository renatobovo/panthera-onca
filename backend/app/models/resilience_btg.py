from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text

from app.core.time_utils import utc_now_naive
from app.models.base import BaseModel


class EncryptedBackupRecord(BaseModel):
    """Immutable, Fernet-encrypted, SHA-256-sealed database backup manifest."""
    __tablename__ = "encrypted_backup_records"

    backup_id = Column(String(60), unique=True, index=True, nullable=False)
    file_path = Column(Text, nullable=False)
    size_bytes = Column(Integer, default=0)
    plaintext_sha256 = Column(String(64), nullable=False)
    ciphertext_sha256 = Column(String(64), nullable=False)
    encryption_algo = Column(String(100), nullable=False)
    is_immutable = Column(Boolean, default=True)
    last_verified_status = Column(String(30), default="Pending")  # Verified, Failed, Pending
    last_verified_at = Column(DateTime, nullable=True)
    last_verification_message = Column(Text, nullable=True)
    created_by = Column(String(100), default="system")


class BreakGlassSession(BaseModel):
    """Justified, time-bound, auditable emergency privileged access session."""
    __tablename__ = "break_glass_sessions"

    session_code = Column(String(40), unique=True, index=True, nullable=False)
    requested_by = Column(String(100), nullable=False)
    approver_alias = Column(String(100), nullable=True)
    emergency_scope = Column(String(60), nullable=False)  # emergency_admin, emergency_soc_contain, emergency_iam_recovery
    justification = Column(Text, nullable=False)
    linked_incident = Column(String(60), nullable=False)
    token_sha256 = Column(String(64), nullable=False)  # Plaintext shown ONLY once on activation
    ttl_minutes = Column(Integer, default=30)
    status = Column(String(20), default="Active")  # Active, Revoked, Expired
    activated_at = Column(DateTime, default=utc_now_naive)
    expires_at = Column(DateTime, nullable=False)
    revoked_at = Column(DateTime, nullable=True)
    revoked_by = Column(String(100), nullable=True)
