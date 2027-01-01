from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text

from app.core.time_utils import utc_now_naive
from app.models.base import BaseModel


class User(BaseModel):
    __tablename__ = "users"

    email = Column(String(100), unique=True, index=True, nullable=False)
    username = Column(String(100), unique=True, index=True, nullable=False)
    full_name = Column(String(150), nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(50), default="ciso_grc", nullable=False)
    department = Column(String(100), default="Information Security")
    preferred_language = Column(String(10), default="pt-BR")  # pt-BR, en-US, es-ES
    timezone = Column(String(64), default="America/Sao_Paulo")
    is_active = Column(Boolean, default=True)
    mfa_enabled = Column(Boolean, default=True)
    passkey_registered = Column(Boolean, default=True)
    failed_login_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime, nullable=True)
    last_login = Column(DateTime, default=utc_now_naive)


class AuditLog(BaseModel):
    __tablename__ = "audit_logs"

    actor_username = Column(String(100), index=True, nullable=False)
    actor_role = Column(String(50), default="unknown")
    action = Column(String(100), index=True, nullable=False)
    resource_type = Column(String(50), index=True, nullable=False)
    resource_id = Column(String(100), nullable=True)
    details = Column(Text, nullable=True)
    ip_address = Column(String(50), default="127.0.0.1")
    http_method = Column(String(10), nullable=True)
    endpoint_path = Column(String(255), nullable=True)
    status_code = Column(Integer, nullable=True)
    user_agent = Column(String(255), nullable=True)
    previous_hash = Column(String(64), nullable=True)
    event_hash = Column(String(64), nullable=True, index=True)
