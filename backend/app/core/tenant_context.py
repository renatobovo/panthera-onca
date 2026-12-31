"""Tenant Context Helper for Application-Layer & PostgreSQL RLS Isolation (v2027.36)."""

import contextvars
import re
from typing import Optional

from sqlalchemy import text
from sqlalchemy.orm import Session

_current_tenant: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("panthera_current_tenant", default=None)
_TENANT_RE = re.compile(r"^[A-Za-z0-9_-]{2,40}$")


def sanitize_tenant_code(code: Optional[str]) -> Optional[str]:
    if not code:
        return None
    cleaned = code.strip().upper()
    if not _TENANT_RE.match(cleaned):
        return None
    return cleaned


def set_current_tenant(code: Optional[str]) -> Optional[str]:
    cleaned = sanitize_tenant_code(code)
    _current_tenant.set(cleaned)
    return cleaned


def get_current_tenant() -> Optional[str]:
    return _current_tenant.get()


def apply_postgres_rls_session(db: Session, tenant_code: Optional[str] = None) -> bool:
    """Apply `SET LOCAL app.current_tenant` when running on PostgreSQL with RLS policies.

    Parameterized and regex-validated (zero SQL injection risk). Graceful no-op on SQLite.
    """
    bind = db.get_bind()
    dialect = bind.dialect.name if bind is not None else "sqlite"
    if dialect != "postgresql":
        return False
    code = sanitize_tenant_code(tenant_code or get_current_tenant())
    if not code:
        return False
    db.execute(text("SELECT set_config('app.current_tenant', :tenant, true)"), {"tenant": code})
    return True
