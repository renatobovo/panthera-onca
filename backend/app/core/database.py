import os
from pathlib import Path
from typing import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from app.core.config import settings

connect_args = {}
engine_kwargs = {"pool_pre_ping": True, "echo": False}
is_sqlite = settings.DATABASE_URL.startswith("sqlite")
if is_sqlite:
    connect_args["check_same_thread"] = False
else:
    # Enterprise PostgreSQL / TimescaleDB connection pooling for high-volume ingest
    engine_kwargs.update({
        "pool_size": settings.DB_POOL_SIZE,
        "max_overflow": settings.DB_MAX_OVERFLOW,
        "pool_recycle": settings.DB_POOL_RECYCLE_SECONDS,
        "pool_timeout": 30,
        "pool_use_lifo": True,
    })

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    **engine_kwargs,
)


def ensure_performance_indexes() -> None:
    """Idempotently creates high-volume time-series composite indexes and additive columns on existing DBs."""
    statements = [
        # Additive schema migrations for CUI Classification & SBOM Signature Verification (SQLite + PostgreSQL safe)
        "ALTER TABLE ingestion_records ADD COLUMN data_classification VARCHAR(20) DEFAULT 'Internal'",
        "ALTER TABLE ingestion_records ADD COLUMN artifact_sha256 VARCHAR(64)",
        "ALTER TABLE ingestion_records ADD COLUMN signature_status VARCHAR(30) DEFAULT 'not_applicable'",
        "ALTER TABLE ingestion_records ADD COLUMN signature_algorithm VARCHAR(40)",
        "ALTER TABLE ingestion_records ADD COLUMN signer_fingerprint VARCHAR(80)",
        "ALTER TABLE ingestion_records ADD COLUMN signature_details TEXT",
        "ALTER TABLE devsecops_pipeline_runs ADD COLUMN data_classification VARCHAR(20) DEFAULT 'Internal'",
        "ALTER TABLE devsecops_pipeline_runs ADD COLUMN artifact_sha256 VARCHAR(64)",
        "ALTER TABLE devsecops_pipeline_runs ADD COLUMN signature_status VARCHAR(30) DEFAULT 'unsigned'",
        "ALTER TABLE devsecops_pipeline_runs ADD COLUMN signer_fingerprint VARCHAR(80)",
        "ALTER TABLE ctem_assets ADD COLUMN data_classification VARCHAR(20) DEFAULT 'Internal'",
        # High-volume time-series & classification indexes
        "CREATE INDEX IF NOT EXISTS ix_ocsf_severity_id ON ocsf_security_events (severity_id)",
        "CREATE INDEX IF NOT EXISTS ix_ocsf_category_id ON ocsf_security_events (category_id)",
        "CREATE INDEX IF NOT EXISTS ix_ocsf_actor_principal ON ocsf_security_events (actor_principal)",
        "CREATE INDEX IF NOT EXISTS ix_ocsf_created_at ON ocsf_security_events (created_at)",
        "CREATE INDEX IF NOT EXISTS ix_ocsf_sev_created ON ocsf_security_events (severity_id, created_at)",
        "CREATE INDEX IF NOT EXISTS ix_ocsf_actor_created ON ocsf_security_events (actor_principal, created_at)",
        "CREATE INDEX IF NOT EXISTS ix_audit_created_at ON audit_logs (created_at)",
        "CREATE INDEX IF NOT EXISTS ix_audit_res_created ON audit_logs (resource_type, created_at)",
        "CREATE INDEX IF NOT EXISTS ix_audit_actor_created ON audit_logs (actor_username, created_at)",
        "CREATE INDEX IF NOT EXISTS ix_incidents_sev_status ON security_incidents (severity, status)",
        "CREATE INDEX IF NOT EXISTS ix_agent_logs_exec_at ON agent_execution_logs (executed_at)",
        "CREATE INDEX IF NOT EXISTS ix_ingest_classification ON ingestion_records (data_classification)",
        "CREATE INDEX IF NOT EXISTS ix_dso_classification ON devsecops_pipeline_runs (data_classification)",
        "CREATE INDEX IF NOT EXISTS ix_ctem_classification ON ctem_assets (data_classification)",
        # Additive IAM Lifecycle, SCIM/SSO & CDN Avatar metadata columns on users (v2027.44)
        "ALTER TABLE users ADD COLUMN account_status VARCHAR(30) DEFAULT 'active'",
        "ALTER TABLE users ADD COLUMN suspended_reason VARCHAR(255)",
        "ALTER TABLE users ADD COLUMN must_change_password BOOLEAN DEFAULT 0",
        "ALTER TABLE users ADD COLUMN password_changed_at DATETIME",
        "ALTER TABLE users ADD COLUMN external_idp_id VARCHAR(160)",
        "ALTER TABLE users ADD COLUMN provisioned_via VARCHAR(30) DEFAULT 'local'",
        "ALTER TABLE users ADD COLUMN avatar_url VARCHAR(400)",
        "ALTER TABLE users ADD COLUMN avatar_object_key VARCHAR(240)",
        "ALTER TABLE users ADD COLUMN avatar_content_type VARCHAR(60)",
        "ALTER TABLE users ADD COLUMN avatar_updated_at DATETIME",
        "ALTER TABLE users ADD COLUMN onboarding_step VARCHAR(40) DEFAULT 'complete'",
        "CREATE INDEX IF NOT EXISTS ix_users_account_status ON users (account_status)",
        "CREATE INDEX IF NOT EXISTS ix_users_external_idp ON users (external_idp_id)",
    ]
    from sqlalchemy import text
    for stmt in statements:
        try:
            with engine.begin() as conn:
                conn.execute(text(stmt))
        except Exception:  # noqa: S110
            pass


def _harden_sqlite_file_permissions() -> None:
    if not is_sqlite or ":memory:" in settings.DATABASE_URL:
        return
    raw_path = settings.DATABASE_URL.replace("sqlite:///", "", 1)
    db_file = Path(raw_path)
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_file}{suffix}")
        if p.exists():
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass


if is_sqlite:
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=FULL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.execute("PRAGMA secure_delete=ON")
            cursor.execute("PRAGMA auto_vacuum=INCREMENTAL")
            # Performance tuning for analytical OCSF / Audit queries (zero durability loss)
            cursor.execute("PRAGMA cache_size=-65536")    # 64 MB page cache
            cursor.execute("PRAGMA mmap_size=268435456")  # 256 MB memory-mapped I/O
            cursor.execute("PRAGMA temp_store=MEMORY")
        finally:
            cursor.close()
    _harden_sqlite_file_permissions()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
