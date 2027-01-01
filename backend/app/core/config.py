import logging
import os
from typing import List, Optional, Union

from pydantic import field_validator
from pydantic_settings import BaseSettings

logger = logging.getLogger("panthera_onca.config")

DEFAULT_DEV_SECRET = "panthera-onca-super-secret-key-for-local-dev-2027"


class Settings(BaseSettings):
    PROJECT_NAME: str = "Panthera onca - Cyber Security Cockpit"
    VERSION: str = "2027.2.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True

    SERVER_HOST: str = "127.0.0.1"
    SERVER_PORT: int = 8000
    CORS_ORIGINS: List[str] = [
        "http://127.0.0.1:3000",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ]

    SECRET_KEY: str = DEFAULT_DEV_SECRET
    ALGORITHM: str = "HS256"
    JWT_ISSUER: str = "panthera-onca-auth"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480

    # Demo mode allows unauthenticated access for local dev / standalone cockpit demos.
    # In production, default is strictly False unless explicitly overridden.
    ALLOW_DEMO_MODE: Optional[bool] = None

    DATABASE_URL: str = "sqlite:///./panthera_onca.db"

    CISA_KEV_FEED_URL: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    EPSS_API_URL: str = "https://api.first.org/data/v1/epss"

    # Optional HMAC shared secret to authenticate inbound ITSM webhooks (X-Panthera-Signature / X-Webhook-Secret)
    ITSM_WEBHOOK_SECRET: Optional[str] = None

    # Rate limiting defaults (requests per minute per client IP on API routes)
    # Uses Redis automatically when REDIS_URL is configured and reachable; otherwise in-memory.
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_PER_MINUTE: int = 600
    REDIS_URL: Optional[str] = None

    # HTTP payload guard (mitigates OOM DoS on ingestion/API endpoints)
    MAX_REQUEST_BODY_BYTES: int = 10 * 1024 * 1024  # 10 MB

    # Enterprise PostgreSQL connection pool sizing (ignored on SQLite)
    DB_POOL_SIZE: int = 20
    DB_MAX_OVERFLOW: int = 30
    DB_POOL_RECYCLE_SECONDS: int = 1800

    # Telemetry retention defaults (Hot tier)
    TELEMETRY_RETENTION_DAYS: int = 90
    AUDIT_RETENTION_DAYS: int = 365

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: Union[str, List[str]]) -> List[str]:
        if isinstance(v, str):
            v_strip = v.strip()
            if v_strip.startswith("["):
                import json
                return json.loads(v_strip)
            return [item.strip() for item in v_strip.split(",") if item.strip()]
        return v

    @property
    def demo_mode_enabled(self) -> bool:
        if self.ALLOW_DEMO_MODE is not None:
            return self.ALLOW_DEMO_MODE
        return self.ENVIRONMENT.lower() != "production"

    def production_readiness_issues(self) -> List[str]:
        """Return concrete production hardening gaps without ever leaking secret values."""
        issues: List[str] = []
        if self.SECRET_KEY == DEFAULT_DEV_SECRET or len(self.SECRET_KEY) < 32:
            issues.append("SECRET_KEY is default or shorter than 32 characters.")
        if self.demo_mode_enabled:
            issues.append("ALLOW_DEMO_MODE is enabled (must be False in production).")
        if self.DATABASE_URL.startswith("sqlite"):
            issues.append("DATABASE_URL uses SQLite (use PostgreSQL 16+ with RLS for multi-worker production).")
        if not os.environ.get("PANTHERA_VAULT_KEY"):
            issues.append("PANTHERA_VAULT_KEY is unset (recommended dedicated vault key separate from SECRET_KEY).")
        if not self.REDIS_URL:
            issues.append("REDIS_URL is unset (using single-worker memory store for rate-limit & JWT revocation).")
        return issues

    def validate_security(self) -> None:
        if self.ENVIRONMENT.lower() == "production":
            for issue in self.production_readiness_issues():
                logger.warning(f"SECURITY WARNING [production]: {issue}")

    model_config = {
        "env_file": ".env",
        "extra": "allow"
    }


settings = Settings()
settings.validate_security()
