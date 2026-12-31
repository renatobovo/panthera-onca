import os
import logging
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
    # Note: for multi-worker/cluster production, replace in-memory buckets with Redis.
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_PER_MINUTE: int = 600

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

    def validate_security(self) -> None:
        if self.ENVIRONMENT.lower() == "production":
            if self.SECRET_KEY == DEFAULT_DEV_SECRET or len(self.SECRET_KEY) < 32:
                logger.warning(
                    "SECURITY WARNING: Running in production with a default or short SECRET_KEY! "
                    "Set a strong random SECRET_KEY (>= 32 chars) via environment variables."
                )
            if self.demo_mode_enabled:
                logger.warning(
                    "SECURITY WARNING: ALLOW_DEMO_MODE is enabled in production. "
                    "Disable ALLOW_DEMO_MODE to enforce strict JWT authentication."
                )

    model_config = {
        "env_file": ".env",
        "extra": "allow"
    }


settings = Settings()
settings.validate_security()
