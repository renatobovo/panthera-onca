"""Production Operations Models: Encrypted Integration Credential Vault & Live Outbound Delivery Logs (v2027.57)."""

from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String, Text

from app.core.time_utils import utc_now_naive
from app.models.base import BaseModel


class IntegrationCredential(BaseModel):
    """Fernet AES-128-CBC + HMAC-SHA256 encrypted credentials for real external tool integrations.

    Plaintext secrets are NEVER returned via API, logged, or stored in audit details.
    """

    __tablename__ = "integration_credentials"

    credential_key = Column(String(80), unique=True, index=True, nullable=False)
    label = Column(String(140), nullable=False)
    provider_key = Column(String(60), index=True, nullable=False)  # e.g. wazuh, jira, servicenow, slack, okta, cisa_kev
    bound_target_type = Column(String(30), default="connector")  # connector | itsm | dispatch | feed | ai_provider
    bound_connector_key = Column(String(80), nullable=True, index=True)
    auth_scheme = Column(String(40), nullable=False, default="bearer")  # bearer | api_key | basic | oauth2_client_credentials | webhook_hmac
    header_name = Column(String(60), default="Authorization")
    token_url = Column(String(300), nullable=True)
    scopes = Column(String(200), nullable=True)
    encrypted_secret_blob = Column(Text, nullable=False)
    secret_fingerprint = Column(String(64), nullable=False)
    masked_preview = Column(String(40), nullable=False)
    rotation_days = Column(Integer, default=90)
    expires_at = Column(DateTime, nullable=True)
    rotated_at = Column(DateTime, default=utc_now_naive)
    last_used_at = Column(DateTime, nullable=True)
    last_test_status = Column(String(40), default="untested")  # untested | ok | error | dry_run
    last_test_message = Column(Text, nullable=True)
    status = Column(String(30), index=True, default="active")  # active | revoked
    created_by = Column(String(100), default="admin")


class LiveDeliveryLog(BaseModel):
    """Tamper-auditable receipts for real outbound HTTP probes, webhooks, ITSM syncs & feed pulls."""

    __tablename__ = "live_delivery_logs"

    delivery_id = Column(String(64), unique=True, index=True, nullable=False)
    channel_type = Column(String(40), index=True, nullable=False)  # connector_probe | webhook | itsm_sync | feed_pull
    provider_format = Column(String(40), default="generic")  # slack | teams | pagerduty | discord | hmac_webhook | jira | servicenow | cisa_kev | rest
    target_url = Column(String(360), nullable=False)
    credential_key = Column(String(80), nullable=True, index=True)
    delivery_mode = Column(String(30), index=True, default="dry_run")  # live_http | dry_run | blocked_ssrf | error
    success = Column(Boolean, default=False)
    http_status = Column(Integer, nullable=True)
    latency_ms = Column(Float, default=0.0)
    hmac_signature_prefix = Column(String(32), nullable=True)
    response_snippet = Column(Text, nullable=True)
    actor_username = Column(String(100), default="admin")
    executed_at = Column(DateTime, default=utc_now_naive, index=True)
