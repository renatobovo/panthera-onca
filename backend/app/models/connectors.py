from sqlalchemy import Column, DateTime, Float, Integer, String, Text

from app.core.time_utils import utc_now_naive
from app.models.base import BaseModel


class SecurityConnector(BaseModel):
    __tablename__ = "security_connectors"

    connector_key = Column(String(50), unique=True, index=True, nullable=False) # e.g. wazuh, entra_id, teleport, zap, etc.
    name = Column(String(100), nullable=False)
    pillar = Column(String(50), default="Defensive Security") # GRC, Defensive Security, Offensive Security, Secure Architecture, Threat Intelligence
    category = Column(String(50), nullable=False) # Identity Fabric, SIEM/XDR, SOAR, DAST, CTEM, CAASM, Policy-as-Code
    tool_type = Column(String(30), default="Open-Source") # Open-Source, Enterprise / Proprietary, Federal Feed
    endpoint_url = Column(String(255), nullable=True)
    protocol = Column(String(30), default="REST / HTTPS") # REST / HTTPS, GraphQL, Webhook, Syslog / OCSF, STIX/TAXII 2.1, gRPC
    auth_type = Column(String(30), default="Bearer Token") # API Key, Bearer Token, OAuth 2.0 / mTLS, FIDO2 / WebAuthn, None
    api_key_masked = Column(String(100), default="po_live_••••••••••••••")
    status = Column(String(30), default="Connected") # Connected, Syncing, Degraded, Offline
    latency_ms = Column(Float, default=14.5)
    version = Column(String(50), default="2027.1-live")
    sync_frequency_minutes = Column(Integer, default=15)
    last_sync_time = Column(DateTime, default=utc_now_naive)
    records_synced_count = Column(Integer, default=1250)
    health_details = Column(Text, default="Operational - Live Telemetry Stream Verified")
    last_payload_summary = Column(Text, default='{"status": 200, "message": "Telemetry heartbeat OK", "schema": "OCSF v1.2"}')
