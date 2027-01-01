from sqlalchemy import Boolean, Column, DateTime, Float, String, Text

from app.core.time_utils import utc_now_naive
from app.models.base import BaseModel


class IdentityDevice(BaseModel):
    __tablename__ = "identity_devices"

    user_principal = Column(String(100), index=True, nullable=False)
    device_id = Column(String(100), unique=True, index=True, nullable=False)
    device_name = Column(String(150), nullable=False)
    os_version = Column(String(50), nullable=False)
    passkey_enabled = Column(Boolean, default=True) # FIDO2 / WebAuthn
    trust_score = Column(Float, default=100.0) # 0 to 100
    is_compliant = Column(Boolean, default=True)
    conditional_access_status = Column(String(50), default="Granted") # Granted, Blocked, MFA_Required
    last_verified = Column(DateTime, default=utc_now_naive)

class SecurityIncident(BaseModel):
    __tablename__ = "security_incidents"

    incident_number = Column(String(50), unique=True, index=True, nullable=False)
    title = Column(String(255), nullable=False)
    severity = Column(String(20), index=True, default="High") # Critical, High, Medium, Low
    status = Column(String(30), index=True, default="Triage") # Triage, Containment, Recovery, Closed
    source_system = Column(String(100), default="Wazuh SIEM") # Wazuh, OpenSearch, CrowdStrike, Teleport
    affected_asset = Column(String(150), nullable=False)
    mitre_technique = Column(String(50), nullable=True) # e.g. T1059, T1110
    description = Column(Text, nullable=False)
    containment_action = Column(String(255), nullable=True) # Host Isolated, Account Revoked, IP Blocked
    recovery_notes = Column(Text, nullable=True)
    playbook_executed = Column(String(100), nullable=True) # e.g. Shuffle Playbook #04 - Ransomware Containment
    assigned_analyst = Column(String(100), default="SOC Blue Team")

class DetectionRule(BaseModel):
    __tablename__ = "detection_rules"

    rule_id = Column(String(50), unique=True, index=True, nullable=False) # e.g., SIGMA-2027-01
    name = Column(String(255), nullable=False)
    category = Column(String(50), default="SIEM & XDR")
    mitre_mapping = Column(String(50), nullable=False) # e.g., T1078, T1059
    severity = Column(String(20), default="High")
    query_syntax = Column(Text, nullable=False) # Sigma / OpenSearch query
    tuning_status = Column(String(30), default="Tuned & Active") # Needs Tuning, Tuned & Active, Disabled
    false_positive_rate = Column(Float, default=1.2) # percentage

class ThreatIntelIndicator(BaseModel):
    __tablename__ = "threat_intel_iocs"

    ioc_type = Column(String(30), index=True, nullable=False) # IP, Domain, SHA256, Hash, URL
    value = Column(String(255), unique=True, index=True, nullable=False)
    threat_actor = Column(String(100), default="Unknown / FIN7 / Lazarus")
    confidence_score = Column(Float, default=95.0) # 0 to 100
    source_feed = Column(String(100), default="OpenCTI / MISP")
    tags = Column(String(255), default="Ransomware, C2, Active")
    is_blocked = Column(Boolean, default=True)
