from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class DeviceCreate(BaseModel):
    user_principal: str
    device_id: str
    device_name: str
    os_version: str
    passkey_enabled: bool = True
    trust_score: float = Field(default=90.0, ge=0.0, le=100.0)
    is_compliant: bool = True
    conditional_access_status: str = "Granted"


class DeviceTrustUpdate(BaseModel):
    is_compliant: bool
    conditional_access_status: str
    trust_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)


class DeviceResponse(BaseModel):
    id: int
    user_principal: str
    device_id: str
    device_name: str
    os_version: str
    passkey_enabled: bool
    trust_score: float
    is_compliant: bool
    conditional_access_status: str
    last_verified: datetime

    model_config = {"from_attributes": True}


class IncidentCreate(BaseModel):
    incident_number: str
    title: str
    severity: str = "High"
    source_system: str = "Wazuh SIEM"
    affected_asset: str
    mitre_technique: Optional[str] = None
    description: str


class IncidentActionRequest(BaseModel):
    status: str # Triage, Containment, Recovery, Closed
    containment_action: Optional[str] = None
    recovery_notes: Optional[str] = None
    playbook_executed: Optional[str] = None


class IncidentResponse(BaseModel):
    id: int
    incident_number: str
    title: str
    severity: str
    status: str
    source_system: str
    affected_asset: str
    mitre_technique: Optional[str] = None
    description: str
    containment_action: Optional[str] = None
    recovery_notes: Optional[str] = None
    playbook_executed: Optional[str] = None
    assigned_analyst: str
    created_at: datetime

    model_config = {"from_attributes": True}


class DetectionRuleCreate(BaseModel):
    rule_id: str
    name: str
    category: str = "SIEM & XDR"
    mitre_mapping: str
    severity: str = "High"
    query_syntax: str
    tuning_status: str = "Tuned & Active"
    false_positive_rate: float = Field(default=1.0, ge=0.0, le=100.0)


class DetectionRuleUpdate(BaseModel):
    tuning_status: Optional[str] = None
    severity: Optional[str] = None
    false_positive_rate: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    query_syntax: Optional[str] = None


class DetectionRuleResponse(BaseModel):
    id: int
    rule_id: str
    name: str
    category: str
    mitre_mapping: str
    severity: str
    query_syntax: str
    tuning_status: str
    false_positive_rate: float

    model_config = {"from_attributes": True}


class ThreatIntelCreate(BaseModel):
    ioc_type: str # IP, Domain, SHA256, Hash, URL
    value: str
    threat_actor: str = "Unknown"
    confidence_score: float = Field(default=90.0, ge=0.0, le=100.0)
    source_feed: str = "OpenCTI / MISP"
    tags: str = "Active"
    is_blocked: bool = True


class ThreatIntelResponse(BaseModel):
    id: int
    ioc_type: str
    value: str
    threat_actor: str
    confidence_score: float
    source_feed: str
    tags: str
    is_blocked: bool

    model_config = {"from_attributes": True}
