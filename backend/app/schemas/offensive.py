from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class PentestFindingCreate(BaseModel):
    finding_code: str
    title: str
    test_type: str = "Web & API"
    severity: str = "High"
    target_asset: str
    evidence_data: str
    risk_impact: str
    fix_guidance: str


class PentestRetestRequest(BaseModel):
    retesting_status: str # Open, Pending Retest, Retested & Verified, Failed Retest
    fix_notes: Optional[str] = None


class PentestFindingResponse(BaseModel):
    id: int
    finding_code: str
    title: str
    test_type: str
    severity: str
    target_asset: str
    evidence_data: str
    risk_impact: str
    fix_guidance: str
    retesting_status: str
    retested_at: Optional[datetime] = None
    tester_alias: str

    model_config = {"from_attributes": True}


class AdversaryEmulationCreate(BaseModel):
    emulation_id: str
    adversary_name: str
    mitre_attack_version: str = "v20"
    technique_id: str
    technique_name: str
    tactic: str
    execution_status: str = "Executed"
    detection_validated: bool = True
    validation_score: float = Field(default=90.0, ge=0.0, le=100.0)
    engine_used: str = "MITRE Caldera"


class AdversaryEmulationResponse(BaseModel):
    id: int
    emulation_id: str
    adversary_name: str
    mitre_attack_version: str
    technique_id: str
    technique_name: str
    tactic: str
    execution_status: str
    detection_validated: bool
    validation_score: float
    engine_used: str

    model_config = {"from_attributes": True}


class ExposureVulnerabilityCreate(BaseModel):
    cve_id: str
    vulnerability_name: str
    affected_asset: str
    cvss_score: float = Field(default=7.5, ge=0.0, le=10.0)
    epss_score: float = Field(default=0.5, ge=0.0, le=1.0)
    is_in_cisa_kev: bool = False
    asset_discovery_source: str = "DefectDojo / ProjectDiscovery"
    fix_verification_status: str = "Pending Fix"


class ExposureStatusUpdate(BaseModel):
    fix_verification_status: str # Pending Fix, In Progress, Fix Verified


class ExposureVulnerabilityResponse(BaseModel):
    id: int
    cve_id: str
    vulnerability_name: str
    affected_asset: str
    cvss_score: float
    epss_score: float
    is_in_cisa_kev: bool
    asset_discovery_source: str
    fix_verification_status: str
    remediation_sla_deadline: datetime

    model_config = {"from_attributes": True}


class ThreatModelCreate(BaseModel):
    model_code: str
    title: str
    system_target: str
    framework: str = "STRIDE (OWASP Threat Dragon / Threagile)"
    stride_spoofing: Optional[str] = None
    stride_tampering: Optional[str] = None
    stride_repudiation: Optional[str] = None
    stride_info_disclosure: Optional[str] = None
    stride_dos: Optional[str] = None
    stride_elevation_privilege: Optional[str] = None
    mitigation_controls: str
    residual_risk_level: str = "Medium"
    author: str = "Security Architect & Red Team"
