from typing import Optional, Dict, Any, List
from datetime import datetime
from pydantic import BaseModel, Field


class SaseEdgePolicyCreate(BaseModel):
    policy_code: str
    component: str  # SD-WAN, FWaaS, SWG, CASB, ZTNA
    name: str
    region_or_pop: str = "SA-East (São Paulo PoP)"
    target_scope: str = "Remote Workforce & SaaS"
    enforcement_mode: str = "Enforced"
    shadow_it_apps_detected: int = 0
    blocked_threats_24h: int = 0
    encrypted_inspection_pct: float = Field(default=98.0, ge=0.0, le=100.0)
    avg_latency_ms: float = Field(default=14.0, ge=0.0)
    status: str = "Healthy"


class SaseEdgePolicyUpdate(BaseModel):
    enforcement_mode: Optional[str] = None
    encrypted_inspection_pct: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    blocked_threats_24h: Optional[int] = None
    status: Optional[str] = None


class DevSecOpsPipelineCreate(BaseModel):
    run_id: str
    repository: str
    branch: str = "main"
    commit_sha: str = "HEAD"
    pipeline_stage: str  # SAST, SCA/SBOM, Container, IaC, Secrets, DAST
    tool_name: str
    findings_critical: int = Field(default=0, ge=0)
    findings_high: int = Field(default=0, ge=0)
    findings_medium: int = Field(default=0, ge=0)
    findings_low: int = Field(default=0, ge=0)
    sbom_components_count: int = Field(default=0, ge=0)
    gate_status: Optional[str] = None
    raw_summary: Optional[str] = None


class CTEMAssetCreate(BaseModel):
    asset_code: str
    name: str
    asset_type: str = "API"
    environment: str = "Production"
    exposure_surface: str = "Internet-Facing"
    ctem_stage: str = "Discovery"  # Scoping, Discovery, Prioritization, Validation, Mobilization
    risk_score: float = Field(default=30.0, ge=0.0, le=100.0)
    open_exposures_count: int = Field(default=0, ge=0)
    owner: str = "Platform SecOps"
    source_tool: str = "Amass / Wiz / Nuclei"


class CTEMAssetUpdate(BaseModel):
    ctem_stage: Optional[str] = None
    risk_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    open_exposures_count: Optional[int] = Field(default=None, ge=0)
    owner: Optional[str] = None


class ITDRThreatCreate(BaseModel):
    event_code: Optional[str] = None
    identity_principal: str
    identity_type: str = "Human"  # Human, API Key, Service Account, Bot, AI Agent
    threat_type: str
    severity: str = "High"
    source_idp: str = "Entra ID / Keycloak"
    source_ip: Optional[str] = None
    risk_score: float = Field(default=75.0, ge=0.0, le=100.0)
    mitre_technique: str = "T1078"
    details: Optional[str] = None
    auto_respond: bool = True


class ITDRResponseUpdate(BaseModel):
    response_status: str  # Detected, Step-Up Triggered, Session Revoked, Credential Rotated, Resolved
    details: Optional[str] = None


class AwarenessCampaignCreate(BaseModel):
    campaign_code: str
    title: str
    campaign_type: str = "Phishing Simulation"
    target_department: str = "All Employees"
    participants_count: int = Field(default=100, ge=1)
    completed_count: int = Field(default=0, ge=0)
    click_rate_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    report_rate_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    status: str = "Active"


class ResilienceTestCreate(BaseModel):
    test_code: str
    title: str
    test_type: str = "Immutable Backup Restore"
    target_system: str
    backup_immutable: bool = True
    air_gapped: bool = False
    rto_target_minutes: int = Field(default=60, ge=1)
    rto_actual_minutes: int = Field(default=45, ge=1)
    rpo_target_minutes: int = Field(default=15, ge=1)
    rpo_actual_minutes: int = Field(default=10, ge=0)
    result: Optional[str] = None
    findings_notes: Optional[str] = None


class UniversalIngestRequest(BaseModel):
    source_type: str  # xdr, ocsf, itdr, sase, sarif, sbom, devsecops, ctem, stix_ioc, awareness, resilience
    source_vendor: str = "Generic Webhook"
    payload: Any  # Dict or List[Dict] depending on source_type
    auto_correlate: bool = True
    data_classification: Optional[str] = None  # Public, Internal, CUI, Restricted
    signature_bundle: Optional[Dict[str, Any]] = None  # Detached Ed25519/ECDSA/RSA/HMAC or Cosign/Sigstore bundle


class ArtifactVerifyRequest(BaseModel):
    payload: Any
    signature_bundle: Optional[Dict[str, Any]] = None
    data_classification: Optional[str] = None
