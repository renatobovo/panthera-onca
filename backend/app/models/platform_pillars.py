import datetime
from sqlalchemy import Column, String, Integer, Text, Boolean, Float, DateTime
from app.models.base import BaseModel


class SaseEdgePolicy(BaseModel):
    """SASE & SSE edge controls: SD-WAN, FWaaS, SWG, CASB, ZTNA."""
    __tablename__ = "sase_edge_policies"

    policy_code = Column(String(50), unique=True, index=True, nullable=False)
    component = Column(String(30), index=True, nullable=False)  # SD-WAN, FWaaS, SWG, CASB, ZTNA
    name = Column(String(200), nullable=False)
    region_or_pop = Column(String(100), default="SA-East (São Paulo PoP)")
    target_scope = Column(String(150), default="Remote Workforce & SaaS")
    enforcement_mode = Column(String(30), default="Enforced")  # Enforced, Monitor, Disabled
    shadow_it_apps_detected = Column(Integer, default=0)
    blocked_threats_24h = Column(Integer, default=0)
    encrypted_inspection_pct = Column(Float, default=98.0)
    avg_latency_ms = Column(Float, default=14.0)
    status = Column(String(30), default="Healthy")


class DevSecOpsPipelineRun(BaseModel):
    """DevSecOps / Shift-Left security scan runs (SAST, SCA/SBOM, Container, IaC, Secrets, DAST)."""
    __tablename__ = "devsecops_pipeline_runs"

    run_id = Column(String(60), unique=True, index=True, nullable=False)
    repository = Column(String(200), index=True, nullable=False)
    branch = Column(String(100), default="main")
    commit_sha = Column(String(64), default="HEAD")
    pipeline_stage = Column(String(40), index=True, nullable=False)  # SAST, SCA/SBOM, Container, IaC, Secrets, DAST
    tool_name = Column(String(100), nullable=False)  # Semgrep, Trivy, Syft, Snyk, Checkov, Gitleaks, OWASP ZAP
    findings_critical = Column(Integer, default=0)
    findings_high = Column(Integer, default=0)
    findings_medium = Column(Integer, default=0)
    findings_low = Column(Integer, default=0)
    sbom_components_count = Column(Integer, default=0)
    gate_status = Column(String(20), default="Passed")  # Passed, Warning, Blocked
    data_classification = Column(String(20), default="Internal", index=True)  # Public, Internal, CUI, Restricted
    artifact_sha256 = Column(String(64), nullable=True)
    signature_status = Column(String(30), default="unsigned")  # verified, invalid, unsigned, unverified_missing_key, digest_only_unsigned
    signer_fingerprint = Column(String(80), nullable=True)
    raw_summary = Column(Text, nullable=True)
    executed_at = Column(DateTime, default=datetime.datetime.utcnow)


class CTEMAsset(BaseModel):
    """Continuous Threat Exposure Management (CTEM) discovered assets & cycle stage."""
    __tablename__ = "ctem_assets"

    asset_code = Column(String(60), unique=True, index=True, nullable=False)
    name = Column(String(200), nullable=False)
    asset_type = Column(String(40), index=True, default="API")  # Domain, API, Cloud Workload, Container, Server, Endpoint, SaaS, AI Model
    environment = Column(String(40), default="Production")
    exposure_surface = Column(String(40), default="Internet-Facing")  # Internet-Facing, Internal, Partner
    ctem_stage = Column(String(30), index=True, default="Discovery")  # Scoping, Discovery, Prioritization, Validation, Mobilization
    data_classification = Column(String(20), default="Internal", index=True)  # Public, Internal, CUI, Restricted
    risk_score = Column(Float, default=25.0)  # 0..100
    open_exposures_count = Column(Integer, default=0)
    owner = Column(String(100), default="Platform SecOps")
    source_tool = Column(String(100), default="Amass / Wiz / Nuclei")
    last_discovered_at = Column(DateTime, default=datetime.datetime.utcnow)


class ITDRThreatEvent(BaseModel):
    """Identity Threat Detection & Response (Human, API Keys, Service Accounts, Bots, AI Agents)."""
    __tablename__ = "itdr_threat_events"

    event_code = Column(String(60), unique=True, index=True, nullable=False)
    identity_principal = Column(String(150), index=True, nullable=False)
    identity_type = Column(String(40), default="Human")  # Human, API Key, Service Account, Bot, AI Agent
    threat_type = Column(String(80), index=True, nullable=False)  # Credential Theft, Impossible Travel, Token Hijacking, etc.
    severity = Column(String(20), index=True, default="High")
    source_idp = Column(String(100), default="Entra ID / Keycloak")
    source_ip = Column(String(64), nullable=True)
    risk_score = Column(Float, default=75.0)
    response_status = Column(String(40), default="Detected")  # Detected, Step-Up Triggered, Session Revoked, Credential Rotated, Resolved
    mitre_technique = Column(String(40), default="T1078")
    details = Column(Text, nullable=True)
    detected_at = Column(DateTime, default=datetime.datetime.utcnow)


class AwarenessCampaign(BaseModel):
    """Human factor: continuous security awareness & phishing simulations."""
    __tablename__ = "awareness_campaigns"

    campaign_code = Column(String(50), unique=True, index=True, nullable=False)
    title = Column(String(200), nullable=False)
    campaign_type = Column(String(50), default="Phishing Simulation")  # Phishing Simulation, Security Training, Social Engineering, Deepfake/Vishing, LGPD Privacy
    target_department = Column(String(100), default="All Employees")
    participants_count = Column(Integer, default=100)
    completed_count = Column(Integer, default=0)
    click_rate_pct = Column(Float, default=0.0)
    report_rate_pct = Column(Float, default=0.0)
    status = Column(String(30), default="Active")  # Planned, Active, Completed
    conducted_at = Column(DateTime, default=datetime.datetime.utcnow)


class ResilienceTest(BaseModel):
    """Cyber resilience: immutable backup verification, ransomware & DR drills."""
    __tablename__ = "resilience_tests"

    test_code = Column(String(50), unique=True, index=True, nullable=False)
    title = Column(String(200), nullable=False)
    test_type = Column(String(60), default="Immutable Backup Restore")  # Immutable Backup Restore, Ransomware Drill, DR Failover, Tabletop Exercise, IR Simulation
    target_system = Column(String(150), nullable=False)
    backup_immutable = Column(Boolean, default=True)
    air_gapped = Column(Boolean, default=False)
    rto_target_minutes = Column(Integer, default=60)
    rto_actual_minutes = Column(Integer, default=45)
    rpo_target_minutes = Column(Integer, default=15)
    rpo_actual_minutes = Column(Integer, default=10)
    result = Column(String(40), default="Passed")  # Passed, Passed with Observations, Failed
    findings_notes = Column(Text, nullable=True)
    tested_at = Column(DateTime, default=datetime.datetime.utcnow)


class IngestionRecord(BaseModel):
    """Audit trail of data ingestion batches entering the Panthera onca hub."""
    __tablename__ = "ingestion_records"

    batch_id = Column(String(60), unique=True, index=True, nullable=False)
    source_type = Column(String(40), index=True, nullable=False)
    source_vendor = Column(String(100), default="Generic Webhook")
    records_received = Column(Integer, default=0)
    records_persisted = Column(Integer, default=0)
    correlated_incidents_created = Column(Integer, default=0)
    status = Column(String(20), default="Completed")  # Completed, Partial, Failed
    data_classification = Column(String(20), default="Internal", index=True)  # Public, Internal, CUI, Restricted
    artifact_sha256 = Column(String(64), nullable=True)
    signature_status = Column(String(30), default="not_applicable")
    signature_algorithm = Column(String(40), nullable=True)
    signer_fingerprint = Column(String(80), nullable=True)
    signature_details = Column(Text, nullable=True)
    summary = Column(Text, nullable=True)
    ingested_by = Column(String(100), default="system")
    ingested_at = Column(DateTime, default=datetime.datetime.utcnow)
