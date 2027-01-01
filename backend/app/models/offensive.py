from sqlalchemy import Boolean, Column, DateTime, Float, String, Text

from app.core.time_utils import utc_now_naive
from app.models.base import BaseModel


class PentestFinding(BaseModel):
    __tablename__ = "pentest_findings"

    finding_code = Column(String(50), unique=True, index=True, nullable=False) # e.g., PT-2027-001
    title = Column(String(255), nullable=False)
    test_type = Column(String(50), default="Web & API") # Web & API Tests, Cloud & AI Tests, Infra
    severity = Column(String(20), index=True, default="High") # Critical, High, Medium, Low
    target_asset = Column(String(150), nullable=False)
    evidence_data = Column(Text, nullable=False) # Test Evidence & HTTP payloads
    risk_impact = Column(Text, nullable=False) # Risk findings
    fix_guidance = Column(Text, nullable=False) # Remediation advice
    retesting_status = Column(String(30), default="Pending Retest") # Open, Pending Retest, Retested & Verified, Failed Retest
    retested_at = Column(DateTime, nullable=True)
    tester_alias = Column(String(100), default="Red Team Panthera")

class AdversaryEmulationRun(BaseModel):
    __tablename__ = "adversary_emulation_runs"

    emulation_id = Column(String(50), unique=True, index=True, nullable=False) # e.g. EMUL-MITRE-v20-01
    adversary_name = Column(String(100), nullable=False) # APT29 / Wizard Spider / FIN7
    mitre_attack_version = Column(String(20), default="v16.1")
    technique_id = Column(String(50), index=True, nullable=False) # T1059.001, T1078, etc.
    technique_name = Column(String(150), nullable=False)
    tactic = Column(String(50), nullable=False) # Execution, Privilege Escalation, Defense Evasion
    execution_status = Column(String(30), default="Executed") # Executed, Blocked, Failed
    detection_validated = Column(Boolean, default=True) # Did Blue Team detect it?
    validation_score = Column(Float, default=90.0) # 0 to 100%
    engine_used = Column(String(50), default="MITRE Caldera / Atomic Red Team")

class ExposureVulnerability(BaseModel):
    __tablename__ = "exposure_vulnerabilities"

    cve_id = Column(String(50), unique=True, index=True, nullable=False) # e.g. CVE-2024-3400, CVE-2025-24813
    vulnerability_name = Column(String(255), nullable=False)
    affected_asset = Column(String(150), index=True, nullable=False)
    cvss_score = Column(Float, default=8.8)
    epss_score = Column(Float, default=0.94) # Exploit Prediction Scoring System (0.0 to 1.0)
    is_in_cisa_kev = Column(Boolean, default=True) # CISA Known Exploited Vulnerabilities
    asset_discovery_source = Column(String(100), default="Amass / ProjectDiscovery / DefectDojo")
    fix_verification_status = Column(String(30), default="Fix Verified") # Pending Fix, In Progress, Fix Verified
    remediation_sla_deadline = Column(DateTime, default=utc_now_naive)
