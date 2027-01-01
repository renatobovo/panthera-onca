from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text

from app.core.time_utils import utc_now_naive
from app.models.base import BaseModel


class ThreatModel(BaseModel):
    __tablename__ = "threat_models"

    model_code = Column(String(50), unique=True, index=True, nullable=False) # e.g. TM-2027-01
    title = Column(String(255), nullable=False)
    system_target = Column(String(150), nullable=False) # Architecture Component / AI Agent / Payment Gateway
    framework = Column(String(50), default="STRIDE (OWASP Threat Dragon / Threagile)")
    stride_spoofing = Column(Text, nullable=True)
    stride_tampering = Column(Text, nullable=True)
    stride_repudiation = Column(Text, nullable=True)
    stride_info_disclosure = Column(Text, nullable=True)
    stride_dos = Column(Text, nullable=True)
    stride_elevation_privilege = Column(Text, nullable=True)
    mitigation_controls = Column(Text, nullable=False)
    residual_risk_level = Column(String(20), default="Medium") # Low, Medium, High, Critical
    author = Column(String(100), default="Security Architect & Red Team")

class OffensiveToolScan(BaseModel):
    __tablename__ = "offensive_tool_scans"

    scan_id = Column(String(50), unique=True, index=True, nullable=False) # e.g. SCAN-NMAP-001, SCAN-ZAP-002
    tool_name = Column(String(100), nullable=False) # Nmap, OpenVAS, OWASP ZAP, Nuclei, Nikto, Wireshark, Metasploit, Threagile
    category = Column(String(100), nullable=False) # Network Recon, Vuln Assessment, DAST, Traffic Analysis, Emulation, Threat Modeling
    target = Column(String(255), nullable=False)
    status = Column(String(30), default="Completed") # Queued, Running, Completed, Failed
    findings_count = Column(Integer, default=0)
    raw_output_summary = Column(Text, nullable=False)
    telemetry_pushed_to_soc = Column(Boolean, default=True) # Send logs to SIEM (Wazuh/OpenSearch)
    executed_at = Column(DateTime, default=utc_now_naive)
