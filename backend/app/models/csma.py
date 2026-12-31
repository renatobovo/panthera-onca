from sqlalchemy import Column, String, Integer, Text, Boolean, Float, DateTime, JSON
import datetime
from app.models.base import BaseModel

class IdentityFabricNode(BaseModel):
    __tablename__ = "identity_fabric_nodes"

    node_id = Column(String(100), unique=True, index=True, nullable=False) # e.g. IDN-ENTRA-ANA, IDN-AI-AGENT-01
    principal_name = Column(String(150), nullable=False)
    principal_type = Column(String(50), default="Human") # Human, Machine / Service Account, Workload, AI Agent
    source_idp = Column(String(100), default="Microsoft Entra ID / Keycloak") # Entra ID, Okta, Keycloak, AWS IAM
    assigned_roles = Column(String(255), default="SecOps Engineer, Cloud Admin")
    entitlements_graph = Column(Text, nullable=False) # JSON/Graph edges: [Principal -> Keycloak -> AWS Prod -> S3 Core Banking]
    excessive_privilege_flag = Column(Boolean, default=False)
    risk_signal_score = Column(Float, default=12.0) # 0 to 100 risk score
    caep_session_status = Column(String(30), default="Active & Verified") # Active & Verified, Token Revoked, Step-Up Required

class OCSFSecurityEvent(BaseModel):
    __tablename__ = "ocsf_security_events"

    event_id = Column(String(100), unique=True, index=True, nullable=False) # e.g. OCSF-2027-0912
    category_id = Column(Integer, default=3) # OCSF Category: 1=System, 2=Finding, 3=Identity/Access, 4=Network
    category_name = Column(String(100), default="Identity & Access Activity")
    class_id = Column(Integer, default=3002) # OCSF Class: e.g. Authentication, Entity Risk
    class_name = Column(String(100), default="Authentication / Access Control")
    raw_source_tool = Column(String(100), default="CrowdStrike Falcon + Microsoft Entra ID") # EDR, NDR, SIEM, WAF
    normalized_json = Column(Text, nullable=False) # OCSF canonical format
    severity_id = Column(Integer, default=4) # 1=Informational, 2=Low, 3=Medium, 4=High, 5=Critical
    cross_domain_correlated = Column(Boolean, default=True) # Graph-based detection correlation
    actor_principal = Column(String(150), nullable=False)
    target_resource = Column(String(200), nullable=False)

class PolicyAsCodeRule(BaseModel):
    __tablename__ = "policy_as_code_rules"

    policy_code = Column(String(50), unique=True, index=True, nullable=False) # e.g. POL-OPA-001
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    policy_language = Column(String(30), default="Rego / OPA") # Rego / OPA, YAML
    declarative_code = Column(Text, nullable=False)
    compiled_native_targets = Column(Text, nullable=False) # Translated to Entra Conditional Access, ZTNA, AWS S3, Firewall
    enforcement_mode = Column(String(30), default="Enforced") # Enforced, Audit/Monitor, Disabled
    compliance_mappings = Column(String(255), default="NIST CSF 2.0 PR.AC-01, ISO 27001 A.8.20")
    drift_detected = Column(Boolean, default=False)
