from sqlalchemy import Column, String, Float, Integer, Text, Boolean, Enum as SQLEnum
import enum
from app.models.base import BaseModel

class FrameworkType(str, enum.Enum):
    NIST_CSF_2 = "NIST CSF 2.0"
    ISO_27001 = "ISO/IEC 27001:2022"
    NIS2_DORA = "NIS2 / DORA"
    LGPD = "LGPD (Lei 13.709/2018)"

class ControlStatus(str, enum.Enum):
    COMPLIANT = "compliant"
    PARTIAL = "partial"
    NON_COMPLIANT = "non_compliant"
    NOT_APPLICABLE = "not_applicable"

class GRCControl(BaseModel):
    __tablename__ = "grc_controls"

    framework = Column(String(50), index=True, nullable=False)  # NIST CSF 2.0, ISO 27001, NIS2/DORA
    category = Column(String(100), index=True, nullable=False)  # e.g., Identify, Protect, Detect, Respond, Recover, Govern
    control_id = Column(String(50), index=True, nullable=False) # e.g., GV.OC-01, PR.AC-01, A.5.1
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    status = Column(String(30), default=ControlStatus.PARTIAL.value)
    compliance_score = Column(Float, default=0.0) # 0 to 100%
    evidence_url = Column(String(500), nullable=True)
    evidence_notes = Column(Text, nullable=True)
    assigned_owner = Column(String(100), nullable=True)
    is_critical = Column(Boolean, default=False)


class GRCRisk(BaseModel):
    __tablename__ = "grc_risks"

    risk_code = Column(String(50), unique=True, index=True, nullable=False) # e.g. RSK-2027-001
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    category = Column(String(100), default="Cyber Operational") # Cyber Operational, Third-Party, AI Governance, Crypto/PQC, Compliance
    likelihood = Column(Integer, default=3) # 1..5
    impact = Column(Integer, default=4) # 1..5
    inherent_score = Column(Float, default=12.0) # likelihood * impact (1..25)
    residual_score = Column(Float, default=6.0) # after controls (1..25)
    risk_tier = Column(String(20), default="Medium") # Low, Medium, High, Critical
    treatment = Column(String(30), default="Mitigate") # Mitigate, Accept, Transfer, Avoid
    status = Column(String(30), default="Open") # Open, In Treatment, Accepted, Closed
    linked_control_id = Column(String(50), nullable=True)
    owner = Column(String(100), default="CISO Office")
    mitigation_plan = Column(Text, nullable=True)
