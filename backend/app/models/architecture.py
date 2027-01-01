from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String

from app.core.time_utils import utc_now_naive
from app.models.base import BaseModel


class ZeroTrustPolicy(BaseModel):
    __tablename__ = "zero_trust_policies"

    policy_id = Column(String(50), unique=True, index=True, nullable=False) # e.g. ZT-POL-01
    name = Column(String(255), nullable=False)
    resource_target = Column(String(150), nullable=False)
    identity_context_required = Column(String(100), default="Device Compliant + FIDO2 Passkey")
    continuous_verification_interval_sec = Column(Integer, default=300) # Re-verify every 5 mins
    microsegmentation_zone = Column(String(100), default="Core Banking & AI Engine")
    enforcement_status = Column(String(30), default="Enforced") # Enforced, Audit Mode, Disabled
    violations_24h = Column(Integer, default=0)

class AIAgentControl(BaseModel):
    __tablename__ = "ai_agent_controls"

    agent_id = Column(String(50), unique=True, index=True, nullable=False) # e.g. AI-AGENT-SOC-01
    agent_name = Column(String(150), nullable=False)
    llm_model = Column(String(100), default="Granite 3.1 / Claude 3.5 / Llama 3")
    guardrails_enforced = Column(Boolean, default=True) # NeMo / Langfuse Guardrails
    prompt_injection_shield = Column(Boolean, default=True)
    tool_execution_sandboxed = Column(Boolean, default=True)
    max_action_budget = Column(Integer, default=25) # Max tool calls per session
    risk_level = Column(String(20), default="Low") # High, Medium, Low
    total_blocked_prompts = Column(Integer, default=14)
    last_audit_date = Column(DateTime, default=utc_now_naive)

class PQCMigrationAsset(BaseModel):
    __tablename__ = "pqc_migration_assets"

    asset_identifier = Column(String(100), unique=True, index=True, nullable=False) # e.g. API-GW-TLS, DB-ENCRYPTION
    system_name = Column(String(150), nullable=False)
    current_algorithm = Column(String(100), default="RSA-4096 / ECDSA P-384")
    target_pqc_algorithm = Column(String(100), default="ML-KEM-768 (Kyber) / ML-DSA-65 (Dilithium)") # NIST FIPS 203/204 standard
    quantum_vulnerability_score = Column(Float, default=85.0) # High risk if Harvest-Now-Decrypt-Later applies
    migration_stage = Column(String(50), default="Hybrid PQC Tested") # Discovery, Hybrid PQC Tested, Fully Migrated, Backlog
    crypto_agility_supported = Column(Boolean, default=True)
    target_migration_year = Column(Integer, default=2027)
