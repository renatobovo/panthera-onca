from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field


class ZeroTrustPolicyCreate(BaseModel):
    policy_id: str
    name: str
    resource_target: str
    identity_context_required: str = "Device Compliant + FIDO2 Passkey"
    continuous_verification_interval_sec: int = Field(default=300, ge=30)
    microsegmentation_zone: str
    enforcement_status: str = "Enforced"


class ZeroTrustPolicyUpdate(BaseModel):
    enforcement_status: Optional[str] = None # Enforced, Audit Mode, Disabled
    continuous_verification_interval_sec: Optional[int] = Field(default=None, ge=30)
    identity_context_required: Optional[str] = None


class ZeroTrustPolicyResponse(BaseModel):
    id: int
    policy_id: str
    name: str
    resource_target: str
    identity_context_required: str
    continuous_verification_interval_sec: int
    microsegmentation_zone: str
    enforcement_status: str
    violations_24h: int

    model_config = {"from_attributes": True}


class AIAgentControlCreate(BaseModel):
    agent_id: str
    agent_name: str
    llm_model: str
    guardrails_enforced: bool = True
    prompt_injection_shield: bool = True
    tool_execution_sandboxed: bool = True
    max_action_budget: int = Field(default=15, ge=1, le=500)
    risk_level: str = "Low"


class AIAgentControlUpdate(BaseModel):
    guardrails_enforced: Optional[bool] = None
    prompt_injection_shield: Optional[bool] = None
    tool_execution_sandboxed: Optional[bool] = None
    max_action_budget: Optional[int] = Field(default=None, ge=1, le=500)
    risk_level: Optional[str] = None


class AIAgentControlResponse(BaseModel):
    id: int
    agent_id: str
    agent_name: str
    llm_model: str
    guardrails_enforced: bool
    prompt_injection_shield: bool
    tool_execution_sandboxed: bool
    max_action_budget: int
    risk_level: str
    total_blocked_prompts: int
    last_audit_date: datetime

    model_config = {"from_attributes": True}


class AIAgentTestPromptRequest(BaseModel):
    agent_id: str
    test_prompt: str


class AIAgentTestPromptResponse(BaseModel):
    is_safe: bool
    threat_category: Optional[str]
    confidence: float
    action_taken: str
    risk_score: Optional[float] = 0.0
    matched_rules: Optional[List[str]] = None
    details: Optional[str] = None


class PQCMigrationAssetCreate(BaseModel):
    asset_identifier: str
    system_name: str
    current_algorithm: str
    target_pqc_algorithm: str = "ML-KEM-768 (Kyber) - FIPS 203"
    quantum_vulnerability_score: float = Field(default=80.0, ge=0.0, le=100.0)
    migration_stage: str = "Discovery"
    crypto_agility_supported: bool = True
    target_migration_year: int = 2027


class PQCMigrationAssetUpdate(BaseModel):
    migration_stage: Optional[str] = None # Discovery, Backlog, Hybrid PQC Tested, Fully Migrated
    target_pqc_algorithm: Optional[str] = None
    quantum_vulnerability_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    crypto_agility_supported: Optional[bool] = None


class PQCMigrationAssetResponse(BaseModel):
    id: int
    asset_identifier: str
    system_name: str
    current_algorithm: str
    target_pqc_algorithm: str
    quantum_vulnerability_score: float
    migration_stage: str
    crypto_agility_supported: bool
    target_migration_year: int

    model_config = {"from_attributes": True}
