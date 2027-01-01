"""Provider-Agnostic AI Runtime Models (Zero Lock-In, Air-Gap Safe, BYOK Vault)."""

from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String, Text

from app.models.base import BaseModel


class AIProviderConfig(BaseModel):
    """Configurable AI inference provider usable by any Panthera autonomous agent."""
    __tablename__ = "ai_provider_configs"

    provider_code = Column(String(40), unique=True, index=True, nullable=False)
    name = Column(String(120), nullable=False)
    provider_type = Column(String(30), index=True, nullable=False)
    # local_deterministic | openai | anthropic | gemini | azure_openai | aws_bedrock | ollama | vllm
    base_url = Column(String(300), nullable=True)
    default_model = Column(String(120), nullable=False, default="panthera-local-v1")
    auth_mode = Column(String(20), default="none")  # none | env_var | encrypted_vault
    api_key_env_var = Column(String(80), nullable=True)
    api_key_encrypted = Column(Text, nullable=True)  # Fernet-encrypted BYOK secret
    api_key_preview = Column(String(40), nullable=True)  # Masked preview only (e.g., sk-...9f2a)
    data_classification_ceiling = Column(String(20), default="Internal")  # Public | Internal | CUI | Restricted
    redact_pii = Column(Boolean, default=True)
    timeout_seconds = Column(Integer, default=15)
    max_tokens = Column(Integer, default=1024)
    temperature = Column(Float, default=0.2)
    is_air_gapped = Column(Boolean, default=False)
    is_default = Column(Boolean, default=False)
    is_enabled = Column(Boolean, default=True)
    total_invocations = Column(Integer, default=0)
    last_latency_ms = Column(Float, nullable=True)
    last_status = Column(String(40), default="configured")
    notes = Column(Text, nullable=True)
    last_tested_at = Column(DateTime, nullable=True)


class AgentAIBinding(BaseModel):
    """Per-agent binding to any AI provider, model override & fallback chain."""
    __tablename__ = "agent_ai_bindings"

    agent_code = Column(String(40), unique=True, index=True, nullable=False)
    provider_code = Column(String(40), nullable=False, default="AI-LOCAL")
    model_override = Column(String(120), nullable=True)
    fallback_provider_code = Column(String(40), nullable=True, default="AI-LOCAL")
    temperature_override = Column(Float, nullable=True)
    redact_pii_override = Column(Boolean, nullable=True)
    system_prompt_override = Column(Text, nullable=True)
