"""Provider-Agnostic AI Runtime & Per-Agent Binding API."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.classification import normalize_classification
from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.agents import AutonomousSecurityAgent
from app.models.ai_providers import AgentAIBinding, AIProviderConfig
from app.services.ai_provider_service import (
    SUPPORTED_PROVIDER_TYPES,
    encrypt_api_key,
    invoke_agent_with_ai,
    mask_api_key,
    seed_ai_providers,
    serialize_provider,
    test_ai_provider,
)
from app.services.sod_service import append_chained_audit_log

router = APIRouter(prefix="/ai-providers", tags=["Provider-Agnostic AI Runtime (Any LLM / Air-Gap BYOK)"])


class ProviderCreateRequest(BaseModel):
    provider_code: str = Field(..., min_length=3, max_length=40, pattern="^[A-Za-z0-9_-]+$")
    name: str = Field(..., min_length=2, max_length=120)
    provider_type: str = Field(..., pattern="^(local_deterministic|openai|anthropic|gemini|azure_openai|aws_bedrock|ollama|vllm)$")
    base_url: Optional[str] = Field(default=None, max_length=300)
    default_model: str = Field(..., min_length=1, max_length=120)
    auth_mode: str = Field(default="env_var", pattern="^(none|env_var|encrypted_vault)$")
    api_key_env_var: Optional[str] = Field(default=None, max_length=80)
    api_key_plaintext: Optional[str] = Field(default=None, max_length=300)
    data_classification_ceiling: str = Field(default="Internal", pattern="^(Public|Internal|CUI|Restricted)$")
    redact_pii: bool = True
    is_air_gapped: bool = False
    is_default: bool = False
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    max_tokens: int = Field(default=1024, ge=64, le=32768)
    notes: Optional[str] = Field(default=None, max_length=500)


class ProviderUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, max_length=120)
    base_url: Optional[str] = Field(default=None, max_length=300)
    default_model: Optional[str] = Field(default=None, max_length=120)
    auth_mode: Optional[str] = Field(default=None, pattern="^(none|env_var|encrypted_vault)$")
    api_key_env_var: Optional[str] = Field(default=None, max_length=80)
    api_key_plaintext: Optional[str] = Field(default=None, max_length=300)
    data_classification_ceiling: Optional[str] = Field(default=None, pattern="^(Public|Internal|CUI|Restricted)$")
    redact_pii: Optional[bool] = None
    is_air_gapped: Optional[bool] = None
    is_default: Optional[bool] = None
    is_enabled: Optional[bool] = None
    temperature: Optional[float] = Field(default=None, ge=0.0, le=2.0)
    max_tokens: Optional[int] = Field(default=None, ge=64, le=32768)
    notes: Optional[str] = Field(default=None, max_length=500)


class AgentBindingUpdate(BaseModel):
    provider_code: str = Field(..., min_length=3, max_length=40)
    model_override: Optional[str] = Field(default=None, max_length=120)
    fallback_provider_code: Optional[str] = Field(default="AI-LOCAL", max_length=40)
    temperature_override: Optional[float] = Field(default=None, ge=0.0, le=2.0)
    redact_pii_override: Optional[bool] = None
    system_prompt_override: Optional[str] = Field(default=None, max_length=2000)


class InvokeAgentAIRequest(BaseModel):
    agent_code: str
    prompt: str = Field(..., min_length=3, max_length=8000)
    data_classification: str = Field(default="Internal")
    provider_code_override: Optional[str] = None


@router.get("/")
def list_providers(db: Session = Depends(get_db), current_user: dict = Depends(require_permission("agents:read"))):
    seed_ai_providers(db)
    rows = db.query(AIProviderConfig).order_by(AIProviderConfig.is_default.desc(), AIProviderConfig.is_air_gapped.desc(), AIProviderConfig.provider_code.asc()).all()
    return {
        "supported_types": SUPPORTED_PROVIDER_TYPES,
        "providers": [serialize_provider(p) for p in rows],
    }


@router.post("/", status_code=status.HTTP_201_CREATED)
def create_provider(
    payload: ProviderCreateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:configure")),
):
    code = payload.provider_code.upper()
    if db.query(AIProviderConfig).filter(AIProviderConfig.provider_code == code).first():
        raise HTTPException(status_code=409, detail=f"Provedor '{code}' já existe.")
    if payload.is_default:
        db.query(AIProviderConfig).update({AIProviderConfig.is_default: False})
    p = AIProviderConfig(
        provider_code=code,
        name=payload.name.strip(),
        provider_type=payload.provider_type,
        base_url=payload.base_url,
        default_model=payload.default_model.strip(),
        auth_mode=payload.auth_mode,
        api_key_env_var=payload.api_key_env_var,
        api_key_encrypted=encrypt_api_key(payload.api_key_plaintext) if payload.api_key_plaintext else None,
        api_key_preview=mask_api_key(payload.api_key_plaintext) if payload.api_key_plaintext else None,
        data_classification_ceiling=normalize_classification(payload.data_classification_ceiling, strict=True),
        redact_pii=payload.redact_pii,
        is_air_gapped=payload.is_air_gapped,
        is_default=payload.is_default,
        temperature=payload.temperature,
        max_tokens=payload.max_tokens,
        notes=payload.notes,
    )
    db.add(p)
    append_chained_audit_log(
        db, current_user.get("username") or current_user.get("sub", "admin"),
        current_user.get("role", "admin"), "CREATE_AI_PROVIDER", "AI_PROVIDER", code,
        f"type={p.provider_type} model={p.default_model} ceiling={p.data_classification_ceiling} air_gap={p.is_air_gapped}",
    )
    db.commit()
    db.refresh(p)
    return serialize_provider(p)


@router.put("/{provider_code}")
def update_provider(
    provider_code: str,
    payload: ProviderUpdateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:configure")),
):
    p = db.query(AIProviderConfig).filter(AIProviderConfig.provider_code == provider_code).first()
    if not p:
        raise HTTPException(status_code=404, detail="Provedor de IA não encontrado.")
    data = payload.model_dump(exclude_unset=True)
    if data.get("is_default"):
        db.query(AIProviderConfig).update({AIProviderConfig.is_default: False})
    raw_key = data.pop("api_key_plaintext", None)
    if raw_key:
        p.api_key_encrypted = encrypt_api_key(raw_key)
        p.api_key_preview = mask_api_key(raw_key)
        p.auth_mode = "encrypted_vault"
    for k, v in data.items():
        setattr(p, k, v)
    append_chained_audit_log(
        db, current_user.get("username") or current_user.get("sub", "admin"),
        current_user.get("role", "admin"), "UPDATE_AI_PROVIDER", "AI_PROVIDER", provider_code,
        f"Updated fields: {', '.join(sorted(data.keys()))}",
    )
    db.commit()
    db.refresh(p)
    return serialize_provider(p)


@router.delete("/{provider_code}")
def delete_provider(
    provider_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:configure")),
):
    if provider_code == "AI-LOCAL":
        raise HTTPException(status_code=400, detail="O provedor air-gapped padrão AI-LOCAL não pode ser removido.")
    p = db.query(AIProviderConfig).filter(AIProviderConfig.provider_code == provider_code).first()
    if not p:
        raise HTTPException(status_code=404, detail="Provedor não encontrado.")
    db.delete(p)
    db.commit()
    return {"deleted": True, "provider_code": provider_code}


@router.post("/{provider_code}/test")
def test_provider_endpoint(
    provider_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:read")),
):
    p = db.query(AIProviderConfig).filter(AIProviderConfig.provider_code == provider_code).first()
    if not p:
        raise HTTPException(status_code=404, detail="Provedor não encontrado.")
    return test_ai_provider(db, p)


@router.get("/bindings")
def list_agent_bindings(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:read")),
):
    seed_ai_providers(db)
    agents = db.query(AutonomousSecurityAgent).order_by(AutonomousSecurityAgent.agent_code.asc()).all()
    bmap = {b.agent_code: b for b in db.query(AgentAIBinding).all()}
    default_p = db.query(AIProviderConfig).filter(AIProviderConfig.is_default == True).first()  # noqa: E712
    default_code = default_p.provider_code if default_p else "AI-LOCAL"
    return {
        "default_provider_code": default_code,
        "bindings": [
            {
                "agent_code": a.agent_code,
                "agent_name": a.name,
                "security_function": a.security_function,
                "provider_code": bmap[a.agent_code].provider_code if a.agent_code in bmap else default_code,
                "model_override": bmap[a.agent_code].model_override if a.agent_code in bmap else None,
                "fallback_provider_code": bmap[a.agent_code].fallback_provider_code if a.agent_code in bmap else "AI-LOCAL",
                "system_prompt_override": bmap[a.agent_code].system_prompt_override if a.agent_code in bmap else None,
            }
            for a in agents
        ],
    }


@router.put("/bindings/{agent_code}")
def upsert_agent_binding(
    agent_code: str,
    payload: AgentBindingUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:configure")),
):
    if not db.query(AutonomousSecurityAgent).filter(AutonomousSecurityAgent.agent_code == agent_code).first():
        raise HTTPException(status_code=404, detail=f"Agente '{agent_code}' não encontrado.")
    if not db.query(AIProviderConfig).filter(AIProviderConfig.provider_code == payload.provider_code).first():
        raise HTTPException(status_code=404, detail=f"Provedor '{payload.provider_code}' não encontrado.")
    binding = db.query(AgentAIBinding).filter(AgentAIBinding.agent_code == agent_code).first()
    if not binding:
        binding = AgentAIBinding(agent_code=agent_code, **payload.model_dump())
        db.add(binding)
    else:
        for k, v in payload.model_dump().items():
            setattr(binding, k, v)
    append_chained_audit_log(
        db, current_user.get("username") or current_user.get("sub", "admin"),
        current_user.get("role", "admin"), "BIND_AGENT_AI_PROVIDER", "SECURITY_AGENT", agent_code,
        f"provider={payload.provider_code} model={payload.model_override or 'default'} fallback={payload.fallback_provider_code}",
    )
    db.commit()
    return {"agent_code": agent_code, **payload.model_dump()}


@router.post("/invoke-agent")
def invoke_agent_endpoint(
    payload: InvokeAgentAIRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("agents:run")),
):
    try:
        return invoke_agent_with_ai(
            db=db,
            agent_code=payload.agent_code,
            prompt=payload.prompt,
            data_classification=payload.data_classification,
            provider_code_override=payload.provider_code_override,
            actor=current_user.get("username") or current_user.get("sub", "operator"),
            actor_role=current_user.get("role", "admin"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
