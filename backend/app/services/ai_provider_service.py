"""Universal Provider-Agnostic AI Runtime Service.

Allows EVERY Panthera onca autonomous agent to run on ANY AI service:
- local_deterministic (default, 100% air-gapped, zero external calls)
- openai (GPT-4o / GPT-4.1 / o3)
- anthropic (Claude Sonnet / Opus)
- gemini (Google Gemini 2.5 Pro / Flash)
- azure_openai (Enterprise VNet / Private Endpoint)
- aws_bedrock (Sovereign / GovCloud Bedrock endpoint)
- ollama (Self-Hosted Air-Gapped LLM)
- vllm (vLLM / TGI / LM Studio / Groq / Mistral / DeepSeek / OpenRouter — any OpenAI-compatible API)

Security invariants:
1. API keys are NEVER returned in plaintext (env_var reference or Fernet-encrypted vault).
2. Every prompt passes AIAgentGuardrailsService.inspect_prompt() before dispatch.
3. Optional PII/Secret redaction masks emails, CPFs, JWTs, bearer tokens & secret keys.
4. Data Classification Ceiling prevents sending CUI/Restricted payloads to non-sovereign external clouds.
5. Graceful fallback to local_deterministic (or configured fallback) on missing key, policy block, or network error.
"""

import json
import os
import re
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.classification import CLASSIFICATION_TIER, normalize_classification
from app.core.time_utils import utc_now_naive
from app.core.validators import validate_http_url
from app.core.vault import _get_fernet
from app.models.agents import AutonomousSecurityAgent
from app.models.ai_providers import AgentAIBinding, AIProviderConfig
from app.models.defensive import SecurityIncident
from app.models.grc import GRCControl
from app.models.offensive import ExposureVulnerability
from app.models.platform_pillars import DevSecOpsPipelineRun, IngestionRecord
from app.models.regulatory import RegulatoryBaseline
from app.services.ai_guardrails_service import AIAgentGuardrailsService
from app.services.sod_service import append_chained_audit_log

SUPPORTED_PROVIDER_TYPES = [
    "local_deterministic",
    "openai",
    "anthropic",
    "gemini",
    "azure_openai",
    "aws_bedrock",
    "ollama",
    "vllm",
]

SEED_PROVIDERS: List[Dict[str, Any]] = [
    {
        "provider_code": "AI-LOCAL",
        "name": "Panthera Local Deterministic (Air-Gapped)",
        "provider_type": "local_deterministic",
        "base_url": None,
        "default_model": "panthera-rules-v2",
        "auth_mode": "none",
        "api_key_env_var": None,
        "data_classification_ceiling": "Restricted",
        "redact_pii": False,
        "is_air_gapped": True,
        "is_default": True,
        "notes": "Motor determinístico local 100% offline/air-gapped (zero chamadas externas, zero custo, zero alucinação).",
    },
    {
        "provider_code": "AI-OLLAMA",
        "name": "Ollama Self-Hosted (Air-Gapped LLM)",
        "provider_type": "ollama",
        "base_url": "http://127.0.0.1:11434/api/chat",
        "default_model": "llama3.1:8b",
        "auth_mode": "none",
        "api_key_env_var": None,
        "data_classification_ceiling": "Restricted",
        "redact_pii": False,
        "is_air_gapped": True,
        "is_default": False,
        "notes": "Inferência LLM 100% local/on-prem compatível com ambientes soberanos, governo e defesa.",
    },
    {
        "provider_code": "AI-VLLM-CUSTOM",
        "name": "vLLM / OpenAI-Compatible (Groq, Mistral, DeepSeek, On-Prem)",
        "provider_type": "vllm",
        "base_url": "http://127.0.0.1:8001/v1/chat/completions",
        "default_model": "mistral-small-latest",
        "auth_mode": "env_var",
        "api_key_env_var": "CUSTOM_LLM_API_KEY",
        "data_classification_ceiling": "CUI",
        "redact_pii": True,
        "is_air_gapped": True,
        "is_default": False,
        "notes": "Adaptador universal OpenAI-compatible para clusters vLLM/TGI privados ou APIs externas compatíveis.",
    },
    {
        "provider_code": "AI-OPENAI",
        "name": "OpenAI (GPT-4.1 / GPT-4o / o3)",
        "provider_type": "openai",
        "base_url": "https://api.openai.com/v1/chat/completions",
        "default_model": "gpt-4o-mini",
        "auth_mode": "env_var",
        "api_key_env_var": "OPENAI_API_KEY",
        "data_classification_ceiling": "Internal",
        "redact_pii": True,
        "is_air_gapped": False,
        "is_default": False,
        "notes": "Use OPENAI_API_KEY via variável de ambiente ou salve no cofre criptografado Fernet.",
    },
    {
        "provider_code": "AI-ANTHROPIC",
        "name": "Anthropic (Claude Sonnet / Opus)",
        "provider_type": "anthropic",
        "base_url": "https://api.anthropic.com/v1/messages",
        "default_model": "claude-3-5-sonnet-latest",
        "auth_mode": "env_var",
        "api_key_env_var": "ANTHROPIC_API_KEY",
        "data_classification_ceiling": "Internal",
        "redact_pii": True,
        "is_air_gapped": False,
        "is_default": False,
        "notes": "Ideal para revisão de código segura, threat modeling e síntese executiva.",
    },
    {
        "provider_code": "AI-GEMINI",
        "name": "Google Gemini (2.5 Pro / Flash)",
        "provider_type": "gemini",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/models",
        "default_model": "gemini-2.5-flash",
        "auth_mode": "env_var",
        "api_key_env_var": "GEMINI_API_KEY",
        "data_classification_ceiling": "Internal",
        "redact_pii": True,
        "is_air_gapped": False,
        "is_default": False,
        "notes": "Alta velocidade para triagem SOC, correlação de logs e análise multimodal.",
    },
    {
        "provider_code": "AI-AZURE-OAI",
        "name": "Azure OpenAI (Enterprise Private Endpoint)",
        "provider_type": "azure_openai",
        "base_url": "https://YOUR-RESOURCE.openai.azure.com/openai/deployments/gpt-4o/chat/completions?api-version=2024-08-01-preview",
        "default_model": "gpt-4o",
        "auth_mode": "env_var",
        "api_key_env_var": "AZURE_OPENAI_API_KEY",
        "data_classification_ceiling": "CUI",
        "redact_pii": True,
        "is_air_gapped": False,
        "is_default": False,
        "notes": "Suporta Private Link / VNet corporativa para bancos, saúde e setores regulados.",
    },
    {
        "provider_code": "AI-BEDROCK",
        "name": "AWS Bedrock Gateway (Enterprise / GovCloud)",
        "provider_type": "aws_bedrock",
        "base_url": "https://bedrock-runtime.us-east-1.amazonaws.com",
        "default_model": "anthropic.claude-3-5-sonnet-20241022-v2:0",
        "auth_mode": "env_var",
        "api_key_env_var": "AWS_BEDROCK_PROXY_TOKEN",
        "data_classification_ceiling": "CUI",
        "redact_pii": True,
        "is_air_gapped": False,
        "is_default": False,
        "notes": "Suporta proxy OpenAI-compatible sobre Bedrock ou endpoints soberanos GovCloud.",
    },
]

_PII_PATTERNS = [
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b"), "[REDACTED_CPF]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,})\b"), "[REDACTED_SECRET]"),
]


def redact_sensitive_text(text: str) -> Tuple[str, int]:
    """Mask emails, CPFs, JWTs and common API key patterns before external LLM dispatch."""
    count = 0
    out = text or ""
    for pat, repl in _PII_PATTERNS:
        out, n = pat.subn(repl, out)
        count += n
    return out, count


def mask_api_key(raw: str) -> str:
    cleaned = (raw or "").strip()
    if len(cleaned) <= 8:
        return "****"
    return f"{cleaned[:3]}...{cleaned[-4:]}"


def encrypt_api_key(raw: str) -> str:
    return _get_fernet().encrypt(raw.encode("utf-8")).decode("utf-8")


def decrypt_api_key(provider: AIProviderConfig) -> Optional[str]:
    if provider.auth_mode == "env_var" and provider.api_key_env_var:
        return os.environ.get(provider.api_key_env_var)
    if provider.auth_mode == "encrypted_vault" and provider.api_key_encrypted:
        try:
            return _get_fernet().decrypt(provider.api_key_encrypted.encode("utf-8")).decode("utf-8")
        except Exception:
            return None
    return None


def seed_ai_providers(db: Session) -> None:
    created = False
    for item in SEED_PROVIDERS:
        if not db.query(AIProviderConfig).filter(AIProviderConfig.provider_code == item["provider_code"]).first():
            db.add(AIProviderConfig(**item))
            created = True
    if created:
        db.commit()


def serialize_provider(p: AIProviderConfig) -> Dict[str, Any]:
    has_env_key = bool(p.api_key_env_var and os.environ.get(p.api_key_env_var))
    has_vault_key = bool(p.api_key_encrypted)
    credentials_ready = (
        p.provider_type in ("local_deterministic", "ollama")
        or (p.auth_mode == "none")
        or has_env_key
        or has_vault_key
    )
    return {
        "provider_code": p.provider_code,
        "name": p.name,
        "provider_type": p.provider_type,
        "base_url": p.base_url,
        "default_model": p.default_model,
        "auth_mode": p.auth_mode,
        "api_key_env_var": p.api_key_env_var,
        "api_key_preview": p.api_key_preview,  # Masked only — NEVER plaintext!
        "credentials_ready": credentials_ready,
        "data_classification_ceiling": p.data_classification_ceiling,
        "redact_pii": bool(p.redact_pii),
        "timeout_seconds": int(p.timeout_seconds or 15),
        "max_tokens": int(p.max_tokens or 1024),
        "temperature": float(p.temperature if p.temperature is not None else 0.2),
        "is_air_gapped": bool(p.is_air_gapped),
        "is_default": bool(p.is_default),
        "is_enabled": bool(p.is_enabled),
        "total_invocations": int(p.total_invocations or 0),
        "last_latency_ms": p.last_latency_ms,
        "last_status": p.last_status,
        "notes": p.notes,
        "last_tested_at": p.last_tested_at.isoformat() if p.last_tested_at else None,
    }


def _check_provider_readiness(p: AIProviderConfig) -> Tuple[bool, str, str]:
    if not p.is_enabled:
        return False, "disabled", "Provedor desabilitado pelo administrador."
    if p.provider_type == "local_deterministic":
        return True, "ready_local", "Motor determinístico local ativo (100% air-gapped, sem chave necessária)."
    if not p.base_url or "YOUR-RESOURCE" in p.base_url:
        return False, "missing_endpoint", "Configure uma URL/endpoint válido para este provedor."
    try:
        # Allow private/loopback URLs for self-hosted Ollama/vLLM; block cloud metadata always
        validate_http_url(p.base_url, "base_url", allow_private=True)
    except Exception as exc:
        return False, "invalid_url", str(exc)
    if p.provider_type != "ollama" and p.auth_mode != "none":
        key = decrypt_api_key(p)
        if not key:
            hint = f"variável {p.api_key_env_var}" if p.auth_mode == "env_var" else "chave no cofre Fernet"
            return False, "missing_credentials", f"Credencial ausente ({hint}). Configure BYOK ou use fallback local."
    return True, "ready_remote", f"Provedor {p.provider_type} configurado e pronto ({p.default_model})."


def test_ai_provider(db: Session, provider: AIProviderConfig) -> Dict[str, Any]:
    ok, status_code, message = _check_provider_readiness(provider)
    provider.last_status = status_code
    provider.last_tested_at = utc_now_naive()
    db.commit()
    return {
        "provider_code": provider.provider_code,
        "ready": ok,
        "status": status_code,
        "message": message,
        "is_air_gapped": bool(provider.is_air_gapped),
        "data_classification_ceiling": provider.data_classification_ceiling,
    }


def _call_external_llm(provider: AIProviderConfig, model: str, system_prompt: str, user_prompt: str, temperature: float) -> str:
    """Invoke external/self-hosted AI service via standard library HTTP with TLS & strict timeout."""
    api_key = decrypt_api_key(provider)
    timeout = max(3, min(60, int(provider.timeout_seconds or 15)))
    ptype = provider.provider_type
    base_url = (provider.base_url or "").strip()
    validate_http_url(base_url, "base_url", allow_private=True)

    headers = {"Content-Type": "application/json", "User-Agent": "PantheraOnca-AIRuntime/2027.26"}
    if ptype in ("openai", "vllm", "aws_bedrock"):
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        body = {
            "model": model,
            "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}],
            "temperature": temperature,
            "max_tokens": int(provider.max_tokens or 1024),
        }
        url = base_url
    elif ptype == "azure_openai":
        if api_key:
            headers["api-key"] = api_key
        body = {
            "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}],
            "temperature": temperature,
            "max_tokens": int(provider.max_tokens or 1024),
        }
        url = base_url
    elif ptype == "anthropic":
        headers["x-api-key"] = api_key or ""
        headers["anthropic-version"] = "2023-06-01"
        body = {
            "model": model,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
            "temperature": temperature,
            "max_tokens": int(provider.max_tokens or 1024),
        }
        url = base_url
    elif ptype == "gemini":
        sep = "&" if "?" in base_url else "?"
        url = f"{base_url.rstrip('/')}/{model}:generateContent{sep}key={api_key or ''}"
        body = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": temperature, "maxOutputTokens": int(provider.max_tokens or 1024)},
        }
    elif ptype == "ollama":
        body = {
            "model": model,
            "stream": False,
            "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}],
        }
        url = base_url
    else:
        raise ValueError(f"Unsupported provider_type: {ptype}")

    # URL scheme validated by validate_http_url above
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")  # noqa: S310
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310  # nosec B310
        data = json.loads(resp.read().decode("utf-8"))

    if ptype in ("openai", "vllm", "azure_openai", "aws_bedrock"):
        return data["choices"][0]["message"]["content"]
    if ptype == "anthropic":
        return data["content"][0]["text"]
    if ptype == "gemini":
        return data["candidates"][0]["content"]["parts"][0]["text"]
    if ptype == "ollama":
        return data["message"]["content"]
    return str(data)


def _local_deterministic_response(db: Session, agent: AutonomousSecurityAgent, task_prompt: str, classification: str) -> str:
    """Zero-hallucination, air-gapped local reasoning grounded in live database telemetry."""
    open_inc = db.query(SecurityIncident).filter(SecurityIncident.status != "Closed").count()
    crit_cves = db.query(ExposureVulnerability).filter(ExposureVulnerability.cvss_score >= 9.0).count()
    low_ctrls = db.query(GRCControl).filter(GRCControl.compliance_score < 85.0).count()
    unsigned_sbom = db.query(DevSecOpsPipelineRun).filter(DevSecOpsPipelineRun.signature_status.in_(["unsigned", "invalid", "unverified_missing_key"])).count()
    regs_count = db.query(RegulatoryBaseline).count()
    cui_batches = db.query(IngestionRecord).filter(IngestionRecord.data_classification.in_(["CUI", "Restricted"])).count()
    return (
        f"[Panthera Local AI • {agent.agent_code} — {agent.name}]\n"
        f"Modo: 100% Air-Gapped / Determinístico | Classificação: {classification}\n"
        f"Tarefa recebida: {task_prompt[:240]}\n"
        f"Telemetria viva consultada:\n"
        f"- Incidentes abertos: {open_inc}\n"
        f"- CVEs críticas (CVSS ≥ 9.0): {crit_cves}\n"
        f"- Controles GRC < 85%: {low_ctrls}\n"
        f"- Pipelines/SBOM sem assinatura verificada: {unsigned_sbom}\n"
        f"- Linhas de base globais monitoradas: {regs_count} | Lotes CUI/Restricted: {cui_batches}\n"
        f"Recomendação autônoma ({agent.security_function}): "
        f"priorizar remediação via playbook/ITSM respeitando o modo atual do agente ('{agent.mode}') e trilha de auditoria SHA-256."
    )


def get_or_default_provider(db: Session, provider_code: Optional[str]) -> AIProviderConfig:
    if provider_code:
        p = db.query(AIProviderConfig).filter(AIProviderConfig.provider_code == provider_code).first()
        if p:
            return p
    d = db.query(AIProviderConfig).filter(AIProviderConfig.is_default == True).first()  # noqa: E712
    if d:
        return d
    seed_ai_providers(db)
    return db.query(AIProviderConfig).filter(AIProviderConfig.provider_code == "AI-LOCAL").first()


def invoke_agent_with_ai(
    db: Session,
    agent_code: str,
    prompt: str,
    data_classification: str = "Internal",
    provider_code_override: Optional[str] = None,
    actor: str = "operator",
    actor_role: str = "admin",
) -> Dict[str, Any]:
    """Execute a task for any agent through its bound (or overridden) AI service with full guardrails."""
    seed_ai_providers(db)
    agent = db.query(AutonomousSecurityAgent).filter(AutonomousSecurityAgent.agent_code == agent_code).first()
    if not agent:
        raise ValueError(f"Agent '{agent_code}' not found.")

    classification = normalize_classification(data_classification, strict=True)

    # 1. Pre-flight AI Guardrail inspection
    guard = AIAgentGuardrailsService.inspect_prompt(prompt)
    if not guard["is_safe"]:
        append_chained_audit_log(
            db, actor, actor_role, "AI_RUNTIME_GUARDRAIL_BLOCK", "SECURITY_AGENT", agent_code,
            f"Blocked unsafe prompt: {guard['threat_category']} ({guard['risk_score']})",
        )
        db.commit()
        return {
            "agent_code": agent_code,
            "blocked_by_guardrail": True,
            "guardrail": guard,
            "data_classification": classification,
            "output": f"⛔ Bloqueado pelo Guardrail de IA: {guard['threat_category']}.",
            "fallback_used": False,
        }

    # 2. Resolve binding & target provider
    binding = db.query(AgentAIBinding).filter(AgentAIBinding.agent_code == agent_code).first()
    target_code = provider_code_override or (binding.provider_code if binding else None)
    provider = get_or_default_provider(db, target_code)
    model = (binding.model_override if (binding and binding.model_override and not provider_code_override) else None) or provider.default_model
    temperature = (binding.temperature_override if (binding and binding.temperature_override is not None) else None)
    if temperature is None:
        temperature = float(provider.temperature if provider.temperature is not None else 0.2)

    # 3. Data Classification Ceiling Gate (blocks leaking CUI/Restricted to external non-sovereign clouds!)
    fallback_used = False
    fallback_reason = None
    classification_blocked = False
    if CLASSIFICATION_TIER[classification] > CLASSIFICATION_TIER[normalize_classification(provider.data_classification_ceiling)]:
        classification_blocked = True
        fallback_used = True
        fallback_reason = (
            f"Política de Classificação: provedor '{provider.provider_code}' tem teto "
            f"'{provider.data_classification_ceiling}' < '{classification}'. Redirecionado para AI-LOCAL (air-gapped)."
        )

    # 4. PII / Secret redaction for external non-air-gapped providers
    should_redact = bool(provider.redact_pii if (not binding or binding.redact_pii_override is None) else binding.redact_pii_override)
    sent_prompt = prompt
    redacted_count = 0
    if should_redact and not provider.is_air_gapped and not fallback_used:
        sent_prompt, redacted_count = redact_sensitive_text(prompt)

    system_prompt = (binding.system_prompt_override if (binding and binding.system_prompt_override) else None) or (
        f"You are {agent.name} ({agent.agent_code}), a specialized autonomous operator for "
        f"{agent.security_function} in the Panthera onca Cybersecurity Mesh platform. "
        f"Bound RBAC role: {agent.bound_role}. Operate strictly within least-privilege, Zero Trust, and Security by Design."
    )

    # 5. Invoke provider or fallback cleanly
    t0 = time.perf_counter()
    used_provider_code = provider.provider_code
    used_provider_type = provider.provider_type
    output_text = ""

    if not fallback_used and provider.provider_type != "local_deterministic":
        ready, _, reason = _check_provider_readiness(provider)
        if not ready:
            fallback_used = True
            fallback_reason = reason
        else:
            try:
                output_text = _call_external_llm(provider, model, system_prompt, sent_prompt, temperature)
            except Exception as exc:
                fallback_used = True
                fallback_reason = f"Falha na chamada ao provedor '{provider.provider_code}': {exc}"

    if fallback_used or provider.provider_type == "local_deterministic":
        output_text = _local_deterministic_response(db, agent, prompt, classification)
        used_provider_code = "AI-LOCAL"
        used_provider_type = "local_deterministic"

    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
    provider.total_invocations = (provider.total_invocations or 0) + 1
    provider.last_latency_ms = latency_ms
    provider.last_status = "fallback_local" if fallback_used else "ok"

    append_chained_audit_log(
        db, actor, actor_role, "AI_RUNTIME_INVOKE", "SECURITY_AGENT", agent_code,
        f"requested={provider.provider_code} used={used_provider_code} class={classification} redacted={redacted_count} fallback={fallback_used} ({latency_ms}ms)",
    )
    db.commit()

    return {
        "agent_code": agent_code,
        "agent_name": agent.name,
        "requested_provider": provider.provider_code,
        "used_provider": used_provider_code,
        "used_provider_type": used_provider_type,
        "model": model if not fallback_used else "panthera-rules-v2",
        "data_classification": classification,
        "classification_blocked": classification_blocked,
        "pii_redacted_count": redacted_count,
        "guardrail": guard,
        "blocked_by_guardrail": False,
        "fallback_used": fallback_used,
        "fallback_reason": fallback_reason,
        "latency_ms": latency_ms,
        "output": output_text,
    }
