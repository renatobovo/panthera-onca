"""Identity Fabric, OpenID CAEP/SSF 4-Stage Closed Loop, ITDR 4-Vector Matrix & Connector Hub (v2027.55)."""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.time_utils import utc_iso, utc_now_naive
from app.models.architecture import AIAgentControl
from app.models.connectors import SecurityConnector
from app.models.csma import IdentityFabricNode
from app.models.iam_lifecycle import UserSessionRecord
from app.models.platform_pillars import ITDRThreatEvent
from app.models.users import AuditLog, User

CAEP_EVENT_SPECS: Dict[str, Dict[str, Any]] = {
    "session-revoked": {
        "uri": "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
        "label_pt": "Sessão Revogada (AiTM / Comprometimento)",
        "label_en": "Session Revoked (AiTM / Compromise)",
        "default_decision": "revoke_session",
        "severity": "Critical",
        "mitre": "T1539",
        "vector": "human",
        "risk_delta": 94.0,
        "recommended_action_pt": "Revogar token OAuth/OIDC, encerrar sessões ZTNA/SSH e exigir re-atestação Passkey FIDO2.",
    },
    "credential-change": {
        "uri": "https://schemas.openid.net/secevent/caep/event-type/credential-change",
        "label_pt": "Alteração / Vazamento de Credencial ou API Key",
        "label_en": "Credential / API Key Change or Leak",
        "default_decision": "rotate_key",
        "severity": "High",
        "mitre": "T1552.001",
        "vector": "nhi",
        "risk_delta": 86.0,
        "recommended_action_pt": "Rotacionar imediatamente chave/segredo NHI, revogar credenciais antigas e emitir token efêmero JIT.",
    },
    "device-compliance-change": {
        "uri": "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change",
        "label_pt": "Perda de Conformidade do Dispositivo",
        "label_en": "Device Compliance Change",
        "default_decision": "step_up_mfa",
        "severity": "High",
        "mitre": "T1078",
        "vector": "human",
        "risk_delta": 72.0,
        "recommended_action_pt": "Exigir MFA resistente a phishing (step-up), isolar acesso Tier-0 e disparar remediação EDR.",
    },
    "token-claims-change": {
        "uri": "https://schemas.openid.net/secevent/caep/event-type/token-claims-change",
        "label_pt": "Anomalia de Claims / Escopo (Bot / ATO)",
        "label_en": "Token Claims / Scope Anomaly (Bot / ATO)",
        "default_decision": "step_up_mfa",
        "severity": "High",
        "mitre": "T1110.004",
        "vector": "bot",
        "risk_delta": 78.0,
        "recommended_action_pt": "Aplicar desafio criptográfico na borda, rate-limiting dinâmico e reavaliar claims no IdP.",
    },
    "assurance-level-change": {
        "uri": "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change",
        "label_pt": "Mudança de Nível de Garantia (Sequestro Agente IA / MCP)",
        "label_en": "Assurance Level Change (AI Agent / MCP Hijack)",
        "default_decision": "quarantine_agent",
        "severity": "Critical",
        "mitre": "AML.T0051",
        "vector": "ai_agent",
        "risk_delta": 96.0,
        "recommended_action_pt": "Cortar cadeia de execução do agente IA, bloquear tool calls MCP e colocar identidade delegada em quarentena.",
    },
    "risc-account-disabled": {
        "uri": "https://schemas.openid.net/secevent/risc/event-type/account-disabled",
        "label_pt": "RISC — Conta Desativada (Offboarding RH / Órfã)",
        "label_en": "RISC — Account Disabled (HR Offboarding / Orphan)",
        "default_decision": "revoke_session",
        "severity": "High",
        "mitre": "T1078.004",
        "vector": "human",
        "risk_delta": 90.0,
        "recommended_action_pt": "Propagar encerramento imediato SCIM + CAEP em todos os receptores SaaS, Cloud e PAM.",
    },
}

CAEP_SOURCE_TOOLS = [
    {"key": "EDR", "label": "EDR / XDR (CrowdStrike, Wazuh, Defender)"},
    {"key": "SIEM", "label": "SIEM / SOAR (Sentinel, Splunk, OCSF Bus)"},
    {"key": "HR", "label": "RH / IGA (Workday, SailPoint, SCIM 2.0)"},
    {"key": "PAM", "label": "PAM / Secrets (CyberArk, HashiCorp Vault)"},
    {"key": "IdP", "label": "IdP / SSO (Entra ID, Okta ITP, Keycloak)"},
    {"key": "MCP", "label": "AI Gateway / MCP Guardrail (Tool Call Inspector)"},
]

CAEP_FOUR_STAGES: List[Dict[str, str]] = [
    {
        "stage": "1",
        "name": "Emissão de Sinais",
        "component": "Fontes (EDR, SIEM, RH, PAM, IdP, MCP)",
        "action": "Detecta mudança de risco (ex.: dispositivo comprometido, desligamento no RH, prompt injection) e emite evento CAEP/RISC.",
    },
    {
        "stage": "2",
        "name": "Transporte",
        "component": "Identity Fabric / Hub SSF (RFC 8417)",
        "action": "Roteia Security Event Tokens (SETs) assinados dos Transmitters para todos os Receivers inscritos.",
    },
    {
        "stage": "3",
        "name": "Decisão",
        "component": "Motor de Orquestração e Políticas",
        "action": "Cruza o sinal recebido com contexto da identidade, risco do nó e regras de negócio (keep / step-up MFA / revogar / rotacionar / quarentenar).",
    },
    {
        "stage": "4",
        "name": "Aplicação (Enforcement)",
        "component": "PEPs (IdP, SaaS, ZTNA, Proxy, AI Gateway)",
        "action": "Encerra sessão ativa, revoga tokens OAuth, rotaciona chave NHI ou derruba conexão privilegiada em segundos.",
    },
]

ITDR_VECTOR_MATRIX: List[Dict[str, Any]] = [
    {
        "vector_key": "human",
        "title": "Identidades Humanas",
        "ratio_note": "1× base (alvo primário de escalonamento e movimento lateral)",
        "threats": [
            "AiTM (Adversary-in-the-Middle) com roubo de token de sessão",
            "Fadiga de MFA e password spraying",
            "Comprometimento de contas privilegiadas (PAM)",
        ],
        "common_vector": "Roubo de cookie/token de sessão (AiTM)",
        "telemetry_signal": "Mudança brusca de ASN/IP durante sessão ativa",
        "automated_response": "Revogação de token via CAEP + Step-up MFA (FIDO2)",
        "itdr_focus": "Monitoramento contínuo pós-autenticação (CAEP/SSF), viagens impossíveis, UEBA e revogação instantânea.",
        "accent": "cyan",
    },
    {
        "vector_key": "nhi",
        "title": "Chaves de API, Segredos & NHI",
        "ratio_note": "Benchmark de mercado: até 45:1 em relação a identidades humanas na nuvem",
        "threats": [
            "Chaves hardcoded vazadas em repositórios Git",
            "Roubo de tokens OAuth/JWT em memória ou logs",
            "Contas de serviço órfãs (zombie identities) com privilégio excessivo",
        ],
        "common_vector": "Vazamento em repositório ou abuso de token",
        "telemetry_signal": "Chamada de API fora do padrão histórico ou origem",
        "automated_response": "Rotação imediata da chave + bloqueio de IP + token JIT",
        "itdr_focus": "Descoberta contínua de segredos, análise de uso anômalo (ex.: chave CI/CD lendo BD de produção) e credenciais efêmeras.",
        "accent": "amber",
    },
    {
        "vector_key": "bot",
        "title": "Bots & Automação Maliciosa",
        "ratio_note": "Escala massiva na camada de aplicação e borda de autenticação",
        "threats": [
            "Credential stuffing distribuído",
            "Account Takeover (ATO) automatizado",
            "Raspagem abusiva via API e fraude de criação de contas",
        ],
        "common_vector": "Credential stuffing distribuído",
        "telemetry_signal": "Alta taxa de falhas de login + assinatura TLS anômala",
        "automated_response": "Desafio criptográfico + rate-limiting dinâmico na borda",
        "itdr_focus": "Telemetria de dispositivos, biometria comportamental, detecção de padrões não humanos e bloqueio pré-autenticação.",
        "accent": "purple",
    },
    {
        "vector_key": "ai_agent",
        "title": "Agentes de IA & Modelos (MCP)",
        "ratio_note": "Identidade ativa autônoma que invoca APIs e ferramentas via MCP",
        "threats": [
            "Prompt Injection indireto (Confused Deputy)",
            "Excesso de escopo delegável (over-privileged agents)",
            "Vazamento de dados sensíveis via tool calling não autorizado",
        ],
        "common_vector": "Sequestro de contexto (Prompt Injection)",
        "telemetry_signal": "Tentativa de acesso a recursos fora do escopo da tarefa",
        "automated_response": "Corte da cadeia de execução + quarentena do agente",
        "itdr_focus": "Governança de delegação (menor escopo do solicitante), inspeção de intenção em tool calls LLM e sandbox de execução.",
        "accent": "emerald",
    },
]

NHI_GOVERNANCE_PILLARS: List[Dict[str, str]] = [
    {
        "code": "NHI-01",
        "title": "Descoberta Contínua de Segredos",
        "detail": "Varredura de repositórios Git, imagens Docker, CI/CD e cofres (Vault/Secrets Manager) para localizar chaves e tokens órfãos.",
    },
    {
        "code": "NHI-02",
        "title": "Credenciais Efêmeras (Just-In-Time)",
        "detail": "Substituição de chaves estáticas de longa duração por certificados OIDC/SPIFFE/Teleport com TTL curto (15 min).",
    },
    {
        "code": "NHI-03",
        "title": "Escopo de Delegação para Agentes de IA",
        "detail": "Tokens delegados de agentes MCP herdam apenas o escopo estrito do usuário solicitante com orçamento de chamadas e HITL.",
    },
    {
        "code": "NHI-04",
        "title": "Poda de Identidades Zumbis",
        "detail": "Quarentena e desativação automática de service accounts e API keys sem uso ou sem proprietário humano ativo.",
    },
]

INTEGRATION_ARCHITECTURE_FLOW: List[Dict[str, str]] = [
    {
        "layer": "Telemetria & Fontes ITDR",
        "standards": "Entra / Okta / AD / Vault / API GW / MCP",
        "role": "Gera eventos de autenticação, Kerberos/NTLM, uso de segredos, bot signals e tool calls de agentes de IA.",
    },
    {
        "layer": "Normalização OCSF v1.2 / v1.3",
        "standards": "OCSF Classes 3001–3006 (IAM & Auth)",
        "role": "Elimina esquemas proprietários permitindo correlação cruzada Hot Real-Time + Federated Zero-Copy.",
    },
    {
        "layer": "Barramento CAEP / SSF (RFC 8417)",
        "standards": "OpenID Shared Signals Framework (SETs)",
        "role": "Transporta sinais de risco contínuo em segundos do emitter (EDR/SIEM/RH/MCP) até IdPs e PEPs.",
    },
    {
        "layer": "SIEM / SOAR & Enforcement Ativo",
        "standards": "OPA / Teleport / Cloudflare / Playbooks 4-Eyes",
        "role": "Executa revogação, step-up MFA, rotação de chaves NHI, abertura de ticket ITSM e trilha SHA-256.",
    },
]

LEADING_ITDR_CONNECTORS: List[Dict[str, Any]] = [
    {
        "tool_key": "okta",
        "name": "Okta Identity Threat Protection (Okta AI)",
        "vendor": "Okta",
        "category": "Identity Fabric",
        "pillar": "Defensive Security",
        "protocol": "OpenID CAEP / SSF + REST",
        "auth_type": "OAuth 2.0 / mTLS",
        "caep_support": "Nativo (Transmitter + Receiver)",
        "vectors": ["human", "bot"],
        "strength": "Reavaliação contínua pós-login com Universal Logout via CAEP/SSF.",
        "endpoint_url": "https://login.okta.com/.well-known/ssf-configuration",
    },
    {
        "tool_key": "entra_id",
        "name": "Microsoft Entra ID (Conditional Access / CAE)",
        "vendor": "Microsoft",
        "category": "Identity Fabric",
        "pillar": "Defensive Security",
        "protocol": "Graph API / CAE + CAEP",
        "auth_type": "OAuth 2.0 / mTLS",
        "caep_support": "Nativo (Continuous Access Eval)",
        "vectors": ["human", "nhi"],
        "strength": "Revogação quase instantânea de tokens em M365, Azure e apps federados.",
        "endpoint_url": "https://graph.microsoft.com/v1.0/identityProtection",
    },
    {
        "tool_key": "ms_defender_identity",
        "name": "Microsoft Defender for Identity",
        "vendor": "Microsoft",
        "category": "ITDR / Identity Fabric",
        "pillar": "Defensive Security",
        "protocol": "Graph Security API / OCSF",
        "auth_type": "OAuth 2.0 / mTLS",
        "caep_support": "Via Entra Risk Signals",
        "vectors": ["human", "nhi"],
        "strength": "Detecção profunda em AD on-prem, Kerberoasting, Pass-the-Hash e LDAP recon.",
        "endpoint_url": "https://api.security.microsoft.com/api/alerts_v2",
    },
    {
        "tool_key": "crowdstrike",
        "name": "CrowdStrike Falcon Identity Protection",
        "vendor": "CrowdStrike",
        "category": "EDR / XDR",
        "pillar": "Defensive Security",
        "protocol": "Falcon Streaming / OCSF",
        "auth_type": "OAuth 2.0 / mTLS",
        "caep_support": "Via Webhook / SSF Bridge",
        "vectors": ["human", "nhi"],
        "strength": "Correlação unificada endpoint + AD/Entra com MFA condicional inline.",
        "endpoint_url": "https://api.crowdstrike.com/identity-protection/combined/v1",
    },
    {
        "tool_key": "silverfort",
        "name": "Silverfort Unified Identity Protection",
        "vendor": "Silverfort",
        "category": "ITDR / Identity Fabric",
        "pillar": "Defensive Security",
        "protocol": "REST / SSF Bridge / Syslog",
        "auth_type": "API Key",
        "caep_support": "Bridge SSF / CAEP",
        "vectors": ["human", "nhi"],
        "strength": "Estende MFA e políticas ITDR a sistemas legados, PowerShell, SSH e service accounts.",
        "endpoint_url": "https://api.silverfort.example/v1/itdr/events",
    },
    {
        "tool_key": "cyberark",
        "name": "CyberArk Identity / PAM / Secrets ITDR",
        "vendor": "CyberArk",
        "category": "PAM / CIEM",
        "pillar": "Defensive Security",
        "protocol": "SCIM 2.0 / REST / Conjur",
        "auth_type": "OAuth 2.0 / mTLS",
        "caep_support": "Emissor de Sinais PAM",
        "vectors": ["human", "nhi"],
        "strength": "Proteção de sessões privilegiadas, cofre de segredos e rotação automática de NHIs.",
        "endpoint_url": "https://pam.panthera.local/PasswordVault/API",
    },
    {
        "tool_key": "sentinelone_identity",
        "name": "SentinelOne Singularity Identity",
        "vendor": "SentinelOne",
        "category": "ITDR / Identity Fabric",
        "pillar": "Defensive Security",
        "protocol": "REST / Syslog OCSF",
        "auth_type": "Bearer Token",
        "caep_support": "Webhook / SOAR Adapter",
        "vectors": ["human", "nhi"],
        "strength": "Deception de identidade (honeytokens) e bloqueio de enumeração AD/Entra em tempo real.",
        "endpoint_url": "https://identity.sentinelone.example/web/api/v2.1",
    },
    {
        "tool_key": "ping_identity",
        "name": "Ping Identity / PingOne Protect",
        "vendor": "Ping Identity",
        "category": "ITDR / Identity Fabric",
        "pillar": "Defensive Security",
        "protocol": "OpenID CAEP / SSF + REST",
        "auth_type": "OAuth 2.0 / mTLS",
        "caep_support": "Nativo (OpenID SSF Hub)",
        "vectors": ["human", "bot"],
        "strength": "Motor de risco comportamental, proteção CIAM/bot e orquestração SSF nativa.",
        "endpoint_url": "https://auth.pingone.example/.well-known/ssf-configuration",
    },
    {
        "tool_key": "teleport",
        "name": "Teleport Zero Trust Access Plane",
        "vendor": "Teleport",
        "category": "Zero Trust Access",
        "pillar": "Secure Architecture",
        "protocol": "gRPC / mTLS / SSH Certs",
        "auth_type": "OAuth 2.0 / mTLS",
        "caep_support": "Receptor de Revogação JIT",
        "vectors": ["human", "nhi", "ai_agent"],
        "strength": "Certificados efêmeros (Machine ID) para SSH, Kubernetes, bancos e agentes de IA.",
        "endpoint_url": "https://teleport.panthera.local:443/v1/sessions",
    },
    {
        "tool_key": "astrix_nhi",
        "name": "Astrix Security (NHI Governance)",
        "vendor": "Astrix Security",
        "category": "NHI / Secrets Security",
        "pillar": "Defensive Security",
        "protocol": "REST / Webhook / OCSF",
        "auth_type": "Bearer Token",
        "caep_support": "Emissor NHI Risk Signals",
        "vectors": ["nhi", "ai_agent"],
        "strength": "Inventário contínuo de API keys, OAuth tokens, bots e segredos de agentes SaaS/CI/CD.",
        "endpoint_url": "https://api.astrix.example/v1/nhi/findings",
    },
    {
        "tool_key": "veza_identity",
        "name": "Veza Authorization Graph",
        "vendor": "Veza",
        "category": "IAM / Authorization Graph",
        "pillar": "GRC",
        "protocol": "REST / GraphQL / OCSF",
        "auth_type": "API Key",
        "caep_support": "CIEM / Entitlement Signals",
        "vectors": ["human", "nhi", "ai_agent"],
        "strength": "Grafo de permissões efetivas (quem pode acessar o quê) entre humanos, NHIs e dados.",
        "endpoint_url": "https://api.veza.example/v1/graph/effective-permissions",
    },
    {
        "tool_key": "cloudflare_bot_mgmt",
        "name": "Cloudflare Bot Management & Turnstile",
        "vendor": "Cloudflare",
        "category": "Bot / Edge ITDR",
        "pillar": "Defensive Security",
        "protocol": "REST / Logpush OCSF",
        "auth_type": "Bearer Token",
        "caep_support": "PEP de Borda (Rate-Limit/Challenge)",
        "vectors": ["bot", "human"],
        "strength": "Fingerprint TLS JA3/JA4, desafio criptográfico e mitigação de credential stuffing na borda.",
        "endpoint_url": "https://api.cloudflare.com/client/v4/zones/bot_management",
    },
]

_TOOL_INDEX = {item["tool_key"]: item for item in LEADING_ITDR_CONNECTORS}


def _classify_node_vector(principal_type: str) -> str:
    pt = (principal_type or "").lower()
    if "ai" in pt or "agent" in pt or "mcp" in pt:
        return "ai_agent"
    if "bot" in pt or "script" in pt:
        return "bot"
    if "machine" in pt or "service" in pt or "workload" in pt or "api" in pt or "nhi" in pt:
        return "nhi"
    return "human"


def _classify_itdr_event_vector(identity_type: str) -> str:
    it = (identity_type or "").lower()
    if "ai" in it or "agent" in it or "mcp" in it:
        return "ai_agent"
    if "bot" in it:
        return "bot"
    if "api" in it or "service" in it or "key" in it or "nhi" in it or "token" in it:
        return "nhi"
    return "human"


def build_identity_itdr_overview(db: Session) -> Dict[str, Any]:
    """Return full Identity Fabric, CAEP/SSF 4-stage loop, ITDR 4-vector comparison & 12-tool catalog."""
    nodes = db.query(IdentityFabricNode).order_by(IdentityFabricNode.risk_signal_score.desc()).all()
    events = db.query(ITDRThreatEvent).all()
    ai_agents_count = db.query(AIAgentControl).count()
    human_users_count = db.query(User).count()
    active_sessions_count = db.query(UserSessionRecord).filter(UserSessionRecord.status == "active").count()
    connectors = {c.connector_key: c for c in db.query(SecurityConnector).all()}

    vector_node_counts = {"human": 0, "nhi": 0, "bot": 0, "ai_agent": 0}
    vector_event_counts = {"human": 0, "nhi": 0, "bot": 0, "ai_agent": 0}
    for n in nodes:
        vector_node_counts[_classify_node_vector(n.principal_type)] += 1
    for e in events:
        vector_event_counts[_classify_itdr_event_vector(e.identity_type)] += 1

    # Enrich 4-vector matrix with live DB counts
    vectors = []
    for vec in ITDR_VECTOR_MATRIX:
        k = vec["vector_key"]
        vectors.append({
            **vec,
            "live_identities_count": vector_node_counts[k],
            "live_events_count": vector_event_counts[k],
        })

    # Enrich connector catalog with live DB state
    catalog = []
    connected_count = 0
    for item in LEADING_ITDR_CONNECTORS:
        conn = connectors.get(item["tool_key"])
        is_connected = conn is not None and conn.status in {"Connected", "Syncing", "Configured (Control Plane)"}
        if is_connected:
            connected_count += 1
        catalog.append({
            **item,
            "connected": is_connected,
            "status": conn.status if conn else "Available",
            "latency_ms": conn.latency_ms if conn else None,
            "records_synced": conn.records_synced_count if conn else 0,
            "integration_mode": "seeded_mesh" if (conn and conn.status == "Connected") else ("control_plane_profile" if conn else "available"),
        })

    revoked_nodes = sum(1 for n in nodes if n.caep_session_status == "Token Revoked")
    stepup_nodes = sum(1 for n in nodes if "Step-Up" in (n.caep_session_status or ""))
    quarantined_nodes = sum(1 for n in nodes if "Quarantin" in (n.caep_session_status or ""))
    excessive_priv_nodes = sum(1 for n in nodes if n.excessive_privilege_flag)

    return {
        "architecture_name": "Identity Fabric + OpenID CAEP/SSF + ITDR 4-Vector",
        "protocol_standard": "OpenID Shared Signals Framework (SSF) / CAEP / RFC 8417 (SET)",
        "honesty_note": "Execução local de plano de controle: o simulador CAEP/SSF gera descritor SET assinado com receipt SHA-256 e aplica estado em banco local (IdentityFabricNode, UserSessionRecord e AuditLog). Conectores externos registrados sem segredo de provedor operam como perfil de controle pronto para credenciais OAuth2/mTLS.",
        "summary": {
            "total_fabric_nodes": len(nodes),
            "human_users_registered": human_users_count,
            "ai_agent_controls": ai_agents_count,
            "active_sessions": active_sessions_count,
            "total_itdr_events": len(events),
            "revoked_nodes": revoked_nodes,
            "step_up_nodes": stepup_nodes,
            "quarantined_nodes": quarantined_nodes,
            "excessive_privilege_nodes": excessive_priv_nodes,
            "catalog_tools_total": len(catalog),
            "catalog_tools_connected": connected_count,
            "nhi_to_human_ratio_live": round((vector_node_counts["nhi"] + vector_node_counts["ai_agent"]) / max(1, vector_node_counts["human"]), 2),
            "nhi_to_human_ratio_benchmark": "45:1",
        },
        "four_stages": CAEP_FOUR_STAGES,
        "caep_event_types": [
            {"key": k, **{f: v[f] for f in ("uri", "label_pt", "label_en", "default_decision", "severity", "mitre", "vector")}}
            for k, v in CAEP_EVENT_SPECS.items()
        ],
        "source_tools": CAEP_SOURCE_TOOLS,
        "fabric_nodes": [
            {
                "node_id": n.node_id,
                "principal_name": n.principal_name,
                "principal_type": n.principal_type,
                "vector": _classify_node_vector(n.principal_type),
                "source_idp": n.source_idp,
                "risk_signal_score": n.risk_signal_score,
                "caep_session_status": n.caep_session_status,
                "excessive_privilege_flag": n.excessive_privilege_flag,
            }
            for n in nodes
        ],
        "itdr_vectors": vectors,
        "nhi_governance": NHI_GOVERNANCE_PILLARS,
        "integration_flow": INTEGRATION_ARCHITECTURE_FLOW,
        "itdr_connectors": catalog,
    }


def simulate_caep_ssf_loop(
    db: Session,
    *,
    principal_id: str,
    event_type: str,
    source_tool: str,
    reason: Optional[str] = None,
    actor_username: str = "csma_engine",
) -> Dict[str, Any]:
    """Execute the 4-stage OpenID CAEP/SSF closed loop locally with real DB enforcement & SHA-256 receipt."""
    t0 = time.perf_counter()
    spec = CAEP_EVENT_SPECS.get(event_type)
    if not spec:
        raise ValueError(f"Unsupported CAEP/RISC event_type: {event_type}")

    node = db.query(IdentityFabricNode).filter(IdentityFabricNode.node_id == principal_id).first()
    jti = f"set-{uuid.uuid4().hex[:16]}"
    now_unix = int(time.time())
    now_iso = utc_iso()
    eff_reason = (reason or spec["label_pt"]).strip()

    # Stage 1: Build RFC 8417 Security Event Token (SET) payload descriptor
    subject_id = node.principal_name if node else principal_id
    set_payload = {
        "iss": "https://hub.panthera-onca.local/ssf",
        "aud": [
            "https://entra.microsoft.com",
            "https://okta.panthera.local",
            "https://teleport.panthera.local",
            "https://ai-gateway.panthera.local",
        ],
        "iat": now_unix,
        "jti": jti,
        "sub_id": {"format": "iss_sub", "iss": node.source_idp if node else "panthera-csma-idp", "sub": principal_id},
        "events": {
            spec["uri"]: {
                "event_timestamp": now_unix,
                "initiating_entity": "policy",
                "reason_admin": {"pt-BR": eff_reason, "en": spec["label_en"]},
                "source_transmitter": source_tool,
            }
        },
    }
    canonical = json.dumps(set_payload, sort_keys=True, separators=(",", ":"))
    integrity_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    # Stage 2: SSF Hub routing to subscribed receivers
    receivers = ["Entra Conditional Access", "Okta Universal Logout", "Teleport ZTNA", "SIEM/SOAR OCSF Bus"]
    if spec["vector"] == "ai_agent":
        receivers.append("MCP Tool-Call Guardrail Proxy")
    if spec["vector"] == "bot":
        receivers.append("Cloudflare Edge Bot PEP")
    if spec["vector"] == "nhi":
        receivers.append("HashiCorp Vault / Secrets Rotation Worker")

    # Stage 3: Policy Decision Engine
    decision = spec["default_decision"]
    if node and (node.risk_signal_score or 0) >= 85 and decision == "step_up_mfa":
        decision = "revoke_session"

    decision_status_map = {
        "keep": "Active & Verified",
        "step_up_mfa": "Step-Up Required",
        "revoke_session": "Token Revoked",
        "rotate_key": "Key Rotated & Revoked",
        "quarantine_agent": "Quarantined (MCP Cut)",
    }
    new_node_status = decision_status_map.get(decision, "Step-Up Required")

    # Stage 4: Local Enforcement
    enforcement_actions: List[str] = []
    node_updated = False
    sessions_revoked = 0
    if node:
        node.caep_session_status = new_node_status
        node.risk_signal_score = max(float(node.risk_signal_score or 0), float(spec["risk_delta"]))
        node_updated = True
        enforcement_actions.append(f"IdentityFabricNode {node.node_id} → {new_node_status} (risco {node.risk_signal_score})")
    else:
        enforcement_actions.append(f"Principal externo {principal_id} sinalizado para receivers inscritos")

    if decision == "revoke_session":
        matching_sessions = (
            db.query(UserSessionRecord)
            .filter(UserSessionRecord.status == "active")
            .filter(
                (UserSessionRecord.username == principal_id)
                | (UserSessionRecord.username == subject_id)
            )
            .all()
        )
        for sess in matching_sessions:
            sess.status = "revoked"
            sess.revoked_reason = f"CAEP {event_type} ({jti})"
            sessions_revoked += 1
        if sessions_revoked:
            enforcement_actions.append(f"{sessions_revoked} sessão(ões) ativa(s) revogada(s) em UserSessionRecord")

    enforcement_actions.append(spec["recommended_action_pt"])

    # Record tamper-evident audit entry
    db.add(
        AuditLog(
            actor_username=actor_username,
            action=f"CAEP_SSF_LOOP_{decision.upper()}",
            resource_type="IDENTITY_FABRIC_CAEP",
            resource_id=principal_id,
            details=(
                f"SET {jti} | event={event_type} | source={source_tool} | "
                f"decision={decision} | sha256={integrity_sha256[:16]}... | sessions_revoked={sessions_revoked}"
            ),
        )
    )
    db.commit()

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    return {
        "success": True,
        "jti": jti,
        "timestamp": now_iso,
        "principal_id": principal_id,
        "principal_name": subject_id,
        "event_type": event_type,
        "event_uri": spec["uri"],
        "vector": spec["vector"],
        "source_tool": source_tool,
        "decision": decision,
        "new_session_status": new_node_status,
        "node_updated": node_updated,
        "sessions_revoked": sessions_revoked,
        "severity": spec["severity"],
        "mitre_technique": spec["mitre"],
        "integrity_sha256": integrity_sha256,
        "signing_mode": "SHA-256 Control-Plane Receipt (local simulation)",
        "enforcement_latency_ms": elapsed_ms,
        "receivers_notified": receivers,
        "set_payload": set_payload,
        "stages": [
            {
                "stage": 1,
                "title": "Emissão de Sinais",
                "status": "completed",
                "component": source_tool,
                "detail": f"Emitiu evento {event_type} ({spec['mitre']}) para {subject_id}.",
            },
            {
                "stage": 2,
                "title": "Transporte SSF Hub",
                "status": "completed",
                "component": "Identity Fabric / SSF Hub (RFC 8417)",
                "detail": f"SET {jti} roteado para {len(receivers)} receptores (SHA-256 {integrity_sha256[:12]}…).",
            },
            {
                "stage": 3,
                "title": "Decisão de Política",
                "status": "completed",
                "component": "Motor de Orquestração ITDR",
                "detail": f"Decisão determinística: {decision.upper()} (severidade {spec['severity']}).",
            },
            {
                "stage": 4,
                "title": "Aplicação (Enforcement)",
                "status": "completed",
                "component": "PEPs (IdP / ZTNA / AI Gateway / Edge)",
                "detail": f"Concluído localmente em {elapsed_ms} ms ({new_node_status}).",
            },
        ],
        "actions_executed": enforcement_actions,
    }


def connect_itdr_tool(
    db: Session,
    tool_key: str,
    actor_username: str = "csma_engine",
) -> Dict[str, Any]:
    """Idempotently register or refresh a leading ITDR / Identity Fabric tool in security_connectors."""
    spec = _TOOL_INDEX.get(tool_key)
    if not spec:
        raise ValueError(f"Unknown ITDR connector key: {tool_key}")

    existing = db.query(SecurityConnector).filter(SecurityConnector.connector_key == tool_key).first()
    now = utc_now_naive()
    created = False

    if existing:
        existing.last_sync_time = now
        if existing.status not in {"Connected", "Configured (Control Plane)"}:
            existing.status = "Configured (Control Plane)"
        payload = {
            "mode": "control_plane_refresh",
            "caep_support": spec["caep_support"],
            "vectors": spec["vectors"],
            "ocsf_aligned": True,
            "refreshed_at": utc_iso(),
        }
        existing.last_payload_summary = json.dumps(payload)
        conn = existing
    else:
        created = True
        conn = SecurityConnector(
            connector_key=spec["tool_key"],
            name=spec["name"],
            pillar=spec["pillar"],
            category=spec["category"],
            tool_type="Enterprise / Proprietary",
            endpoint_url=spec["endpoint_url"],
            protocol=spec["protocol"],
            auth_type=spec["auth_type"],
            api_key_masked="po_pending_oauth2_mtls_credentials",
            status="Configured (Control Plane)",
            latency_ms=0.0,
            version="2027.55-ssf",
            sync_frequency_minutes=5,
            last_sync_time=now,
            records_synced_count=0,
            health_details=(
                f"Perfil CAEP/ITDR pronto na malha ({spec['caep_support']}). "
                "Informe credenciais OAuth2/mTLS ou Webhook para telemetria externa em produção."
            ),
            last_payload_summary=json.dumps({
                "mode": "control_plane_profile",
                "caep_support": spec["caep_support"],
                "vectors": spec["vectors"],
                "ocsf_aligned": True,
                "created_at": utc_iso(),
            }),
        )
        db.add(conn)

    db.add(
        AuditLog(
            actor_username=actor_username,
            action="ITDR_CONNECTOR_REGISTERED" if created else "ITDR_CONNECTOR_REFRESHED",
            resource_type="SECURITY_CONNECTOR",
            resource_id=tool_key,
            details=f"{spec['name']} ({spec['protocol']}) — {spec['caep_support']}",
        )
    )
    db.commit()
    db.refresh(conn)

    return {
        "success": True,
        "created": created,
        "tool_key": conn.connector_key,
        "name": conn.name,
        "status": conn.status,
        "protocol": conn.protocol,
        "caep_support": spec["caep_support"],
        "integration_mode": "seeded_mesh" if conn.status == "Connected" else "control_plane_profile",
    }
