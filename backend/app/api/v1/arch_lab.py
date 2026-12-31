"""Architecture & Threat Modeling Lab — Security & Privacy by Design + Open/Commercial Editions API."""

import datetime
import json
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.threat_modeling import ThreatModel
from app.services.sod_service import append_chained_audit_log

router = APIRouter(prefix="/arch-lab", tags=["Architecture & Threat Modeling Lab"])


class ArchitectureProposal(BaseModel):
    solution_name: str = Field(..., min_length=3, max_length=160)
    description: str = Field(..., min_length=10, max_length=2000)
    architecture_type: str = Field(
        default="Microservices/API",
        pattern="^(Microservices/API|Web/SaaS|AI/LLM/RAG|Data Lake/Analytics|Mobile/Edge/IoT|Hybrid TI/OT)$",
    )
    hyperscalers: List[str] = Field(default_factory=lambda: ["AWS"])
    data_classification: str = Field(
        default="Personal/LGPD",
        pattern="^(Public|Internal|Confidential|CUI|Restricted|Personal/LGPD|Sensitive/Children-Art\\.14)$",
    )
    exposure: str = Field(
        default="Internet-Facing",
        pattern="^(Internet-Facing|Partner/API|Internal-Only|Air-Gapped)$",
    )
    controls_enabled: List[str] = Field(default_factory=list)
    # Keys: passkey_fido2, sso_oidc, mtls, tls13, kms_aes256, pqc_ready, waf_edge,
    # immutable_backup, rbac_sod, audit_sha256, data_minimization, consent_lgpd, ai_guardrails,
    # sbom_signature, air_gapped_assets, export_control_gate
    save_to_threat_models: bool = False


BLUEPRINTS: List[Dict[str, Any]] = [
    {
        "key": "open_finance",
        "icon": "🏦",
        "solution_name": "API Open Finance & Pix Instantâneo",
        "description": "Gateway transacional multi-região exposto a parceiros financeiros e clientes finais com liquidação em tempo real.",
        "architecture_type": "Microservices/API",
        "hyperscalers": ["AWS", "Cloudflare"],
        "data_classification": "Confidential",
        "exposure": "Internet-Facing",
        "controls_enabled": ["mtls", "tls13", "kms_aes256", "waf_edge", "audit_sha256", "rbac_sod"],
    },
    {
        "key": "ai_rag_saas",
        "icon": "🤖",
        "solution_name": "Copiloto SaaS Corporativo com RAG & LLMs",
        "description": "Aplicação web SaaS que indexa documentos internos em vector database e responde perguntas de colaboradores via LLM.",
        "architecture_type": "AI/LLM/RAG",
        "hyperscalers": ["Azure", "GCP"],
        "data_classification": "Personal/LGPD",
        "exposure": "Internet-Facing",
        "controls_enabled": ["sso_oidc", "tls13", "kms_aes256", "rbac_sod"],
    },
    {
        "key": "hospital_iomt",
        "icon": "🏥",
        "solution_name": "Prontuário Eletrônico (PEP) & Dispositivos IoMT",
        "description": "Sistema clínico híbrido integrando monitores hospitalares em rede local com backups em nuvem e telemedicina.",
        "architecture_type": "Hybrid TI/OT",
        "hyperscalers": ["On-Prem", "GCP"],
        "data_classification": "Sensitive/Children-Art.14",
        "exposure": "Partner/API",
        "controls_enabled": ["sso_oidc", "tls13", "immutable_backup", "audit_sha256"],
    },
    {
        "key": "gov_portal",
        "icon": "🏛️",
        "solution_name": "Portal Digital de Serviços ao Cidadão",
        "description": "Plataforma pública para protocolos, documentos e consultas de CPF com integração Gov.br e trilha para Controladoria.",
        "architecture_type": "Web/SaaS",
        "hyperscalers": ["OCI", "On-Prem"],
        "data_classification": "Personal/LGPD",
        "exposure": "Internet-Facing",
        "controls_enabled": ["sso_oidc", "tls13", "waf_edge", "audit_sha256", "immutable_backup"],
    },
    {
        "key": "school_k12",
        "icon": "🏫",
        "solution_name": "Plataforma Educacional & Diário Escolar (K-12)",
        "description": "Portal de notas, frequência e atividades para estudantes menores, professores e responsáveis legais.",
        "architecture_type": "Web/SaaS",
        "hyperscalers": ["GCP", "AWS"],
        "data_classification": "Sensitive/Children-Art.14",
        "exposure": "Internet-Facing",
        "controls_enabled": ["sso_oidc", "tls13", "consent_lgpd", "immutable_backup"],
    },
    {
        "key": "defense_aerospace",
        "icon": "🛡️",
        "solution_name": "Sistema Aviônico & Engenharia CUI (Air-Gapped)",
        "description": "Plataforma soberana de engenharia aeroespacial e bancada SIL com dados controlados (CUI/ITAR-EAR), SBOMs assinados, rede isolada air-gapped e trilha imutável.",
        "architecture_type": "Hybrid TI/OT",
        "hyperscalers": ["On-Prem"],
        "data_classification": "CUI",
        "exposure": "Air-Gapped",
        "controls_enabled": [
            "passkey_fido2", "mtls", "tls13", "kms_aes256", "pqc_ready",
            "immutable_backup", "rbac_sod", "audit_sha256", "sbom_signature",
            "air_gapped_assets", "export_control_gate",
        ],
    },
]

EDITIONS_MATRIX: Dict[str, Any] = {
    "editions": [
        {
            "key": "open",
            "name": "Panthera onca Open Edition",
            "license": "MIT License (100% Gratuito)",
            "audience": "Empresas SMB, Governo, ONGs, Universidades, Escolas & Pesquisa",
            "scale": "Tier 1 (SQLite WAL, até ~100 EPS) • Self-Hosted",
            "support": "Comunidade GitHub / Issues / Docs Trilíngues",
            "highlights": [
                "Cockpit unificado com 19 views e 9 critérios de cibersegurança",
                "22 agentes/operadores (Segurança, ITSM, Dev Auto-Fix e Cloud/Infra)",
                "Mapa Orbital 360° CSMA & Descoberta Universal (14 perfis)",
                "Laboratório de Arquitetura (STRIDE + Privacy by Design)",
                "Sala Espacial XR com rastreamento local MediaPipe 21 pontos",
                "Panthera Academy (10 cursos + certificados PDF) & 33 relatórios",
                "Vault Fernet AES, Break-the-Glass, Panic Lockdown & Auditoria SHA-256",
            ],
        },
        {
            "key": "enterprise",
            "name": "Panthera onca Commercial Enterprise",
            "license": "Licença Comercial / SLA Corporativo (Sobre o Core Aberto)",
            "audience": "Bancos, Indústria/OT, Telecom, Grandes Grupos, Governos Nacionais & MSSPs",
            "scale": "Tier 2/3 (PostgreSQL/TimescaleDB, Redis, Kafka/NATS, ClickHouse — 50.000+ EPS)",
            "support": "SLA 24×7, Onboarding Arquitetural, SOC Gerenciado Opcional & CSM",
            "highlights": [
                "Tudo da Open Edition + docker-compose.enterprise.yml (PostgreSQL + Redis)",
                "Isolamento Multi-Tenant estrito (PostgreSQL Row-Level Security por org_code)",
                "Provisionamento gerenciado Multi-Cloud (AWS/Azure/GCP/OCI/IBM/Alibaba/K8s)",
                "SSO/SCIM corporativo (Entra ID, Okta, Keycloak, eduGAIN) & HSM/KMS externo",
                "Backups WORM externos (S3 Object Lock / Vault Air-Gap) & DR Multi-Região",
                "Exportação contínua SIEM/Data Lake (Parquet/OpenTelemetry) & compliance assistido",
                "Pacotes de sustentação, auditoria independente e treinamento executivo in-company",
            ],
        },
    ],
    "comparison": [
        {"capability": "Core CSMA, Zero Trust, CTEM, XDR, ITDR, SASE & GRC", "open": "✅ Incluso", "enterprise": "✅ Incluso"},
        {"capability": "22 Agentes & Operadores (Sec, ITSM, Dev, Cloud/Infra)", "open": "✅ Incluso", "enterprise": "✅ + Tuned Policies & SLA"},
        {"capability": "Laboratório de Arquitetura & Privacy by Design", "open": "✅ Incluso", "enterprise": "✅ + Revisão por Arquiteto"},
        {"capability": "Sala Espacial XR (MediaPipe Local) & Academy LMS", "open": "✅ Incluso", "enterprise": "✅ + Cursos Customizados"},
        {"capability": "Banco de Dados & Escala de Telemetria", "open": "SQLite WAL (~100 EPS)", "enterprise": "PG/Timescale + Redis + Kafka (50k+ EPS)"},
        {"capability": "Isolamento Multi-Tenant para Clientes Externos", "open": "Portfólio lógico", "enterprise": "PostgreSQL RLS estrito por org_code"},
        {"capability": "KMS/HSM, SSO/SCIM & Backups WORM Externos", "open": "Configuração manual", "enterprise": "Integrado & Suportado 24×7"},
        {"capability": "Suporte, SLA & Provisionamento Gerenciado", "open": "Comunidade (GitHub)", "enterprise": "SLA 99,9% • Engenharia Dedicada"},
    ],
}


def _iac_snippet(hyperscalers: List[str], p: ArchitectureProposal) -> str:
    primary = (hyperscalers[0] if hyperscalers else "AWS").upper()
    if "AZURE" in primary:
        return (
            f'# Terraform Guardrail — Azure ({p.solution_name})\n'
            'resource "azurerm_storage_account" "secure_data" {\n'
            '  name                      = "pantheradata"\n'
            '  min_tls_version           = "TLS1_2"\n'
            '  allow_nested_items_to_be_public = false\n'
            '  public_network_access_enabled   = false\n'
            '  infrastructure_encryption_enabled = true\n'
            '}'
        )
    if "GCP" in primary:
        return (
            f'# Terraform Guardrail — GCP ({p.solution_name})\n'
            'resource "google_storage_bucket" "secure_data" {\n'
            '  name                        = "panthera-secure-data"\n'
            '  uniform_bucket_level_access = true\n'
            '  public_access_prevention    = "enforced"\n'
            '  encryption { default_kms_key_name = var.cmek_key_id }\n'
            '}'
        )
    return (
        f'# Terraform Guardrail — {primary} ({p.solution_name})\n'
        'resource "aws_s3_bucket_public_access_block" "zero_public" {\n'
        '  bucket                  = aws_s3_bucket.secure_data.id\n'
        '  block_public_acls       = true\n'
        '  block_public_policy     = true\n'
        '  ignore_public_acls      = true\n'
        '  restrict_public_buckets = true\n'
        '}'
    )


def _analyze_architecture(p: ArchitectureProposal) -> Dict[str, Any]:
    ctrl = set(p.controls_enabled or [])
    is_public = p.exposure in ("Internet-Facing", "Partner/API")
    is_airgap = p.exposure == "Air-Gapped"
    is_defense = p.data_classification in ("CUI", "Restricted")
    is_sensitive = p.data_classification in ("Personal/LGPD", "Sensitive/Children-Art.14", "Confidential", "CUI", "Restricted")
    is_children = p.data_classification == "Sensitive/Children-Art.14"
    is_ai = p.architecture_type == "AI/LLM/RAG"
    is_ot = p.architecture_type == "Hybrid TI/OT"

    # STRIDE Threat Generation grounded in the exact proposed design
    stride_threats: List[Dict[str, Any]] = [
        {
            "category": "Spoofing",
            "title": "Sequestro de Identidade / Falta de Autenticação Forte (CAC/PIV/FIDO2)" if is_defense else "Sequestro de Identidade / Credenciais ou Tokens Roubados",
            "severity": "Critical" if ((is_public or is_defense) and "passkey_fido2" not in ctrl) else ("High" if "sso_oidc" not in ctrl else "Low"),
            "mitigated": "passkey_fido2" in ctrl or ("sso_oidc" in ctrl and "mtls" in ctrl),
            "mitigation": "Adotar SSO/OIDC + Passkey FIDO2/CAC-PIV resistente a phishing e mTLS mútuo serviço-a-serviço.",
            "owasp_ref": "NIST 800-171 3.5.3 / CMMC IA.L2" if is_defense else "OWASP A07 / API2",
        },
        {
            "category": "Tampering",
            "title": "Adulteração de Firmware, Artefatos ou SBOM Não Assinado (DO-326A)" if is_defense else ("Alteração Indevida de Dados, APIs ou Prompts de IA" if is_ai else "Adulteração de Payloads, Artefatos CI/CD ou Dados em Trânsito"),
            "severity": "Critical" if (is_defense and "sbom_signature" not in ctrl) or (is_ai and "ai_guardrails" not in ctrl) else ("High" if "mtls" not in ctrl else "Medium"),
            "mitigated": ("tls13" in ctrl and "mtls" in ctrl) and (not is_ai or "ai_guardrails" in ctrl) and (not is_defense or "sbom_signature" in ctrl),
            "mitigation": "TLS 1.3 + mTLS, verificação criptográfica de SBOM CycloneDX (Ed25519/ECDSA/Cosign) e guardrails de validação" + (" / anti-prompt-injection." if is_ai else "."),
            "owasp_ref": "DO-326A / NIST 800-171 3.4.5" if is_defense else ("OWASP A08 / LLM01" if is_ai else "OWASP A08"),
        },
        {
            "category": "Repudiation",
            "title": "Ausência de Trilha Imutável para Auditoria C3PAO / DFARS 7012" if is_defense else "Ausência de Trilha Imutável de Operações & Acessos",
            "severity": "Critical" if (is_defense and "audit_sha256" not in ctrl) else ("High" if "audit_sha256" not in ctrl else "Low"),
            "mitigated": "audit_sha256" in ctrl,
            "mitigation": "Registrar ações críticas em trilha encadeada SHA-256 exportável e encaminhada ao SIEM/repositório WORM.",
            "owasp_ref": "NIST 800-53 AU-9 / DFARS 7012" if is_defense else "OWASP A09 / NIST AU-9",
        },
        {
            "category": "Information Disclosure",
            "title": "Exfiltração de CUI / Deemed Export (ITAR-EAR)" if is_defense else ("Vazamento de Dados Pessoais/Sensíveis ou Exposição de Crianças (LGPD Art. 14)" if is_children else "Exfiltração de Dados Confidenciais / PII em Repouso ou Log"),
            "severity": "Critical" if (is_defense and ("kms_aes256" not in ctrl or "export_control_gate" not in ctrl)) or (is_sensitive and "kms_aes256" not in ctrl) else ("High" if "pqc_ready" not in ctrl and is_sensitive else "Medium"),
            "mitigated": "kms_aes256" in ctrl and "tls13" in ctrl and (not is_defense or "export_control_gate" in ctrl) and (not is_sensitive or is_defense or "data_minimization" in ctrl),
            "mitigation": "Rotulagem CUI/Restricted, controle soberano ITAR/EAR (deemed export), criptografia AES-256/KMS (roadmap HSM FIPS 140-3) e migração PQC (FIPS 203/204)." if is_defense else "Criptografia AES-256 com KMS/CMEK, TLS 1.3, mascaramento de logs, minimização de dados e transição PQC (ML-KEM).",
            "owasp_ref": "ITAR/EAR / NIST 800-171 3.13.11" if is_defense else "OWASP A02 / LGPD Art. 46",
        },
        {
            "category": "Denial of Service",
            "title": "Dependência de CDN Externo em Rede Air-Gapped / Ransomware" if is_airgap else "Indisponibilidade por DDoS, Flood de APIs ou Ransomware",
            "severity": "Critical" if (is_airgap and "air_gapped_assets" not in ctrl) or (is_public and "waf_edge" not in ctrl) or ("immutable_backup" not in ctrl and (is_ot or is_sensitive)) else "Medium",
            "mitigated": (not is_public or "waf_edge" in ctrl) and (not is_airgap or "air_gapped_assets" in ctrl) and "immutable_backup" in ctrl,
            "mitigation": "Empacotamento offline 100% self-hosted (sem CDNs), Payload Guard (HTTP 413) e backups imutáveis air-gapped com RTO/RPO." if is_airgap else "WAF/Rate Limiting na borda (SASE/SSE), Payload Guard (HTTP 413) e backups imutáveis WORM com teste de RTO/RPO.",
            "owasp_ref": "CMMC 2.0 / NIST CP-9" if is_airgap else "OWASP API4 / NIST CP-9",
        },
        {
            "category": "Elevation of Privilege",
            "title": "Movimentação Lateral ou Privilégio Excessivo em Nuvem/TI-OT" if is_ot else "Escalonamento de Privilégio, RBAC Frouxo ou Falta de SoD",
            "severity": "Critical" if "rbac_sod" not in ctrl else ("High" if is_ot and "mtls" not in ctrl else "Low"),
            "mitigated": "rbac_sod" in ctrl and (not is_ot or "mtls" in ctrl),
            "mitigation": "Menor privilégio, segregação de funções (SoD), microsegmentação Zero Trust e Break-the-Glass auditado com TTL.",
            "owasp_ref": "DO-356A / IEC 62443" if (is_ot and is_defense) else ("OWASP A01 / IEC 62443" if is_ot else "OWASP A01 / API5"),
        },
    ]

    # Security by Design Score
    sec_weights = {
        "passkey_fido2": 12, "sso_oidc": 10, "mtls": 12, "tls13": 10,
        "kms_aes256": 12, "waf_edge": 10, "immutable_backup": 12,
        "rbac_sod": 12, "audit_sha256": 10,
    }
    if is_ai:
        sec_weights["ai_guardrails"] = 12
    if is_defense:
        sec_weights["sbom_signature"] = 12
        sec_weights["export_control_gate"] = 12
        sec_weights.pop("waf_edge", None) if is_airgap else None
        sec_weights.pop("sso_oidc", None) if is_airgap else None
    if is_airgap:
        sec_weights["air_gapped_assets"] = 12
    max_sec = sum(sec_weights.values())
    raw_sec = sum(w for k, w in sec_weights.items() if k in ctrl)
    sec_score = round(min(100.0, (raw_sec / max(1, max_sec)) * 100), 1)

    # Privacy by Design (7 Ann Cavoukian Principles)
    pbd_principles = [
        {"principle": "1. Proativo, não reativo", "status": "ok" if ("rbac_sod" in ctrl and "audit_sha256" in ctrl) else "gap", "guidance": "Integrar SAST/IaC e modelagem STRIDE antes de escrever código."},
        {"principle": "2. Privacidade como padrão", "status": "ok" if "data_minimization" in ctrl else "gap", "guidance": "Coletar apenas campos estritamente necessários e desabilitar compartilhamento padrão."},
        {"principle": "3. Incorporada ao design", "status": "ok" if ("kms_aes256" in ctrl and "tls13" in ctrl) else "gap", "guidance": "Criptografia end-to-end e tokenização de PII na camada de domínio."},
        {"principle": "4. Funcionalidade total (soma positiva)", "status": "ok" if ("sso_oidc" in ctrl or "passkey_fido2" in ctrl) else "gap", "guidance": "Segurança e boa experiência juntas via Passkeys FIDO2 / SSO federado."},
        {"principle": "5. Segurança de ponta a ponta", "status": "ok" if ("immutable_backup" in ctrl and "kms_aes256" in ctrl) else "gap", "guidance": "Proteger ciclo completo: coleta → processamento → retenção → descarte seguro."},
        {"principle": "6. Visibilidade e transparência", "status": "ok" if ("audit_sha256" in ctrl and "consent_lgpd" in ctrl) else "gap", "guidance": "Avisos claros de privacidade, logs auditáveis e rastreabilidade de consentimento."},
        {"principle": "7. Respeito à privacidade do usuário", "status": "ok" if ("consent_lgpd" in ctrl or not is_sensitive) else "gap", "guidance": "Garantir direitos LGPD Art. 18 e consentimento parental específico (Art. 14 se menores)."},
    ]
    pbd_score = round((sum(1 for x in pbd_principles if x["status"] == "ok") / len(pbd_principles)) * 100, 1)

    lgpd_notes = ["Art. 6º (Finalidade, Adequação & Necessidade)", "Art. 46 (Medidas Técnicas & Administrativas)", "Art. 48 (Notificação de Incidentes à ANPD)"]
    if is_defense:
        lgpd_notes = [
            "CMMC 2.0 (L2/L3) & NIST SP 800-171 Rev 2 (Proteção de CUI)",
            "DO-326A / DO-356A (Segurança de Aeronavegabilidade / ED-202A)",
            "ITAR / EAR (Controle de Exportação & Deemed Export — verificar com jurídico)",
            "DFARS 252.204-7012 (Relato de Incidentes CUI em 72h)",
            "Nota: preparação técnica — não substitui certificação C3PAO / HSM FIPS 140-3.",
        ]
    elif is_children:
        lgpd_notes.insert(0, "Art. 14 (Consentimento Parental & Melhor Interesse de Crianças/Adolescentes)")
    elif is_sensitive:
        lgpd_notes.append("Art. 11 (Dados Pessoais Sensíveis — Criptografia & Acesso Estrito)")

    recommended_agents = ["AGT-GRC-01", "AGT-ARCH-01", "AGT-DEV-IAC-04", "AGT-OPS-K8S-03"]
    if any("AWS" in h.upper() for h in p.hyperscalers):
        recommended_agents.append("AGT-OPS-AWS-01")
    if any(h.upper() in ("AZURE", "GCP") for h in p.hyperscalers):
        recommended_agents.append("AGT-OPS-AZG-02")
    if is_public:
        recommended_agents.append("AGT-SASE-01")
    if is_ai:
        recommended_agents.append("AGT-DEV-SAST-01")

    return {
        "solution_name": p.solution_name,
        "architecture_type": p.architecture_type,
        "hyperscalers": p.hyperscalers,
        "data_classification": p.data_classification,
        "exposure": p.exposure,
        "security_by_design_score": sec_score,
        "privacy_by_design_score": pbd_score,
        "overall_design_grade": "Excelente" if (sec_score >= 85 and pbd_score >= 85) else ("Bom" if sec_score >= 65 else "Requer Hardening"),
        "stride_threats": stride_threats,
        "mitigated_count": sum(1 for t in stride_threats if t["mitigated"]),
        "total_threats": len(stride_threats),
        "privacy_by_design_principles": pbd_principles,
        "lgpd_applicability": lgpd_notes,
        "recommended_operators": list(dict.fromkeys(recommended_agents)),
        "iac_guardrail_snippet": _iac_snippet(p.hyperscalers, p),
        "generated_at": datetime.datetime.utcnow().isoformat() + "Z",
    }


@router.get("/blueprints")
def list_arch_blueprints(current_user: dict = Depends(require_permission("dashboard:read"))):
    return {"blueprints": BLUEPRINTS, "total": len(BLUEPRINTS)}


@router.get("/editions")
def get_platform_editions(current_user: dict = Depends(require_permission("dashboard:read"))):
    return EDITIONS_MATRIX


@router.post("/analyze")
def analyze_proposed_architecture(
    proposal: ArchitectureProposal,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    result = _analyze_architecture(proposal)
    saved_code = None

    if proposal.save_to_threat_models:
        perms = current_user.get("permissions", [])
        if "*" not in perms and "offensive:write" not in perms and "architecture:write" not in perms:
            raise HTTPException(status_code=403, detail="Permissão insuficiente para salvar no repositório STRIDE.")
        saved_code = f"TM-LAB-{uuid.uuid4().hex[:6].upper()}"
        top_threat = next((t for t in result["stride_threats"] if not t["mitigated"]), result["stride_threats"][0])
        db.add(ThreatModel(
            model_code=saved_code,
            application_name=proposal.solution_name[:120],
            stride_category=top_threat["category"],
            threat_description=f"[Arch Lab] {proposal.description[:300]} | Security={result['security_by_design_score']}% Privacy={result['privacy_by_design_score']}%",
            risk_level="High" if result["security_by_design_score"] < 70 else "Medium",
            mitigation_strategy=top_threat["mitigation"],
            status="Mitigated" if result["mitigated_count"] == result["total_threats"] else "Open",
        ))
        append_chained_audit_log(
            db=db,
            actor_username=current_user.get("username") or current_user.get("sub", "architect"),
            actor_role=current_user.get("role", "security_architect"),
            action="ARCH_LAB_SAVE_THREAT_MODEL",
            resource_type="THREAT_MODEL",
            resource_id=saved_code,
            details=f"Saved Arch Lab model for {proposal.solution_name} (Sec={result['security_by_design_score']}%, PbD={result['privacy_by_design_score']}%).",
        )
        db.commit()

    result["saved_threat_model_code"] = saved_code
    return result


@router.post("/export-md")
def export_architecture_dossier_md(
    proposal: ArchitectureProposal,
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    r = _analyze_architecture(proposal)
    lines = [
        f"# Architecture & Threat Model — {r['solution_name']}",
        "",
        f"- **Type:** {r['architecture_type']} | **Exposure:** {r['exposure']} | **Data:** {r['data_classification']}",
        f"- **Hyperscalers:** {', '.join(r['hyperscalers'])}",
        f"- **Security by Design Score:** **{r['security_by_design_score']}%**",
        f"- **Privacy by Design Score:** **{r['privacy_by_design_score']}%**",
        f"- **Overall Grade:** **{r['overall_design_grade']}**",
        "",
        "## STRIDE Threat Matrix",
        "| Category | Threat | Severity | Status | Mitigation | Ref |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for t in r["stride_threats"]:
        st = "Mitigated" if t["mitigated"] else "Action Needed"
        lines.append(f"| {t['category']} | {t['title']} | {t['severity']} | {st} | {t['mitigation']} | {t['owasp_ref']} |")
    lines += [
        "",
        "## Privacy by Design (7 Principles)",
    ]
    for pr in r["privacy_by_design_principles"]:
        lines.append(f"- [{'x' if pr['status']=='ok' else ' '}] **{pr['principle']}** — {pr['guidance']}")
    lines += [
        "",
        "## LGPD Applicability",
        *[f"- {n}" for n in r["lgpd_applicability"]],
        "",
        "## Recommended Panthera Operators",
        f"`{', '.join(r['recommended_operators'])}`",
        "",
        "## IaC Provisioning Guardrail",
        "```hcl",
        r["iac_guardrail_snippet"],
        "```",
    ]
    return PlainTextResponse(
        content="\n".join(lines),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="panthera-architecture-threat-model.md"'},
    )
