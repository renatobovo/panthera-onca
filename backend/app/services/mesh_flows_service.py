"""Canonical Live Operational Process Flows across all 23 Separated CSMA Capabilities (v2027.58)."""

from __future__ import annotations

from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.core.time_utils import utc_iso
from app.models.academy import TrainingCourse, TrainingEnrollment
from app.models.agents import AutonomousSecurityAgent
from app.models.ai_providers import AIProviderConfig
from app.models.architecture import AIAgentControl, PQCMigrationAsset, ZeroTrustPolicy
from app.models.connectors import SecurityConnector
from app.models.csma import IdentityFabricNode, OCSFSecurityEvent, PolicyAsCodeRule
from app.models.defensive import DetectionRule, IdentityDevice, SecurityIncident, ThreatIntelIndicator
from app.models.governance_ops import (
    DispatchMessage,
    ITSMIntegration,
    ITSMTicket,
    NotificationChannel,
)
from app.models.grc import GRCControl, GRCRisk
from app.models.iam_lifecycle import SSOIdentityProvider, UserSessionRecord
from app.models.offensive import AdversaryEmulationRun, ExposureVulnerability, PentestFinding
from app.models.organizations import Organization
from app.models.platform_pillars import (
    AwarenessCampaign,
    CTEMAsset,
    DevSecOpsPipelineRun,
    IngestionRecord,
    ITDRThreatEvent,
    ResilienceTest,
    SaseEdgePolicy,
)
from app.models.prod_ops import IntegrationCredential, LiveDeliveryLog
from app.models.regulatory import OperationProfile, RegulatoryAlert, RegulatoryBaseline
from app.models.resilience_btg import BreakGlassSession, EncryptedBackupRecord
from app.models.threat_modeling import OffensiveToolScan, ThreatModel
from app.models.users import AuditLog, User


def _stage(
    num: int,
    label: str,
    live_value: Any,
    target_tab: str,
    min_ok: int = 1,
    note: str = "",
) -> Dict[str, Any]:
    val_num = live_value if isinstance(live_value, (int, float)) else (1 if live_value else 0)
    status = "healthy" if val_num >= min_ok else "attention"
    return {
        "stage": num,
        "label": label,
        "live_value": live_value,
        "target_tab": target_tab,
        "status": status,
        "note": note,
    }


def _collect_live_metrics(db: Session) -> Dict[str, int]:
    return {
        "orgs": db.query(Organization).count(),
        "users": db.query(User).count(),
        "active_sessions": db.query(UserSessionRecord).filter(UserSessionRecord.status == "active").count(),
        "sso_providers": db.query(SSOIdentityProvider).count(),
        "grc_controls": db.query(GRCControl).count(),
        "grc_risks": db.query(GRCRisk).count(),
        "reg_baselines": db.query(RegulatoryBaseline).count(),
        "reg_profiles": db.query(OperationProfile).count(),
        "reg_alerts": db.query(RegulatoryAlert).count(),
        "connectors": db.query(SecurityConnector).count(),
        "creds_active": db.query(IntegrationCredential).filter(IntegrationCredential.status == "active").count(),
        "deliveries": db.query(LiveDeliveryLog).count(),
        "ingest_records": db.query(IngestionRecord).count(),
        "ocsf_events": db.query(OCSFSecurityEvent).count(),
        "identity_nodes": db.query(IdentityFabricNode).count(),
        "itdr_events": db.query(ITDRThreatEvent).count(),
        "policies_opa": db.query(PolicyAsCodeRule).count(),
        "zt_policies": db.query(ZeroTrustPolicy).count(),
        "ai_controls": db.query(AIAgentControl).count(),
        "pqc_assets": db.query(PQCMigrationAsset).count(),
        "sase_policies": db.query(SaseEdgePolicy).count(),
        "devsecops_runs": db.query(DevSecOpsPipelineRun).count(),
        "incidents": db.query(SecurityIncident).count(),
        "devices": db.query(IdentityDevice).count(),
        "detection_rules": db.query(DetectionRule).count(),
        "threat_iocs": db.query(ThreatIntelIndicator).count(),
        "pentest_findings": db.query(PentestFinding).count(),
        "emulations": db.query(AdversaryEmulationRun).count(),
        "cves": db.query(ExposureVulnerability).count(),
        "threat_models": db.query(ThreatModel).count(),
        "off_scans": db.query(OffensiveToolScan).count(),
        "ctem_assets": db.query(CTEMAsset).count(),
        "resilience_tests": db.query(ResilienceTest).count(),
        "awareness": db.query(AwarenessCampaign).count(),
        "backups": db.query(EncryptedBackupRecord).count(),
        "backups_verified": db.query(EncryptedBackupRecord).filter(EncryptedBackupRecord.last_verified_status == "Verified").count(),
        "break_glass": db.query(BreakGlassSession).count(),
        "courses": db.query(TrainingCourse).count(),
        "enrollments": db.query(TrainingEnrollment).count(),
        "itsm_integrations": db.query(ITSMIntegration).count(),
        "itsm_tickets": db.query(ITSMTicket).count(),
        "dispatch_channels": db.query(NotificationChannel).count(),
        "dispatch_msgs": db.query(DispatchMessage).count(),
        "agents": db.query(AutonomousSecurityAgent).count(),
        "ai_providers": db.query(AIProviderConfig).count(),
        "audit_logs": db.query(AuditLog).count(),
    }


def _build_flow_definitions(m: Dict[str, int]) -> List[Dict[str, Any]]:
    flows = [
        {
            "tab_id": "cockpit",
            "title": "Cockpit Executivo",
            "layer": "Camada 5 — Governança & Comando",
            "owner_role": "CISO / Executivo",
            "purpose": "Consolida postura de todos os módulos separados sem misturar suas operações.",
            "upstream": ["ingest", "grc", "blue", "red"],
            "downstream": ["reports", "audit", "mesh"],
            "verify_action": "Alternar lentes por função (CISO/SOC/Red/GRC) e revisar métricas de cada domínio.",
            "stages": [
                _stage(1, "Telemetria OCSF", m["ocsf_events"], "ingest", 1, "Eventos normalizados"),
                _stage(2, "Postura GRC", m["grc_controls"], "grc", 1, "Controles ativos"),
                _stage(3, "Incidentes SOC", m["incidents"], "blue", 1, "Casos correlacionados"),
                _stage(4, "Trilha SHA-256", m["audit_logs"], "audit", 1, "Auditoria contínua"),
            ],
        },
        {
            "tab_id": "orgs",
            "title": "Organizações & Setores (ISIC/GICS)",
            "layer": "Camada 1 — Governança & Contexto",
            "owner_role": "CISO / Multi-Tenant Admin",
            "purpose": "Mantém entidades independentes com classificação setorial ONU ISIC Rev. 4 / GICS.",
            "upstream": [],
            "downstream": ["regulatory", "grc", "assets"],
            "verify_action": "Selecionar contexto da organização ativa e conferir matriz ISIC/GICS.",
            "stages": [
                _stage(1, "Entidades", m["orgs"], "orgs", 1, "Organizações cadastradas"),
                _stage(2, "Perfis Regulados", m["reg_profiles"], "regulatory", 1, "Customização setorial"),
                _stage(3, "Ativos CTEM", m["ctem_assets"], "assets", 1, "Superfície vinculada"),
                _stage(4, "Controles GRC", m["grc_controls"], "grc", 1, "Conformidade aplicada"),
            ],
        },
        {
            "tab_id": "assets",
            "title": "Assets & Mapa Global",
            "layer": "Camada 2 — Exposição & Inventário",
            "owner_role": "CloudSec / Asset Owner",
            "purpose": "Concilia e normaliza ativos multi-cloud/on-prem com ações controladas por recurso.",
            "upstream": ["connectors", "ingest", "orgs"],
            "downstream": ["red", "blue", "itsm"],
            "verify_action": "Abrir o dossiê de um ativo no mapa global e verificar plano de hardening P0–P3.",
            "stages": [
                _stage(1, "Conectores", m["connectors"], "connectors", 1, "Descoberta multi-cloud"),
                _stage(2, "Ativos CTEM", m["ctem_assets"], "assets", 1, "Inventário reconciliado"),
                _stage(3, "CVEs / KEV", m["cves"], "red", 1, "Risco priorizado"),
                _stage(4, "Tickets ITSM", m["itsm_tickets"], "itsm", 1, "Remediação atribuída"),
            ],
        },
        {
            "tab_id": "mesh",
            "title": "Topologia do Mesh",
            "layer": "Camada 3 — Orquestração CSMA",
            "owner_role": "Arquiteto CSMA",
            "purpose": "Visualiza conectividade, latência e o fluxo operacional entre todas as capacidades.",
            "upstream": ["connectors", "csma"],
            "downstream": ["blue", "audit", "reports"],
            "verify_action": "Inspecionar nós do grafo e conferir se nenhuma capacidade abaixo está em Atenção.",
            "stages": [
                _stage(1, "Nós Conectados", m["connectors"], "connectors", 1, "Ferramentas na malha"),
                _stage(2, "Identidades", m["identity_nodes"], "csma", 1, "Identity Fabric"),
                _stage(3, "Políticas OPA", m["policies_opa"], "csma", 1, "Enforcement ativo"),
                _stage(4, "Trilha Audit", m["audit_logs"], "audit", 1, "Eventos encadeados"),
            ],
        },
        {
            "tab_id": "spatial",
            "title": "Spatial Room (XR / Webcam)",
            "layer": "Camada 5 — Sala de Operação",
            "owner_role": "Analista SOC / Comando",
            "purpose": "Exploração espacial híbrida (mãos via MediaPipe local + teclado) de incidentes e timeline.",
            "upstream": ["blue", "red", "audit"],
            "downstream": ["assets", "itsm"],
            "verify_action": "Alternar modo Só Mãos e testar seleção por Dwell/teclado na timeline.",
            "stages": [
                _stage(1, "Incidentes", m["incidents"], "blue", 1, "Cards no quadro"),
                _stage(2, "CVEs Correl.", m["cves"], "red", 1, "Pré-risco cruzado"),
                _stage(3, "Eventos Audit", m["audit_logs"], "audit", 1, "Linha do tempo"),
                _stage(4, "Tickets", m["itsm_tickets"], "itsm", 1, "Ação operacional"),
            ],
        },
        {
            "tab_id": "csma",
            "title": "4 Camadas CSMA & CAEP/ITDR",
            "layer": "Camada 1 — Identity Fabric & CAEP/SSF",
            "owner_role": "IAM / ITDR Lead",
            "purpose": "Opera Identity Fabric, ciclo OpenID CAEP/SSF (4 etapas), ITDR 4-vetores e Rego/OPA.",
            "upstream": ["iam", "connectors"],
            "downstream": ["blue", "sase", "audit"],
            "verify_action": "Executar o simulador CAEP/SSF (4 etapas) e confirmar conector ITDR registrado.",
            "stages": [
                _stage(1, "Identidades", m["identity_nodes"], "csma", 1, "Humanas, NHI e IA"),
                _stage(2, "Ameaças ITDR", m["itdr_events"], "csma", 1, "Detecção contínua"),
                _stage(3, "Telemetria OCSF", m["ocsf_events"], "ingest", 1, "Esquema canônico"),
                _stage(4, "Regras Rego/OPA", m["policies_opa"], "csma", 1, "Policy-as-Code"),
            ],
        },
        {
            "tab_id": "regulatory",
            "title": "Regulação Global & Segregação",
            "layer": "Camada 1 — Governança Regulatória",
            "owner_role": "DPO / Compliance Officer",
            "purpose": "Separa operação padrão, crítica regulada e soberana/defesa com baselines mundiais.",
            "upstream": ["orgs"],
            "downstream": ["grc", "audit", "reports"],
            "verify_action": "Revisar alertas regulatórios e validar aderência do perfil CISO ativo.",
            "stages": [
                _stage(1, "Baselines Globais", m["reg_baselines"], "regulatory", 1, "BR/US/EU/UK/APAC"),
                _stage(2, "Perfis CISO", m["reg_profiles"], "regulatory", 1, "Escopo segregado"),
                _stage(3, "Alertas", m["reg_alerts"], "regulatory", 1, "Mudanças normativas"),
                _stage(4, "Controles GRC", m["grc_controls"], "grc", 1, "Evidência mapeada"),
            ],
        },
        {
            "tab_id": "grc",
            "title": "GRC (Controles & Riscos)",
            "layer": "Camada 1 — Governança & Compliance",
            "owner_role": "GRC Manager",
            "purpose": "Gerencia controles NIST/ISO/LGPD/DORA e registro de riscos separado da operação técnica.",
            "upstream": ["regulatory", "orgs"],
            "downstream": ["audit", "reports", "itsm"],
            "verify_action": "Atualizar evidência de um controle e conferir score de conformidade no relatório.",
            "stages": [
                _stage(1, "Baselines", m["reg_baselines"], "regulatory", 1, "Requisitos"),
                _stage(2, "Controles", m["grc_controls"], "grc", 1, "Em acompanhamento"),
                _stage(3, "Riscos", m["grc_risks"], "grc", 1, "Matriz inerente/residual"),
                _stage(4, "Evidências", m["audit_logs"], "audit", 1, "Trilha imutável"),
            ],
        },
        {
            "tab_id": "blue",
            "title": "Blue Team / SOC & War-Room",
            "layer": "Camada 4 — Detecção & Resposta",
            "owner_role": "SOC Manager / Responder",
            "purpose": "Correlaciona alertas XDR, regras Sigma/KQL, IoCs e contenção em massa (War-Room).",
            "upstream": ["ingest", "csma", "connectors"],
            "downstream": ["itsm", "audit", "resilience"],
            "verify_action": "Conferir regras de detecção ativas, IoCs e status de contenção do War-Room.",
            "stages": [
                _stage(1, "Regras Sigma/KQL", m["detection_rules"], "blue", 1, "Detecções ativas"),
                _stage(2, "Threat Intel IoCs", m["threat_iocs"], "blue", 1, "Bloqueio em borda"),
                _stage(3, "Incidentes", m["incidents"], "blue", 1, "Triagem & SOAR"),
                _stage(4, "Dispositivos", m["devices"], "blue", 1, "Acesso condicional"),
            ],
        },
        {
            "tab_id": "red",
            "title": "Red Team / CTEM & Attack Paths",
            "layer": "Camada 4 — Exposição & Validação",
            "owner_role": "Red Team / AppSec Lead",
            "purpose": "Gerencia pentests, emulação MITRE, CVEs KEV/EPSS, threat models e caminhos de ataque.",
            "upstream": ["assets", "connectors"],
            "downstream": ["blue", "itsm", "grc"],
            "verify_action": "Executar recálculo CISA/EPSS e conferir se cada CVE crítico tem ticket ou mitigação.",
            "stages": [
                _stage(1, "CVEs / KEV", m["cves"], "red", 1, "Priorização EPSS"),
                _stage(2, "Pentests", m["pentest_findings"], "red", 1, "Achados e retest"),
                _stage(3, "Emulações MITRE", m["emulations"], "red", 1, "Validação Blue Team"),
                _stage(4, "Scans / Models", m["off_scans"] + m["threat_models"], "red", 1, "Telemetria ofensiva"),
            ],
        },
        {
            "tab_id": "arch",
            "title": "Arquitetura Zero Trust, IA & PQC",
            "layer": "Camada 3 — Arquitetura Segura",
            "owner_role": "Security Architect",
            "purpose": "Controla políticas Zero Trust, guardrails de agentes de IA e migração pós-quântica (PQC).",
            "upstream": ["csma", "archlab"],
            "downstream": ["sase", "agents", "audit"],
            "verify_action": "Validar um acesso Zero Trust e conferir estágio de migração PQC.",
            "stages": [
                _stage(1, "Zero Trust", m["zt_policies"], "arch", 1, "Regras contínuas"),
                _stage(2, "Guardrails IA", m["ai_controls"], "arch", 1, "Proteção prompt/tools"),
                _stage(3, "Ativos PQC", m["pqc_assets"], "arch", 1, "ML-KEM / ML-DSA"),
                _stage(4, "Políticas OPA", m["policies_opa"], "csma", 1, "Enforcement"),
            ],
        },
        {
            "tab_id": "archlab",
            "title": "Laboratório de Arquitetura (ISIC)",
            "layer": "Camada 3 — Concepção & Privacy by Design",
            "owner_role": "Arquiteto de Soluções",
            "purpose": "Projeta soluções com blueprints ISIC/GICS, modelagem STRIDE, Privacy by Design e IaC.",
            "upstream": ["orgs", "regulatory"],
            "downstream": ["arch", "sase", "grc"],
            "verify_action": "Selecionar um blueprint ISIC, gerar análise STRIDE e exportar dossiê Markdown.",
            "stages": [
                _stage(1, "Blueprints ISIC", 26, "archlab", 1, "Seções A–U + C"),
                _stage(2, "Threat Models", m["threat_models"], "red", 1, "Ameaças STRIDE"),
                _stage(3, "Controles GRC", m["grc_controls"], "grc", 1, "Privacy by Design"),
                _stage(4, "IaC / OPA", m["policies_opa"], "sase", 1, "Gates pré-deploy"),
            ],
        },
        {
            "tab_id": "sase",
            "title": "SASE, DevSecOps & Policy-as-Code Hub",
            "layer": "Camada 3 — Borda & Pipeline",
            "owner_role": "DevSecOps / NetSec",
            "purpose": "Separa políticas SASE/SSE, pipelines Shift-Left e avaliador OPA/Conftest/Envoy/AI Tools.",
            "upstream": ["arch", "csma"],
            "downstream": ["blue", "audit", "itsm"],
            "verify_action": "Avaliar um payload no Policy-as-Code Hub (Kubernetes/IaC/Envoy/IA).",
            "stages": [
                _stage(1, "Políticas SASE", m["sase_policies"], "sase", 1, "FWaaS / SWG / CASB"),
                _stage(2, "Runs DevSecOps", m["devsecops_runs"], "sase", 1, "SAST/SCA/SBOM"),
                _stage(3, "Policy Hub (4)", 4, "sase", 1, "OPA/Conftest/Envoy/IA"),
                _stage(4, "Auditoria", m["audit_logs"], "audit", 1, "Recibos SHA-256"),
            ],
        },
        {
            "tab_id": "resilience",
            "title": "Resiliência, Cofre & Break-the-Glass",
            "layer": "Camada 5 — Continuidade & DR",
            "owner_role": "SRE / DR Lead",
            "purpose": "Gerencia testes DR/ransomware, snapshots Fernet imutáveis, dry-run RTO e Break-the-Glass.",
            "upstream": ["blue", "audit"],
            "downstream": ["audit", "reports"],
            "verify_action": "Executar 'Testar Restauração (RTO)' em um snapshot para comprovar integridade.",
            "stages": [
                _stage(1, "Testes DR", m["resilience_tests"], "resilience", 1, "RTO/RPO exercitados"),
                _stage(2, "Snapshots Cofre", m["backups"], "resilience", 1, "Fernet AES+HMAC"),
                _stage(3, "Backups Verif.", m["backups_verified"], "resilience", 1, "PRAGMA integrity=ok"),
                _stage(4, "Break-the-Glass", m["break_glass"], "resilience", 0, "Acesso emergencial"),
            ],
        },
        {
            "tab_id": "academy",
            "title": "Academy (Capacitação & Cultura)",
            "layer": "Camada 5 — Fator Humano",
            "owner_role": "Security Awareness Lead",
            "purpose": "Módulo dedicado exclusivamente a cursos, certificações e campanhas anti-engenharia social.",
            "upstream": ["iam"],
            "downstream": ["grc", "reports"],
            "verify_action": "Verificar inscrições ativas nos cursos e resultados de campanhas de phishing.",
            "stages": [
                _stage(1, "Cursos", m["courses"], "academy", 1, "Trilhas por papel"),
                _stage(2, "Inscrições", m["enrollments"], "academy", 1, "Progresso real"),
                _stage(3, "Campanhas", m["awareness"], "academy", 1, "Phishing & Cultura"),
                _stage(4, "Relatório", 1, "reports", 1, "Exportação CSV/PDF"),
            ],
        },
        {
            "tab_id": "ingest",
            "title": "Ingestão & Hybrid OCSF Data Plane",
            "layer": "Camada 2 — Entrada & Normalização",
            "owner_role": "Data / SecOps Engineer",
            "purpose": "Ingere e classifica artefatos (CUI/Restricted) + opera Hot Real-Time & Federated OCSF.",
            "upstream": ["connectors"],
            "downstream": ["csma", "blue", "assets", "audit"],
            "verify_action": "Testar busca unificada Hot + Federated OCSF e conferir classificação das ingestões.",
            "stages": [
                _stage(1, "Conectores", m["connectors"], "connectors", 1, "Fontes conectadas"),
                _stage(2, "Ingestões", m["ingest_records"], "ingest", 1, "Classificadas & assinadas"),
                _stage(3, "Hot OCSF", m["ocsf_events"], "ingest", 1, "Eventos normalizados"),
                _stage(4, "Federated Sources", 5, "ingest", 1, "Zero-copy lakes"),
            ],
        },
        {
            "tab_id": "itsm",
            "title": "ITSM & Disparos para Pares",
            "layer": "Camada 4 — Mobilização & Comunicação",
            "owner_role": "ITSM / Operations Lead",
            "purpose": "Separa abertura/resolução de tickets TI e comunicação executiva/pares de negócio.",
            "upstream": ["blue", "red", "assets", "grc"],
            "downstream": ["connectors", "audit", "reports"],
            "verify_action": "Abrir/atualizar ticket ITSM ou disparar comunicado via canal configurado.",
            "stages": [
                _stage(1, "Integrações ITSM", m["itsm_integrations"], "itsm", 1, "Jira/ServiceNow/GLPI"),
                _stage(2, "Tickets", m["itsm_tickets"], "itsm", 1, "Fila ativa"),
                _stage(3, "Canais", m["dispatch_channels"], "itsm", 1, "Slack/Teams/Email"),
                _stage(4, "Comunicados", m["dispatch_msgs"], "itsm", 1, "Histórico auditado"),
            ],
        },
        {
            "tab_id": "iam",
            "title": "IAM, SoD, SSO/SCIM & 4-Olhos",
            "layer": "Camada 1 — Controle de Acesso",
            "owner_role": "IAM / Admin",
            "purpose": "Gerencia usuários, RBAC/overrides, SSO/SCIM, sessões revogáveis e fila 4-Olhos.",
            "upstream": [],
            "downstream": ["csma", "audit", "academy"],
            "verify_action": "Conferir conflitos SoD (0) e status do cache/sessões de perfis.",
            "stages": [
                _stage(1, "Usuários", m["users"], "iam", 1, "Contas geridas"),
                _stage(2, "Provedores SSO", m["sso_providers"], "iam", 1, "OIDC / SAML"),
                _stage(3, "Sessões Ativas", m["active_sessions"], "iam", 1, "Revogação instantânea"),
                _stage(4, "Trilha Audit", m["audit_logs"], "audit", 1, "Rastreabilidade total"),
            ],
        },
        {
            "tab_id": "agents",
            "title": "Agentes Autônomos & Provedores IA",
            "layer": "Camada 4 — Automação Segura",
            "owner_role": "AI SecOps Engineer",
            "purpose": "Orquestra os 27 operadores especializados com teto de dados CUI e 8 provedores IA.",
            "upstream": ["arch", "connectors", "ingest"],
            "downstream": ["blue", "red", "itsm", "audit"],
            "verify_action": "Validar bindings de IA air-gapped para agentes CUI/SBOM e rodar 1 agente.",
            "stages": [
                _stage(1, "Provedores IA", m["ai_providers"], "agents", 1, "BYOK + Local Fallback"),
                _stage(2, "Agentes", m["agents"], "agents", 1, "Sec/ITSM/Dev/Cloud"),
                _stage(3, "Guardrails IA", m["ai_controls"], "arch", 1, "Prompt Shield"),
                _stage(4, "Execuções Audit", m["audit_logs"], "audit", 1, "Rastreabilidade"),
            ],
        },
        {
            "tab_id": "connectors",
            "title": "Conectores, Cofre Cred. & Adaptadores",
            "layer": "Camada 2 — Integrações Produtivas",
            "owner_role": "Integration / Platform Engineer",
            "purpose": "Mantém conectores, cofre Fernet de credenciais reais, probes HTTP, webhooks HMAC e pulls.",
            "upstream": [],
            "downstream": ["ingest", "assets", "csma", "itsm"],
            "verify_action": "Cadastrar credencial no Cofre e executar dry-run/probe no adaptador desejado.",
            "stages": [
                _stage(1, "Conectores", m["connectors"], "connectors", 1, "Malha ativa"),
                _stage(2, "Credenciais Cofre", m["creds_active"], "connectors", 0, "Fernet AES+HMAC"),
                _stage(3, "Recibos Entrega", m["deliveries"], "connectors", 0, "Probes/Webhooks/ITSM"),
                _stage(4, "Eventos OCSF", m["ocsf_events"], "ingest", 1, "Ingestão contínua"),
            ],
        },
        {
            "tab_id": "audit",
            "title": "Auditoria Imutável & Evidence Pack",
            "layer": "Camada 5 — Assurance & Integridade",
            "owner_role": "Auditor Interno / Externo",
            "purpose": "Garante integridade encadeada SHA-256, scorecard de prontidão e assinatura Ed25519.",
            "upstream": ["cockpit", "iam", "grc", "blue", "resilience"],
            "downstream": ["reports"],
            "verify_action": "Clicar em 'Verificar Integridade (SHA-256)' e gerar Evidence Pack assinado.",
            "stages": [
                _stage(1, "Registros Audit", m["audit_logs"], "audit", 1, "Hash chain ativa"),
                _stage(2, "Backups Verif.", m["backups_verified"], "resilience", 1, "Snapshots íntegros"),
                _stage(3, "Controles GRC", m["grc_controls"], "grc", 1, "Pronto p/ auditoria"),
                _stage(4, "Relatórios", 33, "reports", 1, "CSV/JSON/PDF"),
            ],
        },
        {
            "tab_id": "reports",
            "title": "Central de Relatórios (33)",
            "layer": "Camada 5 — Reporte Executivo",
            "owner_role": "CISO / Compliance / Audit",
            "purpose": "Exporta cada domínio separadamente em CSV (CWE-1236), JSON ou HTML/PDF.",
            "upstream": ["grc", "blue", "red", "audit", "academy"],
            "downstream": [],
            "verify_action": "Filtrar por grupo e exportar um relatório em CSV, JSON ou PDF.",
            "stages": [
                _stage(1, "Fontes GRC/Reg", m["grc_controls"], "grc", 1, "Compliance"),
                _stage(2, "Fontes SecOps", m["incidents"] + m["cves"], "blue", 1, "Blue + Red"),
                _stage(3, "Fontes Audit", m["audit_logs"], "audit", 1, "Integridade"),
                _stage(4, "Catálogo Ativo", 33, "reports", 1, "99 exportações OK"),
            ],
        },
        {
            "tab_id": "docs",
            "title": "Documentação Operacional",
            "layer": "Camada 5 — Runbooks & Referência",
            "owner_role": "Todos os Papéis",
            "purpose": "Guia completo de operação por módulo com agentes sugeridos e manual Markdown.",
            "upstream": [],
            "downstream": ["cockpit", "csma", "sase", "connectors"],
            "verify_action": "Pesquisar um módulo e baixar o Manual Completo (.md).",
            "stages": [
                _stage(1, "Módulos Doc.", 19, "docs", 1, "Runbooks por área"),
                _stage(2, "Agentes Ref.", m["agents"], "agents", 1, "Acionamento direto"),
                _stage(3, "Policy Hub", 4, "sase", 1, "Templates Rego"),
                _stage(4, "Fluxos Mesh", 23, "mesh", 1, "Visão ponta a ponta"),
            ],
        },
    ]

    # Compute overall status per flow
    for fl in flows:
        required_stages = [s for s in fl["stages"]]
        attention = sum(1 for s in required_stages if s["status"] == "attention")
        fl["overall_status"] = "healthy" if attention == 0 else "attention"
        fl["healthy_stages"] = len(required_stages) - attention
        fl["total_stages"] = len(required_stages)
    return flows


def get_all_mesh_flows(db: Session) -> Dict[str, Any]:
    metrics = _collect_live_metrics(db)
    flows = _build_flow_definitions(metrics)
    healthy = sum(1 for f in flows if f["overall_status"] == "healthy")
    attention = len(flows) - healthy
    return {
        "generated_at": utc_iso(),
        "total_capabilities": len(flows),
        "operational_count": healthy,
        "attention_count": attention,
        "flows": flows,
    }


def get_mesh_flow_by_tab(db: Session, tab_id: str) -> Dict[str, Any]:
    all_data = get_all_mesh_flows(db)
    for f in all_data["flows"]:
        if f["tab_id"] == tab_id:
            return f
    raise KeyError(f"Unknown capability tab_id: {tab_id}")
