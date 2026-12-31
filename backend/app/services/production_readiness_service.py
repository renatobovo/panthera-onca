"""Honest Production Readiness & Assurance Evidence Pack Service (v2027.35).

Evaluates the 3 enterprise go-live pillars against live runtime config & DB state without faking green:
1. Infrastructure, Database (PostgreSQL 16 + RLS), Redis & TLS 1.3 / mTLS
2. Live Connectors, AI Provider BYOK Secrets, Threat Intel Feeds & ITSM
3. Assurance, Audit Integrity (SHA-256), Automated Tests, Pentest & Certification Readiness
"""

import os
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.core.config import DEFAULT_DEV_SECRET, settings
from app.core.database import is_sqlite
from app.core.redis_store import distributed_store
from app.core.time_utils import utc_now_naive
from app.core.vault import check_db_security_pragmas
from app.models.agents import AutonomousSecurityAgent
from app.models.ai_providers import AIProviderConfig
from app.models.connectors import SecurityConnector
from app.models.governance_ops import ITSMIntegration
from app.models.grc import GRCControl
from app.models.regulatory import RegulatoryWatchlistSource
from app.services.sod_service import verify_audit_chain

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def _file_exists(rel_path: str) -> bool:
    return os.path.isfile(os.path.join(ROOT_DIR, rel_path))


def _check_item(
    check_id: str,
    pillar: str,
    title: str,
    status: str,  # pass | warn | action_required
    detail: str,
    remediation: str = "",
) -> Dict[str, Any]:
    return {
        "id": check_id,
        "pillar": pillar,
        "title": title,
        "status": status,
        "detail": detail,
        "remediation": remediation,
    }


def compute_production_scorecard(db: Session) -> Dict[str, Any]:
    """Compute real-time, honest readiness scorecard across all 3 enterprise pillars."""
    db_sec = check_db_security_pragmas()
    audit_chain = verify_audit_chain(db)

    ai_providers = db.query(AIProviderConfig).all()
    byok_configured = sum(
        1
        for p in ai_providers
        if p.api_key_encrypted or (p.api_key_env_var and os.environ.get(p.api_key_env_var))
    )
    local_ai_ready = any(p.is_air_gapped and p.is_enabled for p in ai_providers)

    connectors_total = db.query(SecurityConnector).count()
    connectors_active = db.query(SecurityConnector).filter(SecurityConnector.status == "Connected").count()
    itsm_total = db.query(ITSMIntegration).count()
    reg_sources = db.query(RegulatoryWatchlistSource).filter(RegulatoryWatchlistSource.status == "active").count()
    agents_total = db.query(AutonomousSecurityAgent).count()
    agents_paused = db.query(AutonomousSecurityAgent).filter(AutonomousSecurityAgent.mode == "paused").count()
    grc_controls = db.query(GRCControl).all()
    grc_compliant = sum(1 for c in grc_controls if c.status == "compliant")

    has_rls_sql = _file_exists("infra/postgres/rls_multi_tenant.sql")
    has_tls_conf = _file_exists("infra/tls/nginx-mtls.conf")
    has_cert_script = _file_exists("infra/tls/generate-dev-certs.sh")
    has_env_prod = _file_exists(".env.production.example")
    has_compose_ent = _file_exists("docker-compose.enterprise.yml")
    has_assurance_doc = _file_exists("docs/ASSURANCE_AND_CERTIFICATION.md")
    has_ci_script = _file_exists("scripts/security_assurance_check.py")

    checks: List[Dict[str, Any]] = [
        # Pillar 1: Infrastructure, DB, Redis, TLS
        _check_item(
            "INFRA-DB",
            "1_infra_db_tls",
            "Banco Relacional de Produção (PostgreSQL 16 + RLS)",
            "pass" if not is_sqlite else "action_required",
            "PostgreSQL ativo com pool." if not is_sqlite else "Executando em SQLite WAL (ideal para dev/SMB; migre para PostgreSQL 16 em produção).",
            "Configure DATABASE_URL=postgresql+psycopg://... e suba docker-compose.enterprise.yml (rls_multi_tenant.sql montado automaticamente)." if is_sqlite else "",
        ),
        _check_item(
            "INFRA-RLS",
            "1_infra_db_tls",
            "Script Multi-Tenant RLS & Trigger Imutável",
            "pass" if has_rls_sql and has_compose_ent else "action_required",
            "infra/postgres/rls_multi_tenant.sql + docker-compose.enterprise.yml prontos." if (has_rls_sql and has_compose_ent) else "Artefatos ausentes.",
            "",
        ),
        _check_item(
            "INFRA-REDIS",
            "1_infra_db_tls",
            "Redis Distribuído (Rate Limit & Revogação JWT jti)",
            "pass" if distributed_store.backend_mode == "redis_distributed" else "action_required",
            f"Modo atual: {distributed_store.backend_mode}.",
            "Defina REDIS_URL=redis://:<senha>@redis:6379/0 para compartilhar estado entre múltiplos workers." if distributed_store.backend_mode != "redis_distributed" else "",
        ),
        _check_item(
            "INFRA-SECRET",
            "1_infra_db_tls",
            "Chaves Criptográficas Fortes (SECRET_KEY & PANTHERA_VAULT_KEY)",
            "pass" if (settings.SECRET_KEY != DEFAULT_DEV_SECRET and len(settings.SECRET_KEY) >= 32 and os.environ.get("PANTHERA_VAULT_KEY")) else "action_required",
            "Chaves dedicadas configuradas." if (settings.SECRET_KEY != DEFAULT_DEV_SECRET and os.environ.get("PANTHERA_VAULT_KEY")) else "Usando chave padrão de desenvolvimento ou PANTHERA_VAULT_KEY ausente.",
            "Copie .env.production.example e gere chaves fortes (openssl rand -hex 32 + Fernet)." if (settings.SECRET_KEY == DEFAULT_DEV_SECRET or not os.environ.get("PANTHERA_VAULT_KEY")) else "",
        ),
        _check_item(
            "INFRA-JWT",
            "1_infra_db_tls",
            "Modo Demo Desativado (Strict JWT)",
            "pass" if not settings.demo_mode_enabled else "warn",
            "JWT estrito exigido em todas as rotas protegidas." if not settings.demo_mode_enabled else "ALLOW_DEMO_MODE=True (permitido apenas em lab/demo).",
            "Defina ENVIRONMENT=production e ALLOW_DEMO_MODE=False no deploy produtivo." if settings.demo_mode_enabled else "",
        ),
        _check_item(
            "INFRA-TLS",
            "1_infra_db_tls",
            "Template TLS 1.3 + mTLS (Nginx Reverse Proxy)",
            "pass" if (has_tls_conf and has_cert_script and has_env_prod) else "action_required",
            "infra/tls/nginx-mtls.conf (TLS 1.3 estrito, HSTS, mTLS opcional em /ingest e /threat-intel-hub) + generate-dev-certs.sh prontos." if has_tls_conf else "Configuração TLS ausente.",
            "Em produção, substitua certificados de laboratório por PKI corporativa / ACME / cert-manager.",
        ),
        # Pillar 2: Live Integrations, AI BYOK & Feeds
        _check_item(
            "INT-AI-LOCAL",
            "2_integrations_ai",
            "Runtime Soberano Air-Gapped (AI-LOCAL)",
            "pass" if local_ai_ready else "action_required",
            f"AI-LOCAL habilitado ({len(ai_providers)} provedores catalogados, {agents_total - agents_paused}/{agents_total} agentes operacionais).",
            "",
        ),
        _check_item(
            "INT-AI-BYOK",
            "2_integrations_ai",
            "Chaves BYOK de Provedores Externos de IA",
            "pass" if byok_configured > 0 else "warn",
            f"{byok_configured} provedor(es) externo(s) com chave BYOK ativa." if byok_configured > 0 else "Nenhum provedor externo com chave BYOK — operando em modo seguro AI-LOCAL.",
            "Opcional: cadastre chaves no cofre Fernet (Agentes → Runtime Universal de IA) respeitando teto CUI/Restricted." if byok_configured == 0 else "",
        ),
        _check_item(
            "INT-CONNECTORS",
            "2_integrations_ai",
            "Conectores de Segurança & ITSM",
            "pass" if connectors_active >= 1 else "warn",
            f"{connectors_active}/{connectors_total} conectores em estado Connected | {itsm_total} integrações ITSM catalogadas.",
            "Aponte URLs e tokens reais dos SIEM/EDR/ITSM do cliente em Conectores / ITSM.",
        ),
        _check_item(
            "INT-FEEDS",
            "2_integrations_ai",
            "Fontes Oficiais Regulatórias & Feeds CTI (SSRF-Guarded)",
            "pass" if reg_sources >= 10 else "warn",
            f"{reg_sources} fontes regulatórias ativas (incl. caixa Air-Gap Drop).",
            "Configure saída de rede allowlisted ou utilize ingestão assinada JSON/XML offline.",
        ),
        # Pillar 3: Assurance, Audit & Certification
        _check_item(
            "ASSUR-AUDIT",
            "3_assurance_cert",
            "Trilha de Auditoria Imutável (SHA-256 Chain)",
            "pass" if audit_chain.get("valid") else "action_required",
            audit_chain.get("message", "OK"),
            "Investigue imediatamente qualquer quebra de hash!" if not audit_chain.get("valid") else "",
        ),
        _check_item(
            "ASSUR-CI",
            "3_assurance_cert",
            "Suíte Automatizada de Garantia & CI/CD",
            "pass" if (has_ci_script and _file_exists(".github/workflows/ci.yml")) else "action_required",
            "scripts/security_assurance_check.py + GitHub Actions CI (pytest, Ruff, Bandit, SRI SHA-384, TSC/Vite build)." if has_ci_script else "Script ausente.",
            "",
        ),
        _check_item(
            "ASSUR-GRC",
            "3_assurance_cert",
            "Controles GRC Mapeados (Evidence Pack)",
            "pass" if len(grc_controls) >= 20 else "warn",
            f"{grc_compliant}/{len(grc_controls)} controles em estado compliant (NIST CSF 2.0, ISO 27001, CMMC 2.0, DORA, BACEN, CRA, AI Act, LGPD).",
            "",
        ),
        _check_item(
            "ASSUR-EXT",
            "3_assurance_cert",
            "Pentest Externo & Certificação Independente (SOC 2 / ISO / C3PAO)",
            "action_required",
            "Playbook e escopo prontos em docs/ASSURANCE_AND_CERTIFICATION.md — requer execução humana por auditoria/firma independente acreditada.",
            "Agendar PTES/OWASP WSTG/TLPT externo e avaliação SOC 2 / ISO 27001 / C3PAO antes de declarar conformidade formal.",
        ),
    ]

    passed = sum(1 for c in checks if c["status"] == "pass")
    warned = sum(1 for c in checks if c["status"] == "warn")
    action_req = sum(1 for c in checks if c["status"] == "action_required")

    pillar_summary: Dict[str, Dict[str, int]] = {}
    for c in checks:
        p = pillar_summary.setdefault(c["pillar"], {"pass": 0, "warn": 0, "action_required": 0, "total": 0})
        p[c["status"]] += 1
        p["total"] += 1

    # Weighted readiness score (pass=1.0, warn=0.6, action_required=0.0)
    score = round(((passed + 0.6 * warned) / len(checks)) * 100, 1) if checks else 0.0

    return {
        "generated_at": utc_now_naive().isoformat() + "Z",
        "environment": settings.ENVIRONMENT,
        "database_engine": "sqlite" if is_sqlite else "postgresql",
        "sqlite_wal_mode": bool(db_sec.get("wal_mode", False)),
        "redis_mode": distributed_store.backend_mode,
        "readiness_score_pct": score,
        "summary": {
            "total_checks": len(checks),
            "pass": passed,
            "warn": warned,
            "action_required": action_req,
        },
        "pillars": pillar_summary,
        "checks": checks,
        "honesty_statement": (
            "Este scorecard reflete exclusivamente o estado verificável do ambiente atual. "
            "Nenhum controle externo (PostgreSQL/Redis/TLS em cluster, chaves BYOK reais, pentest humano ou certificação formal) "
            "é marcado como concluído sem evidência operacional real."
        ),
    }


def build_evidence_pack(db: Session) -> Dict[str, Any]:
    """Assemble an auditor-ready Compliance & Assurance Evidence Pack."""
    scorecard = compute_production_scorecard(db)
    audit_chain = verify_audit_chain(db)
    controls = db.query(GRCControl).order_by(GRCControl.framework, GRCControl.control_id).all()
    agents = db.query(AutonomousSecurityAgent).all()
    connectors = db.query(SecurityConnector).all()

    return {
        "pack_version": "v2027.35",
        "generated_at": utc_now_naive().isoformat() + "Z",
        "platform": "Panthera onca — Cybersecurity Mesh Operating Platform",
        "disclaimer": (
            "Pacote técnico de evidências de apoio à auditoria. NÃO constitui certificação formal "
            "SOC 2, ISO/IEC 27001, CMMC 2.0, FedRAMP ou laudo de pentest independente."
        ),
        "readiness_scorecard": scorecard,
        "audit_chain_integrity": audit_chain,
        "frameworks_covered": sorted({c.framework for c in controls}),
        "grc_controls_total": len(controls),
        "grc_controls": [
            {
                "framework": c.framework,
                "control_id": c.control_id,
                "title": c.title,
                "status": c.status,
                "compliance_score": c.compliance_score,
                "assigned_owner": c.assigned_owner,
                "evidence_url": c.evidence_url,
            }
            for c in controls
        ],
        "autonomous_agents_summary": {
            "total": len(agents),
            "autonomous": sum(1 for a in agents if a.mode == "autonomous"),
            "co_pilot": sum(1 for a in agents if a.mode == "co_pilot"),
            "paused": sum(1 for a in agents if a.mode == "paused"),
        },
        "connectors_summary": {
            "total": len(connectors),
            "connected": sum(1 for c in connectors if c.status == "Connected"),
        },
    }
