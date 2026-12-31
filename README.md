# 🐾 Panthera onca — Cybersecurity Mesh Operating Platform

[![License: MIT](https://img.shields.io/badge/License-MIT-amber.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-blue.svg)](backend/requirements.txt)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com/)
[![Tests](https://img.shields.io/badge/pytest-51%20passed-10B981.svg)](backend/tests/)
[![SemVer](https://img.shields.io/badge/version-v1.0.0-purple.svg)](CHANGELOG.md)

> **Cockpit Unificado de Cibersegurança & CSMA Control Plane**
> Conecta governança executiva (CISO/GRC), auditoria independente (SoD), Blue Team/XDR/ITDR, Red Team/CTEM, Arquitetura (Zero Trust, SASE/SSE, DevSecOps, AI Guardrails, PQC), Cultura & Resiliência, disparo para pares e integração ITSM em uma única plataforma extensível e open-source.

---

## 🌟 Visão Geral & Os 9 Critérios Atendidos

| Grupo | Critério | Recursos Implementados |
| :--- | :--- | :--- |
| **1. Arquiteturas Fundamentais** | **Zero Trust** | Políticas contínuas, avaliador de acesso, Passkeys FIDO2 e confiança de dispositivo |
| | **CSMA** | Malha de conectores, Identity Fabric (CAEP/SSF), barramento OCSF v1.2 e compilador OPA/Rego |
| **2. Modelos Operacionais & Nuvem** | **SASE & SSE** | Políticas e telemetria para **SD-WAN, FWaaS, SWG, CASB e ZTNA** |
| | **DevSecOps & Shift-Left** | Runs de **SAST, SCA/SBOM, Container, IaC e Secrets** + parsers **SARIF 2.1.0** e **CycloneDX SBOM** |
| **3. Gestão Proativa & Resposta** | **CTEM** | Ciclo completo de **5 etapas** (`Scoping → Discovery → Prioritization → Validation → Mobilization`), CISA KEV + EPSS e MITRE ATT&CK v20 |
| | **XDR** | Ingestão multi-domínio (`Endpoint`, `Network`, `Server`, `Cloud`, `Identity`) com **correlação automática** e SOAR |
| | **ITDR** | Proteção de identidades humanas e de máquina (`API Key`, `Service Account`, `Bot`, `AI Agent`) com resposta CAEP |
| **4. Governança & Fator Humano** | **Frameworks + LGPD** | **NIST CSF 2.0**, **ISO/IEC 27001:2022**, **NIS2 / DORA**, **LGPD (Lei 13.709/2018)** e Risk Register |
| | **Cultura & Resiliência** | Campanhas de conscientização/phishing, testes de **backups imutáveis**, air-gap, simulados de ransomware e DR (RTO/RPO) |

Recursos transversais de plataforma:
- **Gestão de Usuários, Regras & Segregação de Funções (SoD):** 8 papéis segregados + matriz `SOD-01..06` e bloqueio contra força bruta (`423 Locked`).
- **Rastreabilidade com Integridade Criptográfica:** cadeia de hash **SHA-256** (`previous_hash` → `event_hash`) verificável via `/api/v1/audit/verify-integrity`.
- **Multi-Language & Time-Zone:** `PT-BR`, `EN-US` e `ES-ES` com formatação global via `Intl.DateTimeFormat`.
- **ITSM & Disparo para Pares:** integração bidirecional (**ServiceNow, Jira SM, GLPI**, webhook HMAC-SHA256) e disparos via Email, Teams, Slack, PagerDuty e Webhook.
- **Dashboards por Função:** 6 lentes executivas/operacionais com gráficos Chart.js (Radar, Barras e Doughnut).

---

## 🚀 Instalação e Uso Rápido

### Opção 1: Execução Local (Backend + Frontend unificados em uma porta)

```bash
git clone https://github.com/<seu-usuario>/panthera-onca.git
cd panthera-onca/backend

python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt

uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Acesse no navegador:
- **Cockpit Web:** http://127.0.0.1:8000
- **API Docs (Swagger):** http://127.0.0.1:8000/docs
- **Healthcheck:** http://127.0.0.1:8000/health

### Opção 2: Via Docker Compose (Produção)

```bash
cp .env.example .env
# Edite .env definindo SECRET_KEY e ITSM_WEBHOOK_SECRET fortes (>= 32 chars)
# e ALLOW_DEMO_MODE=False, ENVIRONMENT=production, DEBUG=False

docker compose up -d --build
# Frontend (Nginx): http://127.0.0.1:3000
# Backend API:      http://127.0.0.1:8000/docs
```

---

## 💡 Exemplos Práticos de Uso (API)

### 1. Ingestão XDR com Correlação Automática Cross-Domain
```bash
curl -X POST http://127.0.0.1:8000/api/v1/ingest/telemetry \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <SEU_JWT>" \
  -d '{
    "source_type": "xdr",
    "source_vendor": "CrowdStrike + Cloudflare",
    "auto_correlate": true,
    "payload": [
      {"source_tool": "CrowdStrike EDR", "domain": "Endpoint", "actor_principal": "svc_app", "target_resource": "API-01", "severity_id": 4},
      {"source_tool": "Cloudflare WAF", "domain": "Network", "actor_principal": "svc_app", "target_resource": "API-01", "severity_id": 4}
    ]
  }'
```

### 2. Ingestão de Relatório SARIF 2.1.0 (CI/CD Shift-Left)
```bash
curl -X POST http://127.0.0.1:8000/api/v1/ingest/telemetry \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <SEU_JWT>" \
  -d '{
    "source_type": "sarif",
    "source_vendor": "Semgrep CI",
    "payload": {
      "repository": "org/payments-api",
      "pipeline_stage": "SAST",
      "runs": [{"tool": {"driver": {"name": "Semgrep"}}, "results": [{"level": "error", "properties": {"security-severity": "9.2"}}]}]
    }
  }'
```

### 3. Matriz de Atendimento aos 9 Critérios & Integridade da Auditoria
```bash
curl http://127.0.0.1:8000/api/v1/dashboard/pillars-compliance
curl http://127.0.0.1:8000/api/v1/audit/verify-integrity
```

---

## 🔑 Credenciais Padrão de Desenvolvimento

> **Atenção:** apenas para ambiente local de demonstração. Troque todas as senhas e desative `ALLOW_DEMO_MODE` antes de publicar em produção.

Senha padrão local: `PantheraSec2027!`

| Usuário | Papel (RBAC / SoD) | Escopo Principal |
| :--- | :--- | :--- |
| `admin` | `admin` | Administração global de IAM, conectores e configurações |
| `ciso_lead` | `ciso_grc` | GRC, Riscos, LGPD, Cultura, Resiliência, Briefings |
| `auditor_lead` | `grc_auditor` | Auditoria independente (somente leitura + cadeia SHA-256) |
| `blue_team_lead` | `blue_team_soc` | XDR, Incidentes, SOAR, ITDR, Regras Sigma, IoCs |
| `red_team_lead` | `red_team_offensive` | Pentest, CTEM, KEV/EPSS, MITRE v20, STRIDE, DevSecOps |
| `sec_architect` | `security_architect` | Zero Trust, SASE/SSE, AI Guardrails, PQC, OPA/CSMA |
| `it_ops_peer` | `it_ops_peer` | Pares de TI/Negócio (acompanhamento de tickets ITSM) |

---

## 🧪 Testes & Qualidade

```bash
cd backend
.venv/bin/python -m pytest -v
# 51 passed (executa em banco SQLite temporário isolado via conftest.py)
```

Linters/formatadores configurados em [pyproject.toml](pyproject.toml) (Ruff) e automação de CI em [.github/workflows/ci.yml](.github/workflows/ci.yml).

---

## 📂 Estrutura do Projeto

```text
panthera-onca/
├── .github/
│   ├── workflows/ci.yml           # CI: pytest, ruff, bandit & validação JS
│   ├── ISSUE_TEMPLATE/            # Templates de Bug Report & Feature Request
│   └── PULL_REQUEST_TEMPLATE.md   # Checklist padrão de PR
├── backend/
│   ├── app/
│   │   ├── api/v1/                # Routers (auth, admin, dashboard, grc, defensive, offensive, architecture, connectors, csma, ingest, pillars, dispatch, itsm, audit)
│   │   ├── core/                  # config, database, security, rbac, time_utils, validators
│   │   ├── models/                # SQLAlchemy models
│   │   ├── schemas/               # Pydantic v2 schemas
│   │   ├── services/              # Lógica de negócio (SoD, ingestão/correlação, readiness, AI guardrails, PQC, MITRE, EPSS/KEV)
│   │   ├── initial_data.py        # Seeder idempotente e migração leve de colunas
│   │   └── main.py                # FastAPI app, middlewares de segurança & auditoria hash-chain
│   ├── tests/                     # 51 testes unitários e de integração isolados
│   ├── conftest.py
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── index.html                 # SPA (14 abas, modais CRUD, 6 lentes executivas)
│   ├── i18n.js                    # Traduções PT-BR / EN-US / ES-ES + Time-Zone
│   ├── app.js                     # Integração API, gráficos Chart.js & sanitização XSS
│   ├── nginx.conf                 # Reverse proxy + CSP + security headers
│   └── Dockerfile
├── docker-compose.yml
├── pyproject.toml                 # Configuração Ruff & Pytest
├── .env.example
├── .gitignore
├── LICENSE                        # Licença MIT
├── THIRD_PARTY_NOTICES.md         # Auditoria de licenças de terceiros
├── SECURITY.md                    # Política de divulgação responsável & controles
├── CONTRIBUTING.md                # Guia de contribuição
├── CODE_OF_CONDUCT.md             # Contributor Covenant v2.1
├── CHANGELOG.md                   # Histórico SemVer
└── README.md
```

---

## 📄 Licença & Governança

- **Licença:** [MIT License](LICENSE) — compatível com todas as dependências listadas em [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **Segurança:** consulte [SECURITY.md](SECURITY.md) para reporte privado de vulnerabilidades.
- **Contribuições:** leia [CONTRIBUTING.md](CONTRIBUTING.md) e [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
