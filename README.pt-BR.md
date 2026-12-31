<div align="center">

<img src="frontend/assets/panthera-logo.jpg" alt="Logo Panthera onca" width="120" style="border-radius: 20px;" />

# Panthera onca — Plataforma Operacional de Malha de Cibersegurança

**Cockpit Unificado de Defesa Cibernética · Control Plane CSMA 2027 · Multi-Empresa & Multissetorial · Sala Espacial XR**

[![Licença: MIT](https://img.shields.io/badge/Licen%C3%A7a-MIT-F59E0B.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9+-3776AB.svg)](backend/requirements.txt)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com/)
[![Testes](https://img.shields.io/badge/pytest-81%20passed-10B981.svg)](backend/tests/)
[![i18n](https://img.shields.io/badge/i18n-PT--BR%20%7C%20EN--US%20%7C%20ES--ES-06B6D4.svg)](frontend/i18n.js)
[![Spatial XR](https://img.shields.io/badge/XR-MediaPipe%2021--Pontos-8B5CF6.svg)](frontend/spatial_webcam.js)

[**🇺🇸 English**](README.md) · [**🇧🇷 Português**](README.pt-BR.md) · [**🇪🇸 Español**](README.es-ES.md)

</div>

---

## Visão Executiva

A **Panthera onca** substitui ferramentas isoladas por uma plataforma operacional unificada, interoperável e **open-source (MIT)**, inspirada na **onça-pintada do Pantanal** — ágil, atenta e resiliente.

Projetada para **corporações, órgãos governamentais, defesa e aeroespacial, ONGs, universidades e escolas (K-12)**, integra governança executiva, **26 agentes autônomos agnósticos a IA** (**8 provedores**: OpenAI, Anthropic, Gemini, Azure, Bedrock, Ollama, vLLM e `AI-LOCAL`), **23 linhas de base regulatórias globais segregadas**, **verificação criptográfica de SBOM**, **compartilhamento STIX 2.1 / MISP / TAXII 2.1**, **backups imutáveis com Break-the-Glass** e **Sala de Operação Espacial (XR)**.

> **Frontend 100% Air-Gapped (SRI SHA-384) · Matriz ONU ISIC Rev. 4 / GICS · Kit TLS 1.3/mTLS · 21 Views · 229 Endpoints REST · 114 Testes Passando**

> **Especificação Técnica Completa:** [SPECIFICATION.md](SPECIFICATION.md) · [CAPABILITIES.md](CAPABILITIES.md) · [EDITIONS.md](EDITIONS.md) · [SECURITY.md](SECURITY.md)

> **Sem Vendor Lock-In · Self-Hosted · 19 Views Especializadas · 133+ Endpoints REST · 33 Relatórios Exportáveis**

---

## Principais Funcionalidades & Módulos

| Área | Destaques |
| :--- | :--- |
| **Portfólio Multi-Empresa & Especialização Setorial** | Gerencie **múltiplas entidades no mesmo ambiente** em **6 categorias** (*Corporativo, Governo, ONGs, Universidades, Escolas K-12, Defesa & Aeroespacial*) e **12 perfis setoriais** (incl. *CMMC 2.0 / NIST 800-171 / DO-326A / ITAR-EAR*). O botão **Especializar** provisiona controles GRC, riscos e ativos CTEM reais com **plano de adoção de 90 dias**. |
| **Regulação Global Segregada & Customizador CISO** | **3 níveis segregados** (*Padrão, Crítico Regulado, Soberano/Defesa*), **23 normas globais** (`BR/US/EU/UK/APAC/GLOBAL`), **10 fontes oficiais monitoradas**, coletor **JSON / RSS-Atom XML (anti-XXE)**, adoção de alertas e customizador CISO (`ANPD 3d úteis`, `DFARS 72h`, `NIS2 24h/72h`, `CERT-In 6h`). |
| **Jornada Guiada Institucional** | Checklist vivo de **6 etapas**, ingestão inteligente com **auto-detecção de formato**, classificação **`CUI/Restricted`**, verificação de SBOM assinado e ciclo **Identificar → Conter → Corrigir** (`dry_run` e real, auditado em **SHA-256**). |
| **26 Agentes & Runtime Universal de IA** | **12 Segurança, 6 ITSM, 4 Dev Auto-Fix e 4 Cloud/Infra Ops** rodando em **qualquer serviço de IA** com BYOK Fernet, teto `CUI/Restricted` e redação de PII. |
| **Hub Threat Intel (STIX 2.1 / MISP / TAXII 2.1)** | Coleta descobertas internas (*ITDR, Incidentes, CTEM/KEV, Pentest, SBOM adulterado*) com **TLP 2.0**, filtro anti-IP privado e guarda SSRF. |
| **Visibilidade Completa (8 Domínios)** | Matriz ao vivo de saúde operacional ponta a ponta: *SOC/XDR*, *CTEM/Red Team*, *Identidade/Zero Trust/ITDR*, *SASE/DevSecOps/PQC*, *GRC/LGPD/SoD*, *18 Agentes IA & ITSM*, *Resiliência/Cofre/DR* e *Panthera Academy* — com status da cadeia SHA-256, conectores online, volume OCSF e conflitos SoD. |
| **Sala de Operação Espacial (XR Híbrida)** | Manipulação direta: arraste, pince/escale, empilhe, descarte e restaure janelas flutuantes ao vivo (*Incidentes, CVEs, ITDR, Malha, GRC e Pre-Risk Ético*). Conta com **rastreamento local MediaPipe 21 pontos das duas mãos pela webcam** (indicador = cursor, pinça rápida = selecionar item e acionar **botões de ação reais por tema**, pinça 2 mãos = escalar, aceno `←/→` = scrubbing da timeline, punho = play/pause), **monitor de fadiga *Gorilla Arm***, filtro de ruído ambiental, voz local e atalhos de precisão. |
| **Mapa Interativo 360° da Malha CSMA** | Topologia SVG orbital animada com pan, zoom, nós arrastáveis, ondas de sonar, radar rotativo, pacotes em movimento, telemetria de volume trafegado e adição/remoção de conectores direto do mapa. |
| **18 Agentes Autônomos & Estúdio Dev Auto-Fix** | **8 Agentes de Segurança** (*GRC/LGPD, Blue/SOAR, ITDR/CAEP, Red/CTEM, SASE, DevSecOps, AI/PQC, Resiliência/SoD*), **6 Agentes de ITSM/TI** por função (*Service Desk, IAM, Infra/SRE, Redes/SASE, CAB/Mudanças, SLA Guardian*) e **4 Agentes Dev** com **Estúdio Auto-Fix SAST/OWASP** (*Python, JS/TS, Dockerfile* com patches encadeados e `unified_diff`). |
| **Panthera Copilot IA** | Assistente em linguagem natural com **guardrail anti-prompt-injection**, consultas ao vivo, orquestração dos 26 agentes, intenções separadas para Academy/Resiliência e visão de portfólio em **PT-BR, EN-US e ES-ES**. |
| **Descoberta Universal de Nuvem & Infra** | **14 perfis** (*AWS, Azure, GCP, OCI, IBM Cloud, Alibaba Cloud, Kubernetes, Docker/OpenShift, VMware vSphere, Proxmox/KVM, On-Prem/AD, Edge/Firewall, SaaS/IdP e Databases*) + **Wizard de Conectores em 3 Passos** com **12 templates prontos** e mapeamento OCSF v1.2. |
| **Resiliência & Cofre** *(Aba Dedicada)* | SQLite endurecido (`WAL`, `synchronous=FULL`, `foreign_keys=ON`, `secure_delete=ON`, permissão `0o600`), **backups imutáveis criptografados Fernet (AES-128-CBC + HMAC-SHA256)** com detecção de adulteração de 1 bit, **Break-the-Glass** auditado (TTL, justificativa obrigatória, token único SHA-256 e alerta executivo), **Panic Lockdown** e testes de DR/ransomware (`RTO/RPO`). |
| **Panthera Academy (LMS)** *(Aba Dedicada)* | **10 cursos interativos** (*6 Conceitos Atuais + 4 Guias por Papel*), player integrado, quizzes corrigidos no servidor, **certificados PDF verificáveis (`CERT-PO-*`)** e **campanhas de phishing/conscientização**. |
| **ITSM Automático & Disparo para Pares** | Integração bidirecional (*ServiceNow, Jira SM, GLPI*, webhook HMAC-SHA256), **geração automática de tickets** com **sugestões de resolução e comandos CLI**, e disparo multicanal (*Email, Teams, Slack, PagerDuty, Webhook*). |
| **Central de Relatórios (33 Relatórios)** | Exportação unificada em **CSV** (UTF-8 BOM + **proteção CWE-1236**), **JSON**, **Markdown** e **HTML/PDF imprimível**, respeitando RBAC — além de templates CSV para ingestão. |
| **Apresentação Executiva Integrada** | Deck interativo de **6 slides** dentro da plataforma com KPIs ao vivo, atalhos de teclado (`←`/`→`/`ESC`), links para módulos e **seletor dinâmico de 8 indústrias**. |
| **Internacionalização & Motion Design** | Tradução completa **PT-BR / EN-US / ES-ES** sem perda, fuso horário dinâmico (`Intl.DateTimeFormat`) e sistema funcional de microinterações respeitando `prefers-reduced-motion`. |

---

## Atendimento aos 9 Critérios de Cibersegurança

| Pilar | Critério | Controles Implementados |
| :--- | :--- | :--- |
| **1. Arquiteturas Fundamentais** | **Zero Trust** | Avaliador contínuo de acesso, Passkeys FIDO2, saúde de dispositivo e menor privilégio |
| | **CSMA** | Identity Fabric (CAEP/SSF), barramento OCSF v1.2, compilador OPA/Rego e mapa 360° |
| **2. Modelos Operacionais & Nuvem** | **SASE & SSE** | Políticas e telemetria para **SD-WAN, FWaaS, SWG, CASB e ZTNA** |
| | **DevSecOps / Shift-Left** | **SAST, SCA/SBOM, Container, IaC e Secrets** + **SARIF 2.1.0**, **CycloneDX SBOM** e Auto-Fix |
| **3. Gestão Proativa & Resposta** | **CTEM (5 Etapas)** | `Scoping → Discovery → Prioritization → Validation → Mobilization`, CVEs reais CISA KEV + EPSS, BAS e MITRE ATT&CK v16.1 (14 táticas) |
| | **XDR & SOAR** | Ingestão multi-domínio (`Endpoint, Network, Server, Cloud, Identity`) e playbooks automáticos |
| | **ITDR** | Proteção de identidades humanas e de máquina (`API Key, Service Account, Bot, AI Agent`) com CAEP |
| **4. Governança & Fator Humano** | **Frameworks + LGPD** | **NIST CSF 2.0**, **ISO/IEC 27001:2022**, **NIS2 / DORA**, **LGPD**, **Risk Register**, **SoD (8 papéis)** e **auditoria SHA-256** |
| | **Cultura & Resiliência** | **Panthera Academy** (10 cursos + certificados), phishing, backups imutáveis Fernet, Break-the-Glass e DR |

---

## Instalação Rápida

### Opção 1 — Execução Local (Backend + Frontend unificados)

```bash
git clone https://github.com/renatobovo/panthera-onca.git
cd panthera-onca/backend

python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt

uvicorn app.main:app --host 127.0.0.1 --port 8000
```

- **Cockpit Web:** `http://127.0.0.1:8000`
- **API Docs (Swagger):** `http://127.0.0.1:8000/docs`
- **Healthcheck:** `http://127.0.0.1:8000/health`
- **Login dev padrão:** `admin` / `PantheraSec2027!` *(ativo apenas quando `ALLOW_DEMO_MODE=True`)*

### Opção 2 — Docker Compose

```bash
cp .env.example .env
# Defina SECRET_KEY e ITSM_WEBHOOK_SECRET fortes (>= 32 chars)
# Defina ALLOW_DEMO_MODE=False, ENVIRONMENT=production, DEBUG=False

docker compose up -d --build
# Frontend (Nginx): http://127.0.0.1:3000
# Backend API:      http://127.0.0.1:8000/docs
```

### Testes Automatizados

```bash
cd backend
.venv/bin/python -m pytest -q
# Resultado: 81 passed (100%)
```

---

## Segurança & Prontidão para Produção

Nenhuma ferramenta é "100% inviolável". A **Panthera onca** aplica **defesa em profundidade** (JWT/Passkey RBAC, SoD em 8 papéis, bloqueio contra força bruta, rate limit, cabeçalhos `COOP`/`CORP`/`nosniff`/`DENY`, `Permissions-Policy: camera=(self), microphone=(self), geolocation=()`, sanitização CWE-1236, cadeia SHA-256, SQLite endurecido, backups Fernet imutáveis, Break-the-Glass e Panic Lockdown).

Para **produção corporativa ou SaaS multi-tenant**, recomenda-se:
1. `ALLOW_DEMO_MODE=False`, `ENVIRONMENT=production`, `DEBUG=False` e segredos em KMS/HSM.
2. **PostgreSQL gerenciado** com **Row-Level Security (RLS)** por `org_code` para isolamento estrito entre clientes externos.
3. **TLS 1.3**, SSO/MFA corporativo real (**Entra ID / Keycloak / eduGAIN**), backups **WORM externos** e encaminhamento contínuo ao SIEM.

---

## Documentação & Licença

- [README (English — EN-US)](README.md)
- [README (Español — ES-ES)](README.es-ES.md)
- [Política de Segurança (SECURITY.md)](SECURITY.md)
- [Guia de Contribuição (CONTRIBUTING.md)](CONTRIBUTING.md)
- [Código de Conduta (CODE_OF_CONDUCT.md)](CODE_OF_CONDUCT.md)
- [Histórico de Versões (CHANGELOG.md)](CHANGELOG.md)
- [Avisos de Terceiros (THIRD_PARTY_NOTICES.md)](THIRD_PARTY_NOTICES.md)
- [Licença MIT (LICENSE)](LICENSE)
