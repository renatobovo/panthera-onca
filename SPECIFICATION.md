# Panthera onca — Especificação Técnica, Arquitetura & Robustez Operacional (`v2027.58`)

> **Missão:** Fornecer uma plataforma unificada, transparente, auditável e soberana (*zero vendor lock-in*, **100% air-gapped no frontend**) capaz de ingerir telemetria de qualquer instituição, segregar operações por criticidade regulatória global, identificar falhas com precisão, conter ameaças com segurança (Humano ↔ IA) e rastrear cada decisão em cadeia imutável **SHA-256**.

---

## 1. Inventário Verificado da Plataforma

| Dimensão | Valor Verificado | Referência |
| :--- | :--- | :--- |
| **Interface Web Principal (`frontend/`)** | **22 views** em **5 Pilares Operacionais**, **144** handlers validados (`0` ausentes), **0** CDNs externos (**SRI SHA-384**) | [index.html](frontend/index.html), [MANIFEST.json](frontend/vendor/MANIFEST.json) |
| **Interface Paralela (`frontend-ts/`)** | React 18 + TypeScript 5 + Vite 5 (**21/21 TabIds**, auditoria estática limpa, CSP `'self'`) | [frontend-ts/](frontend-ts/) |
| **API REST (FastAPI)** | **305 endpoints** em **42 módulos** versionados sob `/api/v1` (incl. `/identity-itdr` CAEP/SSF, `/prod-ops` Cofre de Credenciais e `/mesh-flows` 23 Fluxos Operacionais) | [router.py](backend/app/api/v1/router.py) |
| **Agentes Autônomos & Co-Pilot** | **27 operadores** (`13` Segurança incl. `AGT-ASSET-TEST-01` · `6` ITSM/TI · `4` Dev Auto-Fix · `4` Cloud/Infra Ops) | [autonomous_agents_service.py](backend/app/services/autonomous_agents_service.py) |
| **Runtime Universal de IA** | **8 provedores** agnósticos (BYOK Fernet, teto `CUI/Restricted`, redação PII, fallback `AI-LOCAL`) | [ai_provider_service.py](backend/app/services/ai_provider_service.py) |
| **Operação Segregada & Setores** | **3 níveis** (`standard` · `regulated_critical` · `sovereign_defense`), **6 categorias / 12 setores / 12 entidades** + **Matriz Global UN ISIC Rev. 4 (A–U) / Seção C (10–33) / GICS / Equivalências** | [sector_specialization_service.py](backend/app/services/sector_specialization_service.py), [isic_gics_taxonomy_service.py](backend/app/services/isic_gics_taxonomy_service.py) |
| **Motor Regulatório Global** | **23 linhas de base** (`BR/US/EU/UK/APAC/GLOBAL`), **10 fontes oficiais monitoradas**, XML/JSON/Air-Gap | [regulatory_engine_service.py](backend/app/services/regulatory_engine_service.py), [regulatory_monitor_service.py](backend/app/services/regulatory_monitor_service.py) |
| **Conectividade & Descoberta** | **31+ conectores** ativos + **catálogo de 12 ferramentas ITDR/NHI** (1 clique) + **14 perfis** de descoberta universal | [connectors.py](backend/app/api/v1/connectors.py), [identity_itdr.py](backend/app/api/v1/identity_itdr.py), [discovery.py](backend/app/api/v1/discovery.py) |
| **Threat Intelligence Hub** | Coleta interna (5 fontes), **TLP 2.0**, exportação **STIX 2.1 / MISP / CSV / TAXII 2.1** | [threat_intel_hub_service.py](backend/app/services/threat_intel_hub_service.py) |
| **Cadeia de Suprimentos & Dados** | Classificação **`Public`/`Internal`/`CUI`/`Restricted`** + verificação **Ed25519 / ECDSA-Cosign / RSA-PSS / HMAC** | [classification.py](backend/app/core/classification.py), [artifact_signature_service.py](backend/app/services/artifact_signature_service.py) |
| **Governança, Formação & Relatórios** | **8 papéis SoD (`0` conflitos)**, **10 cursos Academy (PDF)**, **33 relatórios** (`CWE-1236` sanitizado) | [sod_service.py](backend/app/services/sod_service.py), [export_service.py](backend/app/services/export_service.py) |
| **Internacionalização** | **1.055 frases únicas** em **`PT-BR` · `EN-US` · `ES-ES`** (`0` duplicatas) + fuso horário `Intl` | [i18n.js](frontend/i18n.js) |
| **Dados Operacionais & Referência** | **12 CVEs CISA KEV reais**, **12 IoCs seguros (`RFC 5737/2606`)**, **24 controles GRC**, **10 regras Sigma/KQL/YARA**, **14/14 táticas MITRE ATT&CK v16.1**, **5 modelos STRIDE**, **6 achados Pentest** e **4 alertas regulatórios de referência** | [data_refresh_service.py](backend/app/services/data_refresh_service.py) |
| **War-Room, Mapa Global & Assurance** | **War-Room Contenção em Massa (5 playbooks + Lockdown IA + Alertas Owners)**, **Mapa Global SVG Offline + Hover Rico + Modo Grade**, **Asset Reconciliation + Hardening P0–P3**, **Attack Paths**, **4-Olhos**, **Evidence Pack `Ed25519`**, **TLS 1.3/mTLS** | [HYPERSCALER_AI_READINESS.md](docs/HYPERSCALER_AI_READINESS.md) |
| **Qualidade & Regressão** | **142 testes** automatizados em **45 arquivos** (`100%` passando) | [backend/tests/](backend/tests/) |

---

## 2. Arquitetura de Ponta a Ponta & Rastreabilidade

```mermaid
flowchart LR
    A["Fontes Institucionais<br/>(XDR, OCSF, SARIF, SBOM,<br/>STIX, ITDR, SASE, CSV, XML)"] --> B["Hub de Ingestão Guiada<br/>Auto-Detect + Classificação<br/>CUI/Restricted + Assinatura"]
    B --> C["Motor de Correlação & Defesa<br/>(26 Agentes + 8 Provedores IA<br/>+ Guardrails + Teto CUI)"]
    C --> D["Contenção Segura<br/>(Bloqueio Gate CI/CD, CAEP,<br/>SOAR, IoC Edge, Break-the-Glass)"]
    C --> E["Correção & Inteligência<br/>(Tickets ITSM, Auto-Fix SAST,<br/>STIX 2.1 / MISP / TAXII 2.1)"]
    B --> F["Trilha Imutável SHA-256<br/>(Middleware HTTP + Agentes +<br/>SoD + Cofre Fernet)"]
    D --> F
    E --> F
    F --> G["Visão Executiva & Regulatória<br/>(Cockpit 8 Domínios, 33 Relatórios,<br/>23 Baselines Globais, 3 Níveis)"]
```

### Ciclo Guiado Institucional (6 Etapas Auditáveis)
1. **Entidade & Nível Segregado (`/api/v1/guided/checklist`, `/api/v1/regulatory`):** Define o escopo da instituição (*Padrão Universal*, *Crítico Regulado* ou *Soberano/Defesa*) e provisiona controles GRC/riscos aderentes à jurisdição.
2. **Conectores & Descoberta (`/api/v1/connectors`, `/api/v1/discovery`):** Descobre ativos em **14 perfis** (*AWS, Azure, GCP, OCI, IBM, Alibaba, Kubernetes, Docker/OpenShift, VMware, Proxmox, On-Prem/AD, Edge, SaaS/IdP, Databases*).
3. **Ingestão Inteligente & Integridade (`/api/v1/guided/auto-ingest`):** Identifica automaticamente o formato de qualquer JSON institucional, eleva classificação (`CUI`/`Restricted`) quando detecta marcadores sensíveis e valida assinaturas criptográficas de SBOM/artefatos (`Ed25519`, `ECDSA/Cosign`, `RSA-PSS`, `HMAC-SHA256`).
4. **Identificação & Correlação (`/api/v1/threat-intel-hub`):** Cruza eventos `OCSF`, alertas `ITDR`, vulnerabilidades `CISA KEV/EPSS`, achados de pentest e artefatos adulterados — alimentando o banco de Threat Intelligence com marcação **TLP 2.0**.
5. **Contenção & Defesa Ativa (`/api/v1/guided/contain-and-remediate`, `/api/v1/active-defense`):** Em modo `dry_run` (simulação segura) ou execução real, bloqueia gates adulterados, move incidentes críticos para `Containment`, revoga sessões CAEP/ITDR e bloqueia IoCs de alta confiança na borda.
6. **Correção, Resiliência & Auditoria (`/api/v1/itsm`, `/api/v1/audit`, `/api/v1/vault`):** Abre tickets ITSM deduplicados com playbook/CLI, valida backups imutáveis **Fernet + HMAC-SHA256** e sela cada operação na cadeia **SHA-256**.

---

## 3. Garantias de Robustez para Operadores, Usuários e Dados

| Camada | Mecanismo Implementado | Benefício Direto ao Operador / Auditor |
| :--- | :--- | :--- |
| **Autenticação & Sessões** | JWT (`iat`, `jti`, `iss`), revogação `jti` no logout (**Redis distribuído** ou memória limitada), Passkey FIDO2 e bloqueio por força bruta (`423 Locked`). | Reduz risco de sequestro de sessão e escalada indevida. |
| **Segregação de Funções (SoD)** | **8 papéis RBAC** distintos (`admin`, `ciso_grc`, `grc_auditor`, `blue_team_soc`, `red_team_offensive`, `security_architect`, `it_ops_peer`, `viewer`) + auditoria automática `SOD-01..06` (`0` conflitos). | Garante independência entre auditoria, ataque simulado e defesa. |
| **Rastreabilidade Matemática** | Middleware registra mutações (`POST`/`PUT`/`PATCH`/`DELETE`) com ator, papel, IP, endpoint, status HTTP e **hash encadeado SHA-256** (thread-lock + `hmac.compare_digest`). | Qualquer adulteração em log quebra imediatamente a verificação criptográfica. |
| **Proteção de Dados & Classificação** | Rotulagem ABAC **`Public` / `Internal` / `CUI` / `Restricted`**, mascaramento `REDACTED` no histórico para papéis sem autorização e redação de PII/secrets antes de LLMs externos. | Evita vazamento acidental de dados regulados ou controlados. |
| **Fronteira Soberana de IA** | **Teto de classificação por provedor** — dados `CUI`/`Restricted` enviados a nuvens externas não-soberanas são redirecionados automaticamente para **`AI-LOCAL`** (air-gapped). | Permite usar OpenAI, Claude, Gemini ou Bedrock sem violar soberania/ITAR. |
| **Defesa de Aplicação & XML/CSV** | CSP estrito `'self'`, Payload Guard (`HTTP 413`), Rate Limiting (Redis/memória), **SSRF Guard** (bloqueia `169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254` e RFC1918 em feeds externos), **XXE Guard** (bloqueia `DOCTYPE`/`ENTITY`), neutralização CSV (`CWE-1236` incl. espaços e `|`) e **anti-path-traversal** no Cofre. | Bloqueia classes clássicas de exploração sobre a própria plataforma de segurança. |
| **Resiliência & Emergência** | SQLite `WAL` + `synchronous=FULL` + `secure_delete=ON` + `0o600`, snapshots **Fernet AES + HMAC-SHA256** somente leitura (`0o444`), **Break-the-Glass** com TTL/alerta e **Panic Lockdown**. | Recuperação rápida e verificável contra ransomware e falhas humanas. |
| **Escala Enterprise (Tier 2/3)** | Índices compostos temporais, pool PostgreSQL (`pool_size=20`, `max_overflow=30`), `REDIS_URL`, [docker-compose.enterprise.yml](docker-compose.enterprise.yml) e script idempotente [rls_multi_tenant.sql](infra/postgres/rls_multi_tenant.sql) (`FORCE ROW LEVEL SECURITY` + trigger append-only em `audit_logs`). | Isolamento rígido por tenant no próprio motor PostgreSQL. |

---

## 4. Transparência de Escopo & Fronteiras de Produção

Para manter rigor técnico absoluto, a plataforma declara claramente o que **já entrega** e o que **exige infraestrutura/certificação externa**:

- **Pronto imediatamente:** demonstrações executivas, pilotos corporativos/governamentais/ONGs/educação, operação **self-hosted air-gapped (Tier 1)**, avaliação arquitetural STRIDE/PbD, verificação criptográfica real de SBOMs e ciclo guiado de segurança.
- **Requer configuração adicional em produção crítica (Tier 2/3):**
  - Ativar `ENVIRONMENT=production`, `ALLOW_DEMO_MODE=False`, `SECRET_KEY` (≥ 32 chars), `PANTHERA_VAULT_KEY`, `ITSM_WEBHOOK_SECRET` e `REDIS_URL`.
  - Subir **PostgreSQL 16+** e aplicar [rls_multi_tenant.sql](infra/postgres/rls_multi_tenant.sql).
  - Para **50.000+ EPS**, posicionar data plane de streaming em **Rust/Vector → Kafka/ClickHouse** à frente da API FastAPI.
  - Para **defesa/aeroespacial classificado**, integrar **HSM validado FIPS 140-3**, **smartcards CAC/PIV físicos**, **Cross-Domain Solutions / Data Diodes** e submeter a acreditação formal (**C3PAO / FAA / ANAC / EASA**).
- **Frontend paralelo `frontend-ts/`:** auditado estaticamente (`21/21` TabIds, `0` imports quebrados, `0` CDNs), aguardando build (`tsc` / `vite build` / `vitest`) em ambiente com Node.js/npm.

---

## 5. Documentação Relacionada
- [README.md](README.md) · [README.pt-BR.md](README.pt-BR.md) · [README.es-ES.md](README.es-ES.md)
- [CAPABILITIES.md](CAPABILITIES.md) — Mapa dos 5 Pilares & 21 Views
- [EDITIONS.md](EDITIONS.md) — Open Edition (MIT) vs Commercial Enterprise
- [SECURITY.md](SECURITY.md) — Política de Divulgação & Controles Secure-by-Design
- [CHANGELOG.md](CHANGELOG.md) — Histórico de Versões
- [infra/postgres/README.md](infra/postgres/README.md) — Hardening PostgreSQL 16 RLS & Append-Only
