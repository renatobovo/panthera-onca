# Panthera onca — Mapa Organizado de Capacidades & Defesa Ativa (`v=2027.32`)

Organização executiva e operacional das **21 views**, **26 operadores autônomos agnósticos a IA**, **30 módulos REST (227 endpoints)**, **Matriz Global UN ISIC Rev. 4 (A–U) + Seção C (24 divisões 10–33) + GICS** e **controles de defesa ativa** em **5 Pilares Operacionais** — com operação **100% offline / air-gapped** (zero CDN externo) e especificação técnica completa em [SPECIFICATION.md](SPECIFICATION.md).

---

## 1. Comando & Visão
- **Cockpit Geral (`cockpit`):** Postura CSMA unificada, 6 lentes por papel, matriz dos 9 critérios e **Visibilidade Completa dos 8 Domínios**.
- **Empresas & Setores (`orgs`):** Portfólio multi-empresa cobrindo **6 categorias** (*Corporativo, Governo, ONGs, Universidades, Escolas K-12, Defesa & Aeroespacial*), **12 perfis setoriais** com provisionamento real (GRC/Riscos/CTEM) e **planos de adoção de 90 dias**.
- **Sala Espacial XR (`spatial`):** Manipulação direta (arrastar, pinçar, empilhar, descartar), **MediaPipe local/óptico (air-gapped por padrão)**, seleção de itens com barra de ação real por tema, timeline forense, filtro *Gorilla Arm* e *Pre-Risk* ético explicável.

## 2. Defesa Ativa & Resposta
- **Blue Team / SOC (`blue`):** Fila de incidentes, playbooks SOAR (`PB-01..04`), dispositivos/Conditional Access, regras Sigma, blocklist de IoCs e **Hub de Threat Intelligence (Coleta Interna → STIX 2.1 / MISP / TAXII 2.1 / CSV com TLP 2.0 e guarda SSRF)**.
- **Red Team & CTEM (`red`):** Scanners ofensivos, MITRE ATT&CK v16.1 (14 táticas), 12 CVEs reais (CISA KEV + EPSS), 6 achados de pentest, 5 modelos STRIDE/LINDDUN, emulação BAS e ciclo CTEM (5 etapas).
- **4 Camadas CSMA (`csma`):** Identity Fabric (CAEP/SSF), ITDR (humanas, APIs, bots e agentes IA), telemetria OCSF v1.2 e compilador Policy-as-Code (Rego/OPA).
- **Mapa Orbital 360° CSMA (`mesh`):** Topologia interativa com pan/zoom, nós arrastáveis, volume de telemetria em tempo real e criação/remoção de conectores.

## 3. Autonomia & Operadores (Humano ↔ IA)
- **Agentes & Runtime Universal de IA (`agents`):** Controle global e por grupo de autonomia (**`co_pilot`**, **`autonomous` com Guardrails**, **`paused`**), varredura de defesa ativa, **Estúdio Dev Auto-Fix** e **8 provedores de IA agnósticos (BYOK Fernet + teto `CUI/Restricted` + redação PII)**: `AI-LOCAL`, `AI-OLLAMA`, `AI-VLLM-CUSTOM`, `AI-OPENAI`, `AI-ANTHROPIC`, `AI-GEMINI`, `AI-AZURE-OAI`, `AI-BEDROCK`:
  - **12 Segurança:** `AGT-GRC-01`, `AGT-BLUE-01`, `AGT-ITDR-01`, `AGT-RED-01`, `AGT-SASE-01`, `AGT-DSO-01`, `AGT-ARCH-01`, `AGT-RES-01`, `AGT-REG-01`, `AGT-SBOM-01`, `AGT-CUI-01`, `AGT-HUNT-01`
  - **6 ITSM / TI:** `AGT-ITSM-SD-01` .. `AGT-ITSM-SLA-06`
  - **4 Dev Auto-Fix:** `AGT-DEV-SAST-01` .. `AGT-DEV-IAC-04`
  - **4 Cloud & Infra Ops:** `AGT-OPS-AWS-01`, `AGT-OPS-AZG-02`, `AGT-OPS-K8S-03`, `AGT-OPS-FIN-04`
- **ITSM & Pares (`itsm`):** ServiceNow, Jira SM, GLPI, **geração automática de tickets** com sugestões de resolução/CLI e disparo multicanal para pares.
- **Lab de Arquitetura (`archlab`):** Modelagem STRIDE + **7 princípios de Privacy by Design (LGPD / CMMC / ITAR-EAR / DO-326A)**, guardrails Terraform/OpenTofu, **6 blueprints** (incl. *Sistema Aviônico CUI Air-Gapped*) e comparativo **Open Edition (MIT) vs Commercial Enterprise**.

## 4. Infraestrutura & Dados
- **Arquitetura AI / PQC (`arch`):** Zero Trust Policies, AI Agent Guardrails (PT/EN/ES, anti-prompt-injection & anti-SSRF IPv4/IPv6) e migração PQC (FIPS 203/204/205).
- **SASE & DevSecOps (`sase`):** SD-WAN, FWaaS, SWG, CASB, ZTNA e gates CI/CD (SAST, SCA/SBOM, Container, IaC, Secrets).
- **Conectores (`connectors`):** Wizard em 3 passos (12 templates + mapeamento OCSF) e **Descoberta Universal (14 perfis)**.
- **Ingestão Universal (`ingest`):** JSON/Batch, SARIF 2.1.0, CycloneDX SBOM, STIX 2.1, XDR, ITDR, SASE, CTEM e CSV — com **classificação `Public`/`Internal`/`CUI`/`Restricted`** e **verificação criptográfica real (`Ed25519`, `ECDSA/Cosign`, `RSA-PSS`, `HMAC-SHA256`)**.

## 5. Governança & Resiliência
- **Regulação & Operação (`regulatory`):** **3 níveis segregados** (`standard`, `regulated_critical`, `sovereign_defense`), **23 linhas de base globais** (`BR/US/EU/UK/APAC/GLOBAL`), timeline de evolução, ingestão de pacotes JSON assinados e **Customizador CISO**.
- **GRC & Riscos (`grc`):** NIST CSF 2.0, ISO/IEC 27001:2022, NIS2/DORA, CMMC 2.0, LGPD e Risk Register.
- **Resiliência & Cofre (`resilience`):** Hardening de banco (`WAL`, `secure_delete`, `0o600`, índices compostos), **suporte Redis distribuído** (`REDIS_URL`), scripts **PostgreSQL 16 RLS** (`infra/postgres/rls_multi_tenant.sql`), backups imutáveis **Fernet AES + HMAC-SHA256** (anti-path-traversal), **Break-the-Glass**, **Panic Lockdown** e testes DR/Ransomware.
- **Panthera Academy (`academy`):** 10 cursos executáveis, quizzes avaliados no servidor, certificados PDF (`CERT-PO-*`) e campanhas anti-phishing.
- **Usuários & SoD (`iam`):** 8 papéis RBAC segregados, Passkey FIDO2, bloqueio força bruta e matriz SoD (`0` conflitos).
- **Auditoria (`audit`):** Cadeia imutável **SHA-256** com thread-lock e comparação em tempo constante (`hmac.compare_digest`).
- **Relatórios (`reports`):** **33+ relatórios** exportáveis em CSV (`CWE-1236` sanitizado), JSON, Markdown e HTML/PDF.
