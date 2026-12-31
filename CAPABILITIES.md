# Panthera onca — Mapa Organizado de Capacidades & Defesa Ativa

Organização executiva e operacional das **20 views**, **22 operadores autônomos**, **22 módulos REST** e **controles de defesa ativa** em **5 Pilares Operacionais**.

---

## 1. Comando & Visão
- **Cockpit Geral (`cockpit`):** Postura CSMA unificada, 6 lentes por papel, matriz dos 9 critérios e **Visibilidade Completa dos 8 Domínios**.
- **Empresas & Setores (`orgs`):** Portfólio multi-empresa cobrindo **5 categorias** (*Corporativo, Governo, ONGs, Universidades, Escolas K-12*), **11 perfis setoriais** com provisionamento real (GRC/Riscos/CTEM) e **planos de adoção de 90 dias**.
- **Sala Espacial XR (`spatial`):** Manipulação direta (arrastar, pinçar, empilhar, descartar), **MediaPipe 21 pontos via webcam local**, seleção de itens com barra de ação real por tema, timeline forense, filtro *Gorilla Arm* e *Pre-Risk* ético explicável.

## 2. Defesa Ativa & Resposta
- **Blue Team / SOC (`blue`):** Fila de incidentes, playbooks SOAR (`PB-01..04`), dispositivos/Conditional Access, regras Sigma e blocklist de IoCs.
- **Red Team & CTEM (`red`):** Scanners ofensivos, MITRE ATT&CK v20, CISA KEV + EPSS, achados de pentest, STRIDE, emulação BAS e ciclo CTEM (5 etapas).
- **4 Camadas CSMA (`csma`):** Identity Fabric (CAEP/SSF), ITDR (humanas, APIs, bots e agentes IA), telemetria OCSF v1.2 e compilador Policy-as-Code (Rego/OPA).
- **Mapa Orbital 360° CSMA (`mesh`):** Topologia interativa com pan/zoom, nós arrastáveis, volume de telemetria em tempo real e criação/remoção de conectores.

## 3. Autonomia & Operadores (Humano ↔ IA)
- **Agentes & Defesa Ativa (`agents`):** Controle global e por grupo de autonomia (**`co_pilot` Human-in-the-Loop**, **`autonomous` com Guardrails**, **`paused` Manual**), varredura de defesa ativa (`/api/v1/active-defense/execute-sweep`), mapa de proteção de **8 ambientes complexos** e **Estúdio Dev Auto-Fix**:
  - **8 Segurança:** `AGT-GRC-01`, `AGT-BLUE-01`, `AGT-ITDR-01`, `AGT-RED-01`, `AGT-SASE-01`, `AGT-DSO-01`, `AGT-ARCH-01`, `AGT-RES-01`
  - **6 ITSM / TI:** `AGT-ITSM-SD-01` .. `AGT-ITSM-SLA-06`
  - **4 Dev Auto-Fix:** `AGT-DEV-SAST-01` .. `AGT-DEV-IAC-04`
  - **4 Cloud & Infra Ops:** `AGT-OPS-AWS-01`, `AGT-OPS-AZG-02`, `AGT-OPS-K8S-03`, `AGT-OPS-FIN-04`
- **ITSM & Pares (`itsm`):** ServiceNow, Jira SM, GLPI, **geração automática de tickets** com sugestões de resolução/CLI e disparo multicanal para pares.
- **Lab de Arquitetura (`archlab`):** Modelagem STRIDE + **7 princípios de Privacy by Design (LGPD)** para qualquer solução proposta, guardrails Terraform/OpenTofu, 5 blueprints e comparativo **Open Edition (MIT) vs Commercial Enterprise**.

## 4. Infraestrutura & Dados
- **Arquitetura AI / PQC (`arch`):** Zero Trust Policies, AI Agent Guardrails (anti-prompt-injection) e migração PQC (FIPS 203/204).
- **SASE & DevSecOps (`sase`):** SD-WAN, FWaaS, SWG, CASB, ZTNA e gates CI/CD (SAST, SCA/SBOM, Container, IaC, Secrets).
- **Conectores (`connectors`):** Wizard em 3 passos (12 templates + mapeamento OCSF) e **Descoberta Universal (14 perfis)**: AWS, Azure, GCP, OCI, IBM, Alibaba, K8s, Docker/OpenShift, VMware, Proxmox, On-Prem/AD, Edge, SaaS/IdP e Databases.
- **Ingestão Universal (`ingest`):** JSON/Batch, SARIF 2.1.0, CycloneDX SBOM, STIX 2.1, XDR, ITDR, SASE, CTEM e CSV com templates.

## 5. Governança & Resiliência
- **GRC & Riscos (`grc`):** NIST CSF 2.0, ISO/IEC 27001:2022, NIS2/DORA, LGPD e Risk Register.
- **Resiliência & Cofre (`resilience`):** Hardening de banco (`WAL`, `secure_delete`, `0o600`, 8 índices OCSF), backups imutáveis **Fernet AES + HMAC-SHA256**, **Break-the-Glass**, **Panic Lockdown**, testes DR/Ransomware e auditoria de escala **Hot/Warm/Cold (Tier 1/2/3)** + retenção.
- **Panthera Academy (`academy`):** 10 cursos executáveis, quizzes avaliados no servidor, certificados PDF (`CERT-PO-*`) e campanhas anti-phishing.
- **Usuários & SoD (`iam`):** 8 papéis RBAC segregados, Passkey FIDO2, bloqueio força bruta e auditoria de conflitos SoD (`0` conflitos).
- **Auditoria (`audit`):** Cadeia imutável **SHA-256** com filtros completos por tipo de recurso.
- **Relatórios (`reports`):** **33 relatórios** exportáveis em CSV (CWE-1236 sanitizado), JSON, Markdown e HTML/PDF.
