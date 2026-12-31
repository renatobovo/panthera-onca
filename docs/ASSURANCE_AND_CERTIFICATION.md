# Assurance, External Pentest & Certification Readiness Playbook (`v2027.35`)

> **Transparência:** Este guia prepara tecnicamente o **Panthera onca** para auditorias e testes independentes. Ele **não substitui** laudos emitidos por firmas acreditadas (PTES/TLPT, SOC 2 Type II, ISO/IEC 27001, CMMC C3PAO ou FedRAMP).

---

## 1. Go-Live de Infraestrutura Segura (Item 1)

| Componente | Artefato Pronto | Comando / Ação |
| :--- | :--- | :--- |
| **PostgreSQL 16 + Multi-Tenant RLS** | [docker-compose.enterprise.yml](../docker-compose.enterprise.yml), [rls_multi_tenant.sql](../infra/postgres/rls_multi_tenant.sql) | `cp .env.production.example .env && docker compose -f docker-compose.enterprise.yml up -d --build` |
| **Redis 7 (JWT `jti` + Rate Limit)** | `docker-compose.enterprise.yml` (`--requirepass`, `--appendonly yes`) | Automaticamente conectado via `REDIS_URL` |
| **TLS 1.3 + mTLS Opcional** | [nginx-mtls.conf](../infra/tls/nginx-mtls.conf), [generate-dev-certs.sh](../infra/tls/generate-dev-certs.sh) | Em prod use PKI corporativa/ACME; em lab `./infra/tls/generate-dev-certs.sh` + `--profile tls` |
| **Trigger Imutável de Auditoria** | `trg_audit_logs_immutable` em `rls_multi_tenant.sql` | Aplicado automaticamente no init do Postgres |

---

## 2. Ativação de Integrações & Feeds Reais (Item 2)

1. **Chaves BYOK de IA:** Configure via *Agentes → Runtime Universal de IA* (armazenamento cifrado Fernet com `PANTHERA_VAULT_KEY`). Fluxos `CUI/Restricted` permanecem travados em **`AI-LOCAL`** por política.
2. **Threat Intel Feeds (`STIX 2.1 / MISP / TAXII 2.1`):** Configure destino em rede permitida; todas as chamadas outbound passam por guarda **SSRF** e bloqueiam IPs privados/metadata (`169.254.169.254`, `fd00:ec2::254`, RFC 1918).
3. **Conectores SIEM / EDR / ITSM:** Substitua endpoints de demonstração pelas instâncias reais (ServiceNow, Jira SM, GLPI, Wazuh, OpenSearch, CrowdStrike, etc.) e valide webhooks com `ITSM_WEBHOOK_SECRET` (HMAC-SHA256).
4. **Monitoramento Regulatório:** Opcionalmente libere egress HTTPS apenas para os 9 domínios oficiais listados em `regulatory_watchlist_sources`, ou mantenha **air-gapped** utilizando a caixa `SRC-GLB-AIRGAP`.

---

## 3. Escopo de Pentest Externo & Certificações (Item 3)

### 3.1 Escopo Recomendado de Pentest (PTES / OWASP WSTG / API Top 10 / DORA TLPT)
- **Autenticação & Sessão:** Brute-force (`423 Locked`), JWT `jti` revocation, Passkeys/WebAuthn, escalação de privilégio e quebra de **SoD** (`SOD-01..06`).
- **Multi-Tenant / RLS:** Tentativas de acesso cross-tenant (BOLA/IDOR) em `/organizations/*`, `/readiness/*`, `/audit/*` e políticas PostgreSQL `FORCE ROW LEVEL SECURITY`.
- **Ingestão & Criptografia:** Upload CSV (`CWE-1236`), payloads XXE em XML regulatório, bypass de assinatura `Ed25519/ECDSA/RSA-PSS` em SBOM, payloads gigantes (`HTTP 413`).
- **IA & Guardrails:** Prompt injection direto/indireto, SSRF em publish TAXII/MISP, vazamento PII/CUI para provedor externo.
- **Break-the-Glass & Auditoria:** Uso indevido de emergência sem aprovação e tentativa de adulterar `audit_logs` (deve falhar no trigger + `verify-integrity`).

### 3.2 Trilha de Certificações (Checklists de Evidência)
Exporte o pacote atualizado em **`GET /api/v1/readiness/evidence-pack?format=html`** (ou `json`/`csv`) — ou diretamente na aba **Auditoria** do cockpit:

- **SOC 2 Type II (AICPA):** Trust Services Criteria (Security, Availability, Confidentiality) — requer período mínimo de observação operacional (3–12 meses) com auditor CPA.
- **ISO/IEC 27001:2022:** Statement of Applicability (SoA), controles Anexo A (`A.5.1`, `A.5.24`, `A.8.9`, `A.8.20`, `A.8.24`), auditoria interna + Stage 1/2 por organismo certificador.
- **CMMC 2.0 Level 2 (32 CFR Part 170):** Aplicável a `defense_aerospace` — `110` controles NIST SP 800-171 Rev. 2, SSP/POA&M e avaliação por **C3PAO** acreditado (+ HSM FIPS 140-3 em produção CUI).
- **EU DORA / NIS2 / BACEN CMN 4.893:** Exercícios periódicos TLPT, RTO/RPO comprovados, testes de failover e notificação dentro dos SLAs (`24h`/`72h`/3 dias úteis).

### 3.3 Validação Automatizada Local & CI
```bash
# Verificação de segurança, segredos, SRI SHA-384, CSP, i18n e frontend-ts
python3 scripts/security_assurance_check.py

# Testes de regressão backend
cd backend && .venv/bin/python -m pytest -q

# Build frontend-ts (executar em ambiente com Node.js 20+)
cd frontend-ts && npm ci && npx tsc --noEmit && npm run build
```

### 3.4 Rotação de Chaves & Exercícios
- `SECRET_KEY` & `ITSM_WEBHOOK_SECRET`: rotação trimestral (ou imediata em incidente).
- `PANTHERA_VAULT_KEY`: rotação anual com recriptografia controlada dos segredos BYOK.
- **DR / Backup Imutável:** teste trimestral de restauração com verificação SHA-256 registrada em `resilience_tests`.
