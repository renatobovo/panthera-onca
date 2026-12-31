# Changelog

All notable changes to **Panthera onca** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-31

### Added
- **Unified CSMA Control Plane & Cockpit** covering all 9 strategic criteria:
  - Zero Trust, CSMA (Identity Fabric / CAEP, OCSF v1.2, OPA/Rego), SASE & SSE (`SD-WAN`, `FWaaS`, `SWG`, `CASB`, `ZTNA`), DevSecOps & Shift-Left (`SAST`, `SCA/SBOM`, `Container`, `IaC`, `Secrets`), CTEM (5-stage cycle, CISA KEV/EPSS, MITRE ATT&CK v20), XDR auto-correlation, ITDR (human, API keys, service accounts, bots, AI agents), Governance Frameworks (`NIST CSF 2.0`, `ISO/IEC 27001:2022`, `NIS2/DORA`, `LGPD`), and Culture & Resilience (phishing awareness, immutable backups, DR drills).
- **Universal Ingestion Hub (`/api/v1/ingest`)** supporting JSON/Batch, OASIS **SARIF 2.1.0**, **CycloneDX SBOM**, **STIX 2.1**, **XDR**, **ITDR**, **SASE**, **CTEM**, **Awareness**, **Resilience**, and bulk **CSV upload**.
- **IAM, Segregation of Duties (SoD) & Traceability:**
  - 8 segregated roles (`admin`, `ciso_grc`, `grc_auditor`, `blue_team_soc`, `red_team_offensive`, `security_architect`, `it_ops_peer`, `viewer`) + SoD conflict matrix (`SOD-01..06`).
  - Brute-force lockout (`423 Locked` after 5 failed attempts) and admin unlock.
  - Tamper-evident **SHA-256 hash-chained audit trail** (`/api/v1/audit/verify-integrity`).
- **ITSM Integration & Stakeholder Dispatch:**
  - Bidirectional integration model for ServiceNow, Jira Service Management, GLPI, Zendesk, Freshservice, and ManageEngine with HMAC-SHA256 webhook verification.
  - Multilingual stakeholder dispatch templates (`pt-BR`, `en-US`, `es-ES`) across Email, Slack, Teams, PagerDuty, and Webhook channels.
- **Role-Based Executive Dashboards, Multi-Language & Time-Zone:**
  - 6 persona lenses, 3 dynamic Chart.js visualizations, full `pt-BR`/`en-US`/`es-ES` navigation & header translation, and global `Intl.DateTimeFormat` timezone selector.
- **Open-Source Governance & Automation:**
  - MIT `LICENSE`, `THIRD_PARTY_NOTICES.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `pyproject.toml`, GitHub Actions CI, and Issue/PR templates.

### Security
- Enforced fail-closed JWT authentication when `ALLOW_DEMO_MODE=False` (default in production).
- Added HMAC-SHA256 / constant-time secret verification on inbound ITSM webhooks.
- Neutralized CSV formula injection (`CWE-1236`) on GRC and Audit exports.
- Added HTTP/HTTPS URL scheme validation, XSS output escaping helpers, `HSTS`, `Cache-Control: no-store`, and Nginx `Content-Security-Policy`.
- Isolated `pytest` suite (`51 tests`) against temporary SQLite databases.
