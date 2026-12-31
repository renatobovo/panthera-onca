# Panthera onca — Open Edition (MIT) vs Commercial Enterprise Edition

**Panthera onca** follows a transparent **Open Core** strategy: the complete, usable cybersecurity operating platform stays **open-source under the MIT License** so **corporations, government agencies, nonprofits/NGOs, universities, and K-12 schools** can adopt it freely with zero vendor lock-in.

For organizations requiring **massive telemetry scale (Tier 2/3)**, strict **multi-tenant isolation**, **external HSM/KMS**, **managed hyperscaler provisioning**, and **24×7 SLAs**, the **Commercial Enterprise Edition** extends the exact same architecture cleanly.

---

## Edition Comparison

| Capability | Open Edition (MIT) | Commercial Enterprise Edition |
| :--- | :--- | :--- |
| **License & Cost** | MIT License · Free & Self-Hosted | Commercial Subscription · SLA Contract |
| **Target Adopters** | SMBs, Gov Pilots, NGOs, Universities, Schools | Banks, Industry/OT, Telecom, Large Corps, MSSPs |
| **9 Core Security Criteria** (ZT, CSMA, SASE, DevSecOps, CTEM, XDR, ITDR, GRC/LGPD, Resilience) | Included | Included + Custom Regulatory Packs |
| **22 Autonomous Agents & Operators** (`8` Sec · `6` ITSM · `4` Dev Auto-Fix · `4` Cloud/Infra Ops) | Included | Included + Custom Playbooks & Orchestration SLAs |
| **Architecture & Threat Modeling Lab** (STRIDE + Privacy by Design + IaC) | Included | Included + Architect Review & Advisory |
| **Spatial Operations Room (Hybrid XR)** (MediaPipe 21-Landmarks) | Included | Included + Enterprise Wall / WebXR Setup |
| **Panthera Academy LMS** (10 Courses + PDF Certs) | Included | Included + Custom Role-Based Tracks |
| **33 Exportable Reports** (CSV/JSON/MD/HTML-PDF) | Included | Included + Scheduled Executive Briefings |
| **Database & Throughput** | SQLite WAL (~100 EPS, composite indexes) | PostgreSQL + TimescaleDB + Redis + Kafka (50,000+ EPS) |
| **Multi-Company / Multi-Tenant** | Logical Portfolio (`6+` seeded entities, 11 sectors) | Strict PostgreSQL Row-Level Security (RLS) per `org_code` |
| **Identity, Secrets & Backups** | Local JWT/Passkey, Fernet Vault, Break-the-Glass | Enterprise SSO/SCIM, HSM/KMS, External S3 WORM |
| **Cloud Provisioning** | Terraform/IaC Guardrails & Discovery (14 profiles) | Managed Multi-Hyperscaler Provisioning (AWS, Azure, GCP, OCI, IBM, Alibaba) |
| **Support & SLA** | Community (GitHub Issues & Trilingual Docs) | 24×7 Support, 99.9% SLA, Dedicated CSM & SOC Options |

---

## Deploying the Enterprise Tier 2 Stack (PostgreSQL + Redis)

```bash
cp .env.example .env
# Set strong SECRET_KEY, POSTGRES_PASSWORD, ITSM_WEBHOOK_SECRET
docker compose -f docker-compose.enterprise.yml up -d --build
```

For enterprise licensing, pilots, or managed deployment inquiries, see [SECURITY.md](SECURITY.md) or open a discussion on [GitHub](https://github.com/renatobovo/panthera-onca).
