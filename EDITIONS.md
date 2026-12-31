# Panthera onca — Open Edition (MIT) vs Commercial Enterprise Edition (`v2027.32`)

**Panthera onca** adota uma estratégia transparente de **Open Core**: toda a plataforma operacional permanece **open-source sob licença MIT** para **corporações, órgãos públicos, ONGs, universidades e escolas** adotarem sem lock-in.

Para organizações que exigem **alta escala de telemetria (Tier 2/3)**, **isolamento multi-tenant no banco (PostgreSQL RLS)**, **Redis distribuído**, **HSM/KMS externo**, **provisionamento multi-hyperscaler gerenciado** e **SLA 24×7**, a **Commercial Enterprise Edition** estende exatamente a mesma arquitetura.

---

## Comparativo de Edições

| Capacidade | Open Edition (MIT) | Commercial Enterprise Edition |
| :--- | :--- | :--- |
| **Licença & Custo** | MIT License · Gratuito & Self-Hosted | Subscrição Comercial · Contrato SLA |
| **Público-Alvo** | PMEs, Pilotos Gov, ONGs, Universidades, Escolas | Bancos, Saúde, Indústria/OT, Telecom, Defesa/Aeroespacial, MSSPs |
| **21 Views & 5 Pilares** (incl. Ciclo Guiado, Regulação Global & Threat Intel) | Incluso | Incluso + Customizações Regulatórias |
| **26 Agentes & Runtime Universal de IA** (`12` Seg · `6` ITSM · `4` Dev · `4` Ops · `8` provedores IA) | Incluso | Incluso + Playbooks & SLAs Gerenciados |
| **3 Níveis Segregados & 23 Baselines Globais** (`BR/US/EU/UK/APAC/GLOBAL` + 10 fontes) | Incluso | Incluso + Feeds Oficiais Gerenciados |
| **Frontend 100% Air-Gapped (SRI SHA-384)** + SBOM Assinado (`Ed25519`/`Cosign`/`RSA`) | Incluso | Incluso + Espelho Offline Assinado |
| **Threat Intel Hub (`STIX 2.1` / `MISP` / `TAXII 2.1` / `TLP 2.0`)** | Incluso | Incluso + Federação Multi-Tenant |
| **Lab de Arquitetura** (STRIDE + Privacy by Design + 6 Blueprints) | Incluso | Incluso + Revisão por Arquiteto |
| **Sala Espacial XR** & **Panthera Academy LMS** (10 cursos + PDF) | Incluso | Incluso + Trilhas Customizadas |
| **33 Relatórios Exportáveis** (`CSV CWE-1236`, `JSON`, `MD`, `HTML/PDF`) | Incluso | Incluso + Briefings Executivos Agendados |
| **Banco, Estado & Escala** | SQLite WAL (~100 EPS) + memória single-worker | PostgreSQL 16 + Redis 7 + Kafka/ClickHouse (50.000+ EPS) |
| **Isolamento Multi-Tenant** | Portfólio lógico (`6` entidades, `12` setores) | PostgreSQL **`FORCE ROW LEVEL SECURITY`** ([rls_multi_tenant.sql](infra/postgres/rls_multi_tenant.sql)) |
| **Identidade, Chaves & Backups** | JWT/Passkey, Cofre Fernet, Break-the-Glass | SSO/SCIM corporativo, HSM/KMS FIPS 140-3, WORM externo |
| **Suporte & SLA** | Comunidade (GitHub Issues & Docs Trilíngues) | Suporte 24×7, SLA 99,9%, CSM & SOC Opcional |

---

## Deploy Enterprise Tier 2 (PostgreSQL 16 + Redis 7)

```bash
cp .env.example .env
# Defina ENVIRONMENT=production, ALLOW_DEMO_MODE=False, SECRET_KEY,
# PANTHERA_VAULT_KEY, POSTGRES_PASSWORD, ITSM_WEBHOOK_SECRET e REDIS_URL
docker compose -f docker-compose.enterprise.yml up -d --build
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f infra/postgres/rls_multi_tenant.sql
```

Consulte também [SPECIFICATION.md](SPECIFICATION.md) e [SECURITY.md](SECURITY.md).
