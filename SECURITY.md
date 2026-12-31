# Security Policy — Panthera onca (`v2027.32`)

Thank you for helping keep **Panthera onca** and its users secure.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.x` / `2027.x` (`v2027.32`) | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability (Private Disclosure)

**Please do NOT report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

1. **GitHub Security Advisories (preferred):** open a private draft advisory via **Security → Advisories → Report a vulnerability**.
2. **Email:** `security@panthera.example` *(replace with your maintainer alias before public release)*.

- **Acknowledgement:** within **48 hours**
- **Triage & assessment:** within **5 business days**
- **Fix / coordinated disclosure:** typically **30–90 days** depending on severity

---

## Implemented Secure-by-Design Controls

| Domain | Control | Implementation |
| :--- | :--- | :--- |
| **Authentication & Sessions** | JWT (`iat`, `jti`, `iss`), `jti` revocation denylist on logout (**Redis** or bounded memory), Passkey FIDO2 flow, brute-force lockout (`423 Locked`) | [security.py](backend/app/core/security.py), [redis_store.py](backend/app/core/redis_store.py) |
| **Authorization & SoD** | Fail-closed RBAC in production (`ALLOW_DEMO_MODE=False`), 8 segregated roles, automated SoD conflict matrix (`SOD-01..06`, `0` conflicts) | [rbac.py](backend/app/core/rbac.py), [sod_service.py](backend/app/services/sod_service.py) |
| **Traceability & Integrity** | Automatic middleware audit of mutating API calls + **SHA-256 hash chain** (thread-lock + `hmac.compare_digest`) + PostgreSQL append-only trigger | [main.py](backend/app/main.py), [sod_service.py](backend/app/services/sod_service.py), [rls_multi_tenant.sql](infra/postgres/rls_multi_tenant.sql) |
| **Data Classification & ABAC** | `Public` / `Internal` / `CUI` / `Restricted` labeling with auto-elevation and `REDACTED` masking in ingestion history | [classification.py](backend/app/core/classification.py) |
| **Supply Chain Verification** | Cryptographic SBOM/artifact verification (`Ed25519`, `ECDSA/Cosign`, `RSA-PSS`, `HMAC-SHA256`); invalid signatures **force `Blocked` CI/CD gate** | [artifact_signature_service.py](backend/app/services/artifact_signature_service.py) |
| **Air-Gapped Frontend** | Self-hosted Tailwind/Lucide/Chart.js in `frontend/vendor/` with **SRI SHA-384**, strict CSP `'self'`, opt-in-only external MediaPipe | [MANIFEST.json](frontend/vendor/MANIFEST.json), [index.html](frontend/index.html), [spatial_webcam.js](frontend/spatial_webcam.js) |
| **AI Runtime Safety** | Provider-agnostic BYOK keys encrypted via Fernet (masked previews only), `CUI/Restricted` ceiling gate forcing `AI-LOCAL`, PII/secret redaction, prompt injection/SSRF/tampering guardrails (PT/EN/ES) | [ai_provider_service.py](backend/app/services/ai_provider_service.py), [ai_guardrails_service.py](backend/app/services/ai_guardrails_service.py) |
| **SSRF / XXE / CSV / Path Safety** | Cloud metadata & RFC1918 SSRF guard (`allow_private=False`), XXE rejection (`DOCTYPE`/`ENTITY`), whitespace-safe CSV neutralization (`CWE-1236`), vault path traversal protection, `HTTP 413` payload guard | [validators.py](backend/app/core/validators.py), [regulatory_monitor_service.py](backend/app/services/regulatory_monitor_service.py), [vault.py](backend/app/core/vault.py) |
| **Immutable Vault & Break-the-Glass** | SQLite `WAL` + `synchronous=FULL` + `secure_delete=ON` + `0o600`, read-only (`0o444`) **Fernet AES + HMAC-SHA256** backups with `hmac.compare_digest` verification, audited Break-the-Glass & Panic Lockdown | [vault.py](backend/app/core/vault.py), [database.py](backend/app/core/database.py) |
| **Multi-Tenant Database Isolation** | Idempotent PostgreSQL 16+ `FORCE ROW LEVEL SECURITY` migration per `org_code` | [rls_multi_tenant.sql](infra/postgres/rls_multi_tenant.sql) |

## Production Deployment Checklist

1. Set strong random `SECRET_KEY` (≥ 32 chars) and dedicated `PANTHERA_VAULT_KEY`.
2. Set `ENVIRONMENT=production`, `DEBUG=False`, and `ALLOW_DEMO_MODE=False`.
3. Set `ITSM_WEBHOOK_SECRET` before exposing `/api/v1/itsm/webhook`.
4. Set `REDIS_URL` for multi-worker distributed rate limiting & JWT `jti` revocation.
5. Migrate to **PostgreSQL 16+** and execute `infra/postgres/rls_multi_tenant.sql`.
6. Terminate TLS 1.3 (preferably hybrid `X25519MLKEM768`) at the ingress proxy and rotate seeded dev passwords.
7. For classified defense/aerospace programs, pair with external **FIPS 140-3 HSM**, **CAC/PIV**, and accredited **C3PAO / FAA / ANAC / EASA** assessment.
