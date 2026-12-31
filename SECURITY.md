# Security Policy — Panthera onca

Thank you for helping keep **Panthera onca** and its users secure.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.x` (`v1.0.0` / `2027.2.0`) | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability (Private Disclosure)

**Please do NOT report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, please report suspected vulnerabilities privately using one of these channels:

1. **GitHub Security Advisories (preferred):** open a private draft advisory via the repository's **Security → Advisories → Report a vulnerability** tab.
2. **Email:** send a report to `security@panthera.example` *(replace with your maintainer security alias before publishing)* with:
   - Affected component/endpoint and version
   - Steps to reproduce or proof-of-concept
   - Potential impact and suggested remediation (if known)

### Response Targets

- **Acknowledgement:** within **48 hours**
- **Triage & initial assessment:** within **5 business days**
- **Fix / coordinated disclosure timeline:** typically **30–90 days** depending on severity and complexity

We follow **responsible / coordinated disclosure** and gladly credit researchers who report valid findings responsibly.

---

## Implemented Secure-by-Design Controls

| Domain | Control | Implementation |
| :--- | :--- | :--- |
| **Authentication & Sessions** | JWT with `iat`, `jti`, `iss` validation + Passkey FIDO2 flow + Brute-Force Lockout (`423 Locked` after 5 failures) | `backend/app/core/security.py`, `backend/app/api/v1/auth.py` |
| **Authorization & SoD** | Fail-closed RBAC in production (`ALLOW_DEMO_MODE=False`), 8 segregated security roles (`admin`, `ciso_grc`, `grc_auditor`, `blue_team_soc`, `red_team_offensive`, `security_architect`, `it_ops_peer`, `viewer`), and automated Segregation of Duties conflict detection (`SOD-01..06`) | `backend/app/core/rbac.py`, `backend/app/services/sod_service.py` |
| **Traceability & Integrity** | Automatic middleware logging of mutating API operations (`POST/PUT/PATCH/DELETE`) with actor, role, IP, status code, User-Agent, and SHA-256 hash chain verification (`/api/v1/audit/verify-integrity`) | `backend/app/main.py`, `backend/app/api/v1/audit.py` |
| **Webhook Security** | Constant-time (`hmac.compare_digest`) verification for `X-Panthera-Signature` (HMAC-SHA256) or `X-Webhook-Secret` on inbound ITSM webhooks | `backend/app/api/v1/itsm.py` |
| **Injection & Output Safety** | SQLAlchemy ORM parameterized queries, CSV formula injection neutralization (`CWE-1236`), URL scheme validation (`http`/`https` only), XSS escaping (`escapeHtml` / `escapeJsAttr`), and `textContent` toasts | `backend/app/core/validators.py`, `frontend/app.js` |
| **HTTP Hardening** | `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Strict-Transport-Security`, `Cache-Control: no-store` on `/api/`, optional per-IP rate limiting, and Nginx `Content-Security-Policy` | `backend/app/main.py`, `frontend/nginx.conf` |
| **AI Agent Guardrails** | Unicode NFKC normalization, zero-width RAG poisoning detection, PT-BR/EN prompt injection rules, secret leak, SQLi, command injection & SSRF metadata shields | `backend/app/services/ai_guardrails_service.py` |
| **PQC Readiness** | Tracking of NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), and FIPS 205 (`SLH-DSA`) transitions | `backend/app/services/pqc_scanner_service.py` |
| **Container & Persistence** | Non-root container user (`uid 1001`), required `SECRET_KEY` env var, persistent `/app/data` SQLite WAL volume, and healthcheck-gated startup | `docker-compose.yml`, `backend/Dockerfile` |

## Production Deployment Checklist

1. Set a cryptographically random `SECRET_KEY` (minimum 32 bytes / 64 hex chars).
2. Set `ENVIRONMENT=production`, `DEBUG=False`, and `ALLOW_DEMO_MODE=False`.
3. Configure `ITSM_WEBHOOK_SECRET` before exposing `/api/v1/itsm/webhook`.
4. Enable `RATE_LIMIT_ENABLED=True` and terminate TLS 1.3 (preferably hybrid `X25519MLKEM768`) at the ingress proxy.
5. Change all seeded development passwords immediately and enforce hardware FIDO2 Passkeys.
6. Replace SQLite with managed PostgreSQL when scaling horizontally across multiple backend replicas.
