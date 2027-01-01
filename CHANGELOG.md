# Changelog

All notable changes to **Panthera onca** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2027.58] - 2027-01-01

### Added
- **Live Operational Process Flows across all 23 Separated Mesh Capabilities (`#active-mesh-flow-bar` & `#view-mesh`):**
  - [mesh_flows_service.py](backend/app/services/mesh_flows_service.py) + [mesh_flows.py](backend/app/api/v1/mesh_flows.py) (router **#42** in [router.py](backend/app/api/v1/router.py)):
    - `GET /api/v1/mesh-flows/` & `GET /api/v1/mesh-flows/{tab_id}`: computes real-time operational health (`healthy` / `attention`) from live SQLite row counts for every single one of the **23** separated capabilities, keeping each module strictly isolated while exposing its **4-stage Mesh flow**, **CSMA layer**, **owner role**, **upstream/downstream links**, and **operational verification checklist**.
  - Added collapsible **`#active-mesh-flow-bar`** ribbon above `<main>` (updates dynamically in `switchTab()` for all 23 views) and the **23-capability Matrix** inside `#view-mesh`.
  - Verified **`0` JS console errors** (confirming `pattern="[\w.\-]+"` fixed Chromium `/v` regex warning), **`0` CSP violations**, **`0` `4xx`/`5xx`**, **`0` external origins**, **`23/23 Operacionais`**, and clean **`EN-US`** counter translations (`1 credentials`, `2 records`).
  - **Tests:** [test_mesh_flows_v2027_58.py](backend/tests/test_mesh_flows_v2027_58.py) (**`142/142` pytest passing**, **`305` API endpoints**, **`42` routers**, **`1,055` unique i18n keys**, `0` duplicates).

## [2027.57] - 2027-01-01

### Added
- **Production Operations Hub: Encrypted Credential Vault, Real HTTP Adapters & Go-Live Readiness (`#view-connectors`):**
  - [prod_ops.py](backend/app/models/prod_ops.py) (`IntegrationCredential`, `LiveDeliveryLog`) + [live_integration_engine.py](backend/app/services/live_integration_engine.py) + [prod_ops.py](backend/app/api/v1/prod_ops.py) (router **#41** in [router.py](backend/app/api/v1/router.py)):
    - **Fernet AES-128-CBC + HMAC-SHA256 Encrypted Credential Vault** (PBKDF2-120k): supports `bearer`, `api_key`, `basic`, `oauth2_client_credentials` (live token exchange), and `webhook_hmac`, with **zero plaintext leakage**, masked preview (`••••7-ok`), SHA-256 fingerprint, connector binding, rotation tracking, and secret-wiping revocation.
    - **Real Outbound Adapters (`httpx` + SSRF Guard)**:
      - Live REST/OAuth2 Connector Probe (`POST /api/v1/prod-ops/probe-connector`)
      - **Webhook Dispatcher (`POST /api/v1/prod-ops/webhook/send`)**: Slack, Microsoft Teams, PagerDuty Events v2, Discord, and Generic HMAC-SHA256 (`X-Panthera-Signature-256`), with `dry_run` + copyable `curl` command.
      - **Real ITSM Sync (`POST /api/v1/prod-ops/itsm/sync-ticket`)**: authentic Jira Cloud/Server REST v3 (`/rest/api/3/issue`) and ServiceNow Table API (`/api/now/table/incident`) payloads.
      - **External Feed Pull (`POST /api/v1/prod-ops/feeds/pull`)**: SSRF-safe live HTTP fetch for CISA KEV JSON, STIX/TAXII 2.1, and OCSF streams.
    - **Go-Live Readiness Checklist (`GET /api/v1/prod-ops/readiness`)** + **Persistent Delivery Receipts (`GET /api/v1/prod-ops/deliveries`)**.
  - Added [test_prod_ops_v2027_57.py](backend/tests/test_prod_ops_v2027_57.py) (**`140/140` pytest passing**, **`303` API endpoints**, **`41` routers**, **`1,052` unique i18n keys**, `0` duplicates).

## [2027.56] - 2027-01-01

### Fixed & Hardened (Full-Platform Audit)
- **Vault Dry-Run Restore Proof (`RTO`):** Added `restore_dry_run_encrypted_snapshot()` in [vault.py](backend/app/core/vault.py) + `POST /api/v1/vault/backups/{backup_id}/restore-dry-run` in [security_vault.py](backend/app/api/v1/security_vault.py) + **`Testar Restauração (RTO)`** button in `#view-resilience` (decrypts Fernet snapshot to isolated temp SQLite DB, runs `PRAGMA integrity_check`, measures real `rto_ms`, reports table & row counts, logs chained SHA-256 audit).
- **Real CISA KEV / EPSS DB Recalculation:** Replaced static canned response in [cisa_epss_service.py](backend/app/services/cisa_epss_service.py) / [offensive.py](backend/app/api/v1/offensive.py) with `recalculate_and_sync_kev_epss(db)` updating `remediation_sla_deadline` across all `ExposureVulnerability` rows idempotently.
- **Offensive Scan `scan_id` Collision Fix & Honest Telemetry:** Fixed `UNIQUE constraint` collision on back-to-back scans in [offensive_tools_service.py](backend/app/services/offensive_tools_service.py) (UUID suffix, consistent `findings_count`, explicit `execution_mode: "control_plane_simulation"`).
- **Honest SSRF-Safe Connector Probe:** Replaced fake `random.uniform` / `TLS 1.3` probe in [connectors.py](backend/app/api/v1/connectors.py) with real SSRF-safe TCP reachability checks (`control_plane_only`, `ssrf_blocked`, `live_tcp_probe`, `unreachable_or_airgapped`).
- **Eliminated Silent UI Failures:** Added `showApiError()` across **27** mutation handlers in [app.js](frontend/app.js), fixed stale `18 agentes` label → `27 agentes`, cleaned orphaned lines in `triggerGlobalSync()`, and removed lingering `Open vs Enterprise` text from [i18n.js](frontend/i18n.js) (`1,044` unique keys, `0` duplicates).
- **Tests & Audit Verification:** Added [test_platform_audit_fixes_v2027_56.py](backend/tests/test_platform_audit_fixes_v2027_56.py) and updated [test_dashboard_and_connectors.py](backend/tests/test_dashboard_and_connectors.py); verified **`136/136` pytest**, **`33 × 3 = 99` report exports (`200 OK`)**, **`125` static GET endpoints (`200 OK`)**, **`293` API endpoints**, and **`22/22` live UI views** with `0` JS/CSP/4xx-5xx/external errors.

## [2027.55] - 2027-01-01

### Added
- **Identity Fabric, OpenID CAEP/SSF 4-Stage Closed Loop, ITDR 4-Vector Matrix & Connector Hub in `#view-csma`:**
  - [identity_fabric_itdr_service.py](backend/app/services/identity_fabric_itdr_service.py) + [identity_itdr.py](backend/app/api/v1/identity_itdr.py) (router #40 in [router.py](backend/app/api/v1/router.py)):
    - **4-Stage OpenID CAEP/SSF Closed Loop & Live Simulator (`POST /api/v1/identity-itdr/caep/simulate-loop`)**: Stage 1 Signal Emission (`EDR`, `SIEM`, `HR`, `PAM`, `IdP`, `MCP`) → Stage 2 Identity Fabric / SSF Hub (RFC 8417 SET descriptor + SHA-256 control-plane receipt) → Stage 3 Policy Decision (`keep` / `step_up_mfa` / `revoke_session` / `rotate_key` / `quarantine_agent`) → Stage 4 Enforcement (updates `IdentityFabricNode`, revokes matching active `UserSessionRecord` rows, writes `AuditLog`).
    - **ITDR 4-Vector Matrix & Comparison Table**: covers **Human Identities (AiTM / MFA fatigue)**, **API Keys & NHIs (45:1 market benchmark vs live ratio / zombie identities)**, **Bots & Malicious Automation (credential stuffing / TLS anomaly)**, and **AI Agents & MCP (indirect prompt injection / Confused Deputy)**.
    - **NHI Governance (`NHI-01..NHI-04`)** & **SIEM / SOAR / OCSF / CAEP Integration Architecture Flow**.
    - **12 Leading ITDR & Identity Fabric Connectors Catalog** (`Okta ITP`, `Microsoft Entra ID`, `Microsoft Defender for Identity`, `CrowdStrike Falcon Identity`, `Silverfort`, `CyberArk PAM/ITDR`, `SentinelOne Singularity Identity`, `PingOne Protect`, `Teleport ZTNA`, `Astrix Security`, `Veza`, `Cloudflare Bot Mgmt`) with vector filters and idempotent 1-click registration into `security_connectors` (`POST /api/v1/identity-itdr/connectors/{tool_key}/connect`).
  - Added `17` PT/EN/ES dictionary entries (**`1,043` unique i18n keys**, `0` duplicates).
  - **Tests:** [test_identity_fabric_itdr_v2027_55.py](backend/tests/test_identity_fabric_itdr_v2027_55.py) (**`132/132` tests passing**, `292` API endpoints, `40` routers).

## [2027.54] - 2027-01-01

### Added
- **Policy-as-Code Enforcement Hub (`4` Core Use Cases + Live Deterministic Evaluator in `#view-sase`):**
  - [policy_use_cases_service.py](backend/app/services/policy_use_cases_service.py) + [policy_hub.py](backend/app/api/v1/policy_hub.py) (router #39):
    - **Kubernetes (`OPA Gatekeeper`)**: blocks privileged pods, enforces required labels (`app`, `owner`, `data-classification`), and restricts image registries.
    - **Infrastructure as Code (`Conftest / CI Gates`)**: validates Terraform/OpenTofu plan JSON before `apply` (public buckets, missing KMS, `0.0.0.0/0` SSH/RDP).
    - **Microsserviços e APIs (`Envoy / Sidecar / SDK`)**: centralized ABAC/RBAC evaluation (tenant isolation, clearance, method control).
    - **Agentes de IA e Ferramentas (`Interceptação de Tool Calls`)**: dynamic runtime guard enforcing `CUI`/`Restricted` air-gap boundary, blocking sensitive tools, and routing Tier-0 actions to **Dual-Control 4-Eyes**.
  - Includes Rego policy templates, bad/good sample payloads, real `ALLOW`/`DENY`/`REQUIRE_4EYES` verdicts, remediation guidance, and SHA-256 decision receipts.
- **Interactive Platform Operations Documentation Portal (`#tab-docs` / `#view-docs`):**
  - Added dedicated **`Documentação`** link in the sidebar covering **19** operational modules with clear summaries, step-by-step workflows, clickable recommended agent triggers, direct **`Abrir Módulo →`** links, category filters, live search, and downloadable **`Manual Completo (.md)`** (`GET /api/v1/policy-hub/docs/manual.md`).
- **Tests:** [test_policy_hub_v2027_54.py](backend/tests/test_policy_hub_v2027_54.py) (`2/2` passing).

## [2027.53] - 2027-01-01

### Added
- **Hybrid OCSF Data Plane (`Hot Real-Time` + `Federated Zero-Copy`) in `#view-ingest`:**
  - [hybrid_ocsf_service.py](backend/app/services/hybrid_ocsf_service.py) + [hybrid_ocsf.py](backend/app/api/v1/hybrid_ocsf.py) (mounted as router #38 in [router.py](backend/app/api/v1/router.py)):
    - **Architecture Comparison Matrix:** *Ingestão Centralizada (SIEM)* vs *Federated OCSF (Zero-Copy)* vs *Abordagem Híbrida Panthera onca*.
    - **`5` Federated Zero-Copy Origins:** AWS S3/Athena, Azure ADLS/Sentinel KQL, GCP BigQuery, Snowflake SaaS, and On-Prem Apache Iceberg (`AIR-GAP`, `2,095 GB/day` total).
    - **Hybrid OCSF Routing Policy** (`RT-HOT-01/02` vs `RT-FED-01/02`) + **Unified Query Runner** executing live SQL on `ocsf_security_events` alongside pushdown SQL/KQL plans for each federated origin.
    - **Interactive FinOps Cost Simulator** (`GB/dia` × `% Hot Crítico`, clearly labeled as illustrative benchmark).
  - Added [test_hybrid_ocsf_v2027_53.py](backend/tests/test_hybrid_ocsf_v2027_53.py) (`126` tests across `40` files, `285` API endpoints, `38` routers, `1,019` unique i18n keys).

## [2027.52] - 2027-01-01

### Fixed
- **Broken Navigation Link, Exact-Item Deep Linking & Rigorous i18n Audit:**
  - Fixed invalid backend route `"tab": "devsecops"` → **`"tab": "sase"`** in [readiness_service.py](backend/app/services/readiness_service.py).
  - Added universal **`navigateToProducedItem()`** + `.is-deep-link-target` pulse animation ([app.js](frontend/app.js), [styles.css](frontend/styles.css)) across **Global Search**, **Notification Drawer** (exact `INC-*`, `APR-*`, `CVE-*`, `PT-*`, `REG-*` ID matching + Asset Dossier scroll/focus), **Spatial Pre-Risk & Active Frame**, and **Ticket Resolution Modal**.
  - Verified **`159/159` HTML handlers**, **`95/95` dynamic JS handlers**, and **`0` invalid backend tab targets**.
  - Updated stale Executive Presentation slide copy (`18/8` → **`27/13` agents**).
  - Added **`41` missing PT/EN/ES phrases** + **`17` dynamic regex rules** (**`1,014` unique keys**, `0` duplicates) and converted `#notif-drawer-summary` left counter to a single clean text node for spotless `PT ↔ EN ↔ ES` switching.

## [2027.51] - 2027-01-01

### Added
- **Self-Hosted Air-Gapped MediaPipe 21-Point HandLandmarker (`frontend/vendor/mediapipe/`):**
  - Bundled official Google **MediaPipe Tasks Vision `@0.10.14`** (Apache 2.0): `vision_bundle.mjs`, `wasm/vision_wasm_internal.{js,wasm}`, `wasm/vision_wasm_nosimd_internal.{js,wasm}`, and `hand_landmarker.task` (`7.5 MB` float16 model) for **100% offline anatomical hand-only tracking** (completely ignores face, head, torso, and room background — zero external CDN calls!).
  - Updated [MANIFEST.json](frontend/vendor/MANIFEST.json) (`mediapipe_bundled: true`) and [spatial_webcam.js](frontend/spatial_webcam.js) with GPU→CPU WASM delegate fallback, glowing 21-point skeleton over pure obsidian (`opacity: 0` in `Só Mãos: ON`), hand-count meter bar, and real-time FPS readout.

## [2027.50] - 2027-01-01

### Added
- **Spatial Room Hands-Only Background Filter (`Só Mãos: ON` / `↻ Fundo`):** added a zero-CDN, real-time **adaptive background subtraction + YCbCr skin chrominance** filter in [spatial_webcam.js](frontend/spatial_webcam.js) / [index.html](frontend/index.html) / [i18n.js](frontend/i18n.js). Masks the room background for privacy (`opacity: 0.06`), renders only glowing cyan/amber silhouettes of active hands, stabilizes the Air Cursor with `normCount` scaling, and includes a one-click background recalibration button.

## [2027.49] - 2027-01-01

### Added
- **Spatial Room Fullscreen Mode (`#sp-fullscreen-btn`):** added **`⛶ Tela Cheia` / `🗗 Sair Tela Cheia`** button in **Sala Espacial (XR)** ([index.html](frontend/index.html), [styles.css](frontend/styles.css), [spatial_webcam.js](frontend/spatial_webcam.js), [i18n.js](frontend/i18n.js)) supporting native Fullscreen API + seamless CSS viewport fallback (ideal for embedded webviews) with `ESC` exit and auto card reflow.

## [2027.48] - 2027-01-01

### Fixed
- **Spatial Room Webcam & Air-Gapped Tracking ([spatial_webcam.js](frontend/spatial_webcam.js), [index.html](frontend/index.html), [main.py](backend/app/main.py)):**
  - Eliminated the `HTTP 404` on `/vendor/mediapipe/vision_bundle.mjs` by checking `./vendor/MANIFEST.json` before attempting dynamic import (air-gapped clean boot with zero failed requests).
  - Added `worker-src 'self' blob:;` to backend CSP headers (matching `nginx-mtls.conf`), `autoplay` attribute + relaxed `getUserMedia` constraint fallback, camera device selector (`#sp-cam-device-select`), live reconnect (`↻ Reconectar`), live motion-level meter (`#sp-cam-motion-bar`), and FPS telemetry badge (`#sp-cam-fps`).
  - Upgraded the zero-CDN **Óptico Local** tracker with improved sensitivity (`d > 34`), **real Dwell-to-Select (`1.1s`)** over spatial items, and honest dynamic gesture legend matching the active engine (`Óptico Local` vs `MediaPipe 21-Pontos` vs `Simulador`).

## [2027.47] - 2027-01-01

### Fixed
- Restored the floating **Copilot IA** chat button (`.copilot-fab` / `#copilot-fab`) on desktop viewports (`>= 1024px`) in [styles.css](frontend/styles.css) (removed the `display: none` media query added in `v2027.43`) and bumped `styles.css?v=2027.47` in [index.html](frontend/index.html).

## [2027.46] - 2027-01-01

### Changed
- **Streamlined & Optimized Architecture Lab (`#view-archlab`):**
  - Removed the *Platform Editions: Open Edition (MIT) vs Commercial Enterprise* comparison section from `#view-archlab` (keeping `/api/v1/arch-lab/editions` backend endpoint intact for API compatibility).
  - Added prioritized hardening roadmap (`remediation_roadmap`: `P0`/`P1`/`P2`, score uplift `+%`, STRIDE threat mapping) in [arch_lab.py](backend/app/api/v1/arch_lab.py) + **one-click `+ Ativar`** per control and **`⚡ Aplicar Recomendados` / `⚡ Aplicar Todos & Recalcular`** live recalculation.
  - Added **`OCI`** and **`Kubernetes/On-Prem PSA`** IaC guardrail snippets alongside AWS/Azure/GCP, plus **`Copiar IaC`** button and direct **`🤖`** operator execution chips (`runRecommendedAgent`).
  - Updated [test_arch_lab.py](backend/tests/test_arch_lab.py).

## [2027.45] - 2027-01-01

### Added
- **Expanded Industry-Aligned Quick Blueprints Library (`26` Blueprints covering 100% of UN ISIC Rev. 4 A–U):**
  - [arch_lab.py](backend/app/api/v1/arch_lab.py): expanded `BLUEPRINTS` from `6` → **`26`** templates aligned with **ISIC Rev. 4 (A–U)**, high-tech Section C divisions (`C-21` Pharma, `C-26` Semiconductors, `C-29` Automotive, `C-30` Aerospace/Defense), GICS sectors, and real compliance frameworks (`BACEN 4.893`, `CMMC 2.0`, `NERC CIP`, `IEC 62443`, `ISO/SAE 21434`, `SEMI E187`, `FDA 21 CFR 11`, `OWASP LLM Top 10`, `FERPA`, `eduGAIN`, `ETSI EN 303 645`, `UN Cybersecurity`).
  - Added query filtering (`?industry_group=`, `?isic_code=`, `?q=`) and category counts on `GET /api/v1/arch-lab/blueprints`.
  - Upgraded `#archlab-blueprints-bar` in [index.html](frontend/index.html) / [app.js](frontend/app.js) with **6 category filter pills**, live search box, ISIC badges, framework pills, and responsive card grid.
  - Updated `EDITIONS_MATRIX` stale counts (`19 → 22` views, `22 → 27` agents) and [test_arch_lab.py](backend/tests/test_arch_lab.py).

## [2027.44] - 2027-01-01

### Added
- **Enterprise IAM Lifecycle, Granular RBAC & Profile Architecture:**
  - **Granular RBAC + Allow/Deny Overrides:** `UserPermissionOverride` model ([iam_lifecycle.py](backend/app/models/iam_lifecycle.py)) + `resolve_effective_permissions()` (explicit `deny` always wins over `allow` and base RBAC role).
  - **Centralized Provisioning (SSO OIDC/SAML + SCIM 2.0):** `SSOIdentityProvider` configs (`IDP-OKTA-OIDC`, `IDP-ENTRA-SAML`), RFC 7643/7644 SCIM 2.0 endpoints (`/api/v1/iam/scim/v2/ServiceProviderConfig`, `/Users` `GET`/`POST`/`PATCH`), and orphan-account (`>90d`) monitoring.
  - **Account Lifecycle Security:** `must_change_password` first-access flag + `POST /api/v1/auth/change-password`, reversible `active`/`suspended`/`locked`/`deprovisioned` transitions with automatic session revocation, and SHA-256 hash-chained audit logs.
  - **Stateless Profile Cache, Externalized Sessions & CDN Avatars:** [profile_cache_service.py](backend/app/services/profile_cache_service.py) reusing `distributed_store` (Redis when configured, honest memory fallback) with TTL `300s`, O(1) versioned invalidation, hit/miss/fallback metrics, and direct-to-object-storage presigned avatar flow (`POST /api/v1/iam/profiles/{id}/avatar/presign` + `/commit`, metadata & CDN URL only).
  - **Async Worker Queue & Segment Analytics:** persistent `ProfileAsyncJob` queue (`scim_directory_sync`, `security_email`, `permission_reindex`) via `BackgroundTasks`, progressive signup (`POST /api/v1/iam/progressive-signup`), capability-unlocking completion %, and `GET /api/v1/iam/analytics/segments` (`DAU`/`MAU`, stickiness, `7d`/`30d` retention, latency, and role friction bottlenecks).
  - **Cockpit UI (`#view-iam`) & Tests:** full enterprise panel in [index.html](frontend/index.html) / [app.js](frontend/app.js), `9` new PT/EN/ES phrases (**`963` unique keys**), and [test_iam_lifecycle_v2027_44.py](backend/tests/test_iam_lifecycle_v2027_44.py).

### Changed
- Verified inventory updated: **`280` endpoints**, **`37` routers**, **`152/152` HTML handlers**, **`963` unique PT/EN/ES phrases**, **`125` tests** across **`39` files**.
- Fixed stale agent count label in `#view-agents` header (`26/12` → `27/13`).

## [2027.42] - 2026-12-31

### Added
- **Presentation-Ready Executive Showcase Seeder:** [demo_showcase_seed.py](backend/app/services/demo_showcase_seed.py) (invoked idempotently from [initial_data.py](backend/app/initial_data.py)):
  - **`3` CISO Operation Profiles:** *Banco Digital & Meios de Pagamento Tier-1 (BR)*, *Rede Hospitalar & Diagnóstico Digital*, and *Indústria Aeroespacial & Sistemas de Defesa* (`air-gapped`, `CMMC 2.0` / `ITAR`).
  - **`10` Agent-to-AI Provider Bindings** spanning all 8 providers with `AGT-CUI-01` & `AGT-SBOM-01` strictly pinned to air-gapped local/Ollama inference.
  - **`8` Signed & Classified Ingestion Batches** (`CloudTrail OCSF`, `Defender XDR`, `GCP Audit`, `CycloneDX SBOM`, `SARIF`, `STIX 2.1`, `CISA KEV`, `Zeek OT/ICS`) with real SHA-256 digests and `Ed25519`/`Cosign` verification metadata.
  - **`6` Team Academy Enrollments** (with certificates `CERT-PO-2027-*`), **`3` additional flagship incidents** (`INC-2027-0106..0108`), **`2` canonical 4-Eyes approvals** (`APR-2027-005..006`), and **`3` linked ITSM tickets** (`SN-001046`, `JSM-202711`, `GLPI-00024`).
- **Hermetic Pytest Isolation:** [conftest.py](backend/tests/conftest.py) isolates every test run on a fresh disposable SQLite sandbox, preventing test artifacts from ever polluting the live demo database and continuously proving clean fresh-boot seeding.

### Fixed
- **Live Demo DB Hygiene:** scrubbed leaked `INC-TEST-*` incidents (`3`), duplicate `APR-202612-*` / `[WAR-ROOM]` test approvals (`124`), and random-hex ticket leftovers (`6`).
- **Notification Center Clarity & Toast Layout:** added `#notif-drawer-summary` (`Exibindo X de Y • Z Críticas • W Não Lidas`), raised drawer cap `25 → 40`, moved `#toast-container` from `bottom-24 right-5` → `top-20 right-5` so toasts never obstruct action outputs or the Copilot button, and translated 6 additional remote-connector & agent strings (**`954` unique PT/EN/ES phrases**, `0` duplicates).

## [2027.41] - 2026-12-31

### Added
- **Role-Based In-App Notification Center (`#notif-bell-btn` + `#notif-drawer`):**
  - TopBar bell with live unread badge (`#notif-unread-badge`), slide-over drawer, role filter (`#notif-role-filter`), mark-all-read state, one-click **`Abrir Ativo →`** deep-link straight to the affected asset dossier (`#tab-assets`), and direct **`🤖`** specialized agent launcher across CVEs, incidents, 4-Eyes approvals, pentest findings, and regulatory alerts.
- **Universal Remote Resource Connectors & Safe Remediation Engine:**
  - [resource_remediation_service.py](backend/app/services/resource_remediation_service.py) + [resource_ops.py](backend/app/api/v1/resource_ops.py): **`9` remote connectors** (`aws_ssm`, `azure_run`, `gcp_osconfig`, `oci_bastion`, `ibm_alibaba`, `k8s_api`, `ssh_ansible`, `edge_fw`, `ot_ztna`) and **`5` controlled actions** (`apply_hardening`, `isolate_network`, `patch_upgrade`, `rotate_credentials`, `verify_backup`).
  - Safe provider-native CLI/API command blueprints with preview mode (`dry_run`), zero arbitrary local shell execution, and automatic Tier-0 **Dual-Control 4-Eyes** routing.
- **Per-Resource Specialized Agent Recommendations:**
  - `GET /api/v1/resource-ops/assets/{uid}/recommendations` ranks the best specialized agents from the **27 autonomous agents** per asset posture, provider, category, and open risk with one-click `Acionar` triggers inside the asset dossier.
- **Tests:** [test_resource_ops_v2027_41.py](backend/tests/test_resource_ops_v2027_41.py).

### Changed
- Verified inventory updated: **`257` endpoints**, **`36` routers**, **`22` views**, **`147/147` HTML handlers**, **`948` unique PT/EN/ES phrases**, **`122` tests** across **`38` files**.

## [2027.40] - 2026-12-31

### Added
- **Online Cloud Deployment Kit & Security Pre-Flight Checklist:**
  - Unified non-root root [Dockerfile](Dockerfile) serving both `backend/` and air-gapped `frontend/` with `psycopg[binary]`, `redis`, dynamic `${PORT:-8000}`, and `/health` check.
  - Ready-to-deploy manifests: [render.yaml](render.yaml) (Render HTTPS Blueprint + Postgres), [fly.toml](fly.toml) (Fly.io `gru`, `force_https`), [railway.json](railway.json), and hardened Kubernetes bundle [infra/k8s/deployment.yaml](infra/k8s/deployment.yaml) (`restricted` PSA, non-root, `NetworkPolicy`, TLS `Ingress`, `HPA`).
  - [scripts/generate_prod_env.py](scripts/generate_prod_env.py) (mode `0600` strong key generator + 10/10 pre-flight checklist) and [docs/DEPLOY_ONLINE.md](docs/DEPLOY_ONLINE.md).

## [2027.39] - 2026-12-31

### Added
- **Refined Global Interactive Asset Map (`#view-assets`):** Smooth curved dark-cartography SVG coastlines, glowing hub badges, **rich floating hover card (`#map-hover-tooltip`)** showing full hub/asset identification on mouseover, **view mode toggle (`🌐 Mapa` | `🗂️ Grade Hubs`)**, hoverable quick-access individual asset strip, and direct **`📣 Alertar Owners`** command.
- **War-Room Mass-Attack Containment & Multi-Channel Owner Alerting (`#view-blue`):**
  - [mass_containment_service.py](backend/app/services/mass_containment_service.py) + [mass_containment.py](backend/app/api/v1/mass_containment.py): 5 coordinated playbooks (`block_pending_iocs`, `freeze_high_risk_identities`, `lockdown_external_ai_egress`, `queue_exposed_kev_isolation`, `broadcast_owner_war_room`), `dry_run` preview, post-incident `restore`, SSRF-guarded webhook fan-out over `NotificationChannel`, owner resolution from `ReconciledAsset`, and SHA-256 receipts.
- **Honest Hyperscaler & Frontier AI Readiness Memo:** [docs/HYPERSCALER_AI_READINESS.md](docs/HYPERSCALER_AI_READINESS.md).

### Changed
- Verified inventory updated: **`253` endpoints**, **`35` routers**, **`22` views**, **`144/144` HTML handlers**, **`942` unique PT/EN/ES phrases**, **`121` tests** across **`37` files**.

## [2027.38] - 2026-12-31

### Added
- **Global Interactive Asset Map (100% Air-Gapped SVG):** Embedded inside `#view-assets` (`Ativos & Reconciliação`) mapping every reconciled asset across real cloud, edge, on-prem, Kubernetes, and OT/ICS regional hubs (`GET /api/v1/asset-command/global-map`), with clickable hubs, telemetry arcs, and resource-type quick-command strip.
- **Active · Reactive · Proactive Commands per Hub, Resource Type & Asset:**
  - `POST /api/v1/asset-command/assets/{uid}/apply-improvement` & `/apply-batch-improvements`: **Proactive Hardening** (honest baseline uplift keeping open CVEs flagged for patch), **Active Verification** (`AGT-ASSET-TEST-01`), and **Reactive Containment** (routed through **Dual-Control 4-Eyes** queue), all SHA-256 audited.
  - Added `Aplicar Melhoria` buttons directly on hardening guide steps in the asset dossier.

### Fixed
- Fixed `tabAssets` sidebar i18n key across `pt-BR` (`Ativos & Reconciliação`), `en-US` (`Assets & Reconciliation`), and `es-ES` (`Activos y Reconciliación`).
- Full platform audit verified: **`139/139` HTML handlers wired**, **`935` unique i18n phrases (`0` duplicates)**, **`249` endpoints (`34` routers)**, **`22` views**, **`27` agents**, **`120` tests (`36` files)**, **`ALL ASSURANCE CHECKS PASSED`**.

## [2027.37] - 2026-12-31

### Added
- **Command & Vision — Universal Asset Reconciliation, Service Discovery, Tester Agent & Hardening Guides (`#tab-assets`):**
  - New `ReconciledAsset` & `AssetTestRun` models ([asset_inventory.py](backend/app/models/asset_inventory.py)) unifying and deduplicating assets from `CTEMAsset`, `PQCMigrationAsset`, `IdentityDevice`, `ExposureVulnerability`, `SecurityIncident`, and `PentestFinding` across **AWS, Azure, GCP, OCI, IBM Cloud, Alibaba Cloud, Kubernetes, Edge/Network, On-Premises, and OT/ICS**.
  - [asset_reconciliation_service.py](backend/app/services/asset_reconciliation_service.py) + [asset_command.py](backend/app/api/v1/asset_command.py): deterministic service discovery, human curation/refinement preserved across reconciliations (`PATCH /assets/{uid}`), **prioritized `P0–P3` Remediation & Hardening Playbooks** (CIS AWS/Azure/GCP/OCI/K8s, IEC 62443, Zero Trust, NIST), and CWE-1236-safe CSV export.
  - New autonomous operator **`AGT-ASSET-TEST-01`** (`26 → 27` agents, fully wired into `AGENT_HANDLERS` swarm orchestration) executing broad **8-domain non-destructive tests** per asset or batch.

### Changed
- Verified inventory updated: **`246` endpoints**, **`34` routers**, **`22` views**, **`27` agents**, **`929` unique PT/EN/ES phrases**, **`119` tests** across **`36` files**.

## [2027.36] - 2026-12-31

### Added
- **Continuous Attack Path & Blast Radius Engine (`#2`):** Correlates live CISA KEV/EPSS CVEs, Pentest findings, privileged identities (`IdentityFabricNode`/`ITDR`), active incidents, and `CTEMAsset` crown jewels into 3-hop attack paths with Risk Score, Blast Radius, MITRE detection coverage, and ranked **Choke Points** ([attack_path_service.py](backend/app/services/attack_path_service.py), [attack_paths.py](backend/app/api/v1/attack_paths.py), UI in `#view-red`).
- **Dual-Control / 4-Eyes Approval Queue (`#4` — Maker-Checker):** New `ApprovalRequest` model & queue enforcing strict anti-self-approval (`HTTP 403` when `approver == requester`), status workflow (`pending → approved/rejected → executed`), SHA-256 chained auditing, and choke-point integration ([approvals.py](backend/app/api/v1/approvals.py), UI in `#view-iam`).
- **Ed25519 Signed Evidence Packs & Tenant Context (`#3`):**
  - Asymmetric **Ed25519** signing (`GET /api/v1/readiness/evidence-pack/signed`), public key distribution (`/public-key`), and **offline mathematical verification** (`POST /api/v1/readiness/evidence-pack/verify`) detecting any 1-byte tampering ([evidence_signing_service.py](backend/app/services/evidence_signing_service.py), UI button in `#view-audit`).
  - Parameterized tenant context middleware (`X-Tenant-Code` / `org_code`) + PostgreSQL `set_config('app.current_tenant', ...)` RLS helper ([tenant_context.py](backend/app/core/tenant_context.py)).

### Changed
- Verified inventory updated: **`238` endpoints**, **`33` routers**, **`924` unique PT/EN/ES phrases**, **`118` tests** across **`35` files**.

## [2027.35] - 2026-12-31

### Added
- **Turnkey Production Infrastructure (Item 1):**
  - [infra/tls/nginx-mtls.conf](infra/tls/nginx-mtls.conf): hardened **TLS 1.3-only** reverse proxy with HSTS, strict CSP `'self'`, auth rate limiting, and **mTLS** enforcement on `/api/v1/ingest` & `/api/v1/threat-intel-hub/publish`.
  - [infra/tls/generate-dev-certs.sh](infra/tls/generate-dev-certs.sh): verified 4096-bit RSA lab CA + server + client certificate generator (`openssl verify` OK).
  - Upgraded [docker-compose.enterprise.yml](docker-compose.enterprise.yml) (auto-mounts `rls_multi_tenant.sql`, Redis auth healthcheck, backend `/health`, `no-new-privileges`, optional `--profile tls`) and added [.env.production.example](.env.production.example).
- **Honest Production Readiness & Evidence Pack API (Items 2 & 3):**
  - [production_readiness_service.py](backend/app/services/production_readiness_service.py) + [readiness.py](backend/app/api/v1/readiness.py): `GET /api/v1/readiness/scorecard` (14 real-time checks across 3 pillars; never fakes green on SQLite/demo/external pentest) and `GET /api/v1/readiness/evidence-pack?format=json|csv|html`.
  - Embedded **Prontidão de Produção & Pacote de Evidências (Itens 1–3)** panel inside `#view-audit` (`PT-BR`/`EN-US`/`ES-ES`).
- **Assurance, Pentest & CI/CD (Item 3):**
  - [scripts/security_assurance_check.py](scripts/security_assurance_check.py): automated byte-for-byte **SHA-256 & SRI SHA-384** verification, secret scan, CSP/TLS/RLS artifact checks, `i18n.js` uniqueness, and `frontend-ts/` static safety check.
  - [docs/ASSURANCE_AND_CERTIFICATION.md](docs/ASSURANCE_AND_CERTIFICATION.md): external pentest scoping (`PTES`/`OWASP WSTG`/`TLPT`), `SOC 2`, `ISO 27001`, `CMMC 2.0 C3PAO` checklists, and key rotation schedule.
  - Upgraded [.github/workflows/ci.yml](.github/workflows/ci.yml) with `frontend-ts` TypeScript/Vite build, `security_assurance_check.py`, and `docker compose config` validation.
  - Updated `frontend-ts/src/views/OrganizationsView.tsx` to **`6/6` categories** (incl. `defense_aerospace`) and embedded **UN ISIC Rev. 4 (A–U) + GICS** matrix parity.

## [2027.34] - 2026-12-31

### Added
- **Global Data Refresh & Credibility Upgrade (`data_refresh_service.py`):** Idempotent startup migration refreshing reference data without losing operator records:
  - **12/12 Sector Organizations** covering all **6 entity categories** (`corporate`, `government`, `nonprofit`, `university`, `school`, `defense_aerospace`) aligned with UN ISIC Rev. 4 / GICS.
  - **12 Real Documented CVEs (`CISA KEV` / High-Profile):** `CVE-2024-3400`, `CVE-2024-21762`, `CVE-2023-4966`, `CVE-2024-1709`, `CVE-2024-4577`, `CVE-2024-3094`, `CVE-2024-6387`, `CVE-2024-0012`, `CVE-2024-47575`, `CVE-2025-0282`, `CVE-2025-24813`, `CVE-2024-38077`.
  - **12 Safe Reference Threat Intel IoCs** (`RFC 5737` TEST-NET IPs, `RFC 2606` `.example` domains/URLs, synthetic validation hashes, accurately labeled Tor exit relay).
  - **24 GRC Controls** across `NIST CSF 2.0`, `ISO/IEC 27001:2022`, `CMMC 2.0 / NIST SP 800-171`, `BACEN CMN 4.893`, `EU DORA`, `NIS2`, `EU CRA`, `EU AI Act`, and `LGPD`.
  - **10 Detection Rules** (`Sigma`/`KQL`/`YARA`), **5 STRIDE/LINDDUN Threat Models** (incl. Defense CUI Air-Gap, Hospital FHIR/IoMT, Substation IEC 62443), **6 Pentest Findings**, and **4 Offline Reference Regulatory Alerts**.

### Fixed
- Corrected inaccurate legacy references: removed empty-string SHA-256 (`e3b0c442...`) mislabeled as malware, relabeled `185.220.101.44` as Tor exit relay (not confirmed C2), removed fictional `CVE-2026-9912`, and aligned **`MITRE ATT&CK v20` → `MITRE ATT&CK v16.1`** with all **14 official Enterprise tactics**.
- Added `custom-scrollbar` dark styling to the ISIC/GICS matrix scrollable table.

## [2027.33] - 2026-12-31

### Added
- **Global Sector & Industry Matrix (UN ISIC Rev. 4 + Section C + GICS + Equivalences):** Fully interactive taxonomy backend (`/api/v1/taxonomy/*`: `isic-gics`, `manufacturing-c`, `equivalences`, `export/csv`) and UI embedded in `#view-orgs` with all **21 UN ISIC Rev. 4 sections (A–U)**, **24 Section C Manufacturing divisions (`10–33`)**, **5 Global Standard Equivalences** (`ISIC Rev. 4`, `CNAE 2.3`, `NAICS`, `NACE Rev. 2`, `GICS / ICB`), live search, tier filter, and CWE-1236-safe UTF-8 BOM CSV spreadsheet export (`sections`, `manufacturing`, `all` incl. equivalences).
- **Operational Incorporation:** Enriched all **12 sector profiles** and every organization record (`GET /organizations/sectors`, `GET /organizations/`) with `isic_codes` & `gics_sector`. Clicking **Customizar** on any ISIC row or clicking any **Section C division card** (`10–33`) jumps straight to `#view-regulatory` with sector, segregated tier, reference profile, and filter pre-populated; clicking **+ Entidade** (or selecting `#org-isic-select` in `#modal-add-org`) auto-fills sector, category, code, and ISIC/GICS classification tag.

### Changed
- Fixed `#view-orgs` catalog heading `(11 Perfis Prontos)` → `(12 Perfis Prontos)` and updated verified inventory (`227` endpoints, `30` routers, `914` unique PT/EN/ES phrases, `111` passing tests across `32` files).

## [2027.32] - 2026-12-31

### Added
- **Comprehensive Technical Specification (`SPECIFICATION.md`):** End-to-end architecture diagram, verified live metrics (`223` endpoints, `29` routers, `21` views, `26` active agents, `8` AI providers, `23` global baselines, `10` monitored regulatory sources, `109` tests across `31` files), traceability matrix, and honest scope boundaries.
- **Guided Institutional Security Lifecycle (`v2027.31`):** 6-step live readiness checklist, smart JSON auto-detect ingestion (`SARIF`, `CycloneDX`, `STIX`, `ITDR`, `SASE`, `CTEM`, `Resilience`, `DevSecOps`, `XDR/OCSF`), and one-click Identify → Contain → Remediate pipeline (`dry_run` & live execution).
- **Enhanced Regulatory Monitoring (`v2027.30`):** 10 official monitored sources (`ANPD`, `BACEN`, `NIST`, `CISA`, `DoD CMMC`, `ENISA`, `EBA/DORA`, `UK NCSC`, `CERT-In`, `Air-Gap Drop`), XXE-safe RSS 2.0/Atom XML collector, file upload, and deduplicated `RegulatoryAlert` → baseline adoption workflow.
- **Precision PT/EN/ES i18n (`v2027.30`):** Expanded to `895` unique exact phrases (`0` duplicates, `0` untranslated HTML nodes) + dynamic regex rules.

### Changed
- Synchronized `CAPABILITIES.md`, `EDITIONS.md`, `SECURITY.md`, and trilingual READMEs (`README.md`, `README.pt-BR.md`, `README.es-ES.md`) to verified `v2027.32` inventory.

## [2027.28] - 2026-12-31

### Added
- **Segregated Global Regulatory Engine (`regulatory` view):** 3 operational tiers (`standard`, `regulated_critical`, `sovereign_defense`), 23 global baselines across BR/US/EU/UK/APAC/GLOBAL, evolution timeline, signed JSON baseline pack ingestion, and deterministic CISO operation customizer.
- **Defense & Aerospace Readiness (`v2027.24`):** `defense_aerospace` sector profile (CMMC 2.0, NIST SP 800-171, DO-326A/DO-356A, AS9100D, ITAR/EAR checklist), air-gapped CUI blueprint, and transparent compliance disclaimer.
- **Air-Gapped Offline Frontend:** Vendored Tailwind (`3.4.17`), Lucide (`0.460.0`), and Chart.js (`4.4.4`) with SHA-256 / SRI SHA-384 manifest, strict CSP `'self'`, and opt-in-only external MediaPipe loading.
- **Data Classification & SBOM Signature Verification:** ABAC labeling (`Public`/`Internal`/`CUI`/`Restricted`) with masking in ingestion history, plus real cryptographic verification (`Ed25519`, `ECDSA/Cosign`, `RSA-PSS`, `HMAC-SHA256`) forcing `Blocked` CI/CD gates on invalid signatures.
- **Universal Provider-Agnostic AI Runtime & 26 Autonomous Agents:** 8 ready AI provider profiles (BYOK Fernet vault, `CUI/Restricted` ceiling gate, PII redaction, automatic fallback to `AI-LOCAL`) and 4 new agents (`AGT-REG-01`, `AGT-SBOM-01`, `AGT-CUI-01`, `AGT-HUNT-01`).
- **Bidirectional Threat Intelligence Hub (`STIX 2.1`, `MISP`, `TAXII 2.1`, `CSV`):** Automated discovery harvesting from ITDR, Incidents, CTEM/CISA-KEV, Pentest, and tampered SBOMs with TLP 2.0 markings and SSRF-guarded publishing.
- **Enterprise Production Hardening:** Optional distributed Redis backend (`REDIS_URL`) for JWT `jti` revocation and rate limiting, PostgreSQL 16+ multi-tenant Row-Level Security & append-only audit trigger script (`infra/postgres/rls_multi_tenant.sql`), and production readiness checks in `/health`.
- **Full `frontend-ts/` Architectural Parity:** Added `RegulatoryView.tsx`, `ThreatIntelHubCard.tsx`, AI Runtime Hub in `AgentsView.tsx`, 21/21 tabs, and strict `'self'` CSP.

### Security
- Hardened `vault.py` against path traversal and timing comparisons; added SSRF metadata/private IP blocking in `validators.py`; hardened CSV neutralization (`CWE-1236`) for leading whitespace & `|`; added ES-ES & tampering patterns to `ai_guardrails_service.py`; added lock & `hmac.compare_digest` in `sod_service.py`.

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
