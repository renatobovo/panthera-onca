import datetime

from sqlalchemy import inspect, text
from sqlalchemy.orm import Session

from app.core.database import Base, engine
from app.core.rbac import ROLE_PERMISSIONS, UserRole
from app.core.security import get_password_hash
from app.core.time_utils import utc_now_naive
from app.models.agents import AutonomousSecurityAgent
from app.models.approvals import ApprovalRequest  # noqa: F401
from app.models.architecture import AIAgentControl, PQCMigrationAsset, ZeroTrustPolicy
from app.models.asset_inventory import AssetTestRun, ReconciledAsset  # noqa: F401
from app.models.connectors import SecurityConnector
from app.models.csma import IdentityFabricNode, OCSFSecurityEvent, PolicyAsCodeRule
from app.models.defensive import DetectionRule, IdentityDevice, SecurityIncident, ThreatIntelIndicator
from app.models.governance_ops import (
    DispatchMessage,
    ITSMIntegration,
    ITSMTicket,
    NotificationChannel,
    RoleDefinition,
)
from app.models.grc import ControlStatus, GRCControl, GRCRisk
from app.models.offensive import AdversaryEmulationRun, ExposureVulnerability, PentestFinding
from app.models.platform_pillars import (
    AwarenessCampaign,
    CTEMAsset,
    DevSecOpsPipelineRun,
    ITDRThreatEvent,
    ResilienceTest,
    SaseEdgePolicy,
)
from app.models.threat_modeling import OffensiveToolScan, ThreatModel
from app.models.users import User
from app.services.academy_seed import seed_academy_courses
from app.services.approval_service import seed_approval_requests
from app.services.asset_reconciliation_service import reconcile_all_assets
from app.services.sector_specialization_service import seed_organizations


def _ensure_sqlite_columns() -> None:
    """Idempotently add new columns to existing SQLite tables without losing data."""
    if not str(engine.url).startswith("sqlite"):
        return
    inspector = inspect(engine)
    additions = {
        "users": [
            ("department", "VARCHAR(100) DEFAULT 'Information Security'"),
            ("preferred_language", "VARCHAR(10) DEFAULT 'pt-BR'"),
            ("timezone", "VARCHAR(64) DEFAULT 'America/Sao_Paulo'"),
            ("mfa_enabled", "BOOLEAN DEFAULT 1"),
            ("failed_login_attempts", "INTEGER DEFAULT 0"),
            ("locked_until", "DATETIME"),
        ],
        "audit_logs": [
            ("actor_role", "VARCHAR(50) DEFAULT 'unknown'"),
            ("http_method", "VARCHAR(10)"),
            ("endpoint_path", "VARCHAR(255)"),
            ("status_code", "INTEGER"),
            ("user_agent", "VARCHAR(255)"),
            ("previous_hash", "VARCHAR(64)"),
            ("event_hash", "VARCHAR(64)"),
        ],
    }
    with engine.begin() as conn:
        for table, cols in additions.items():
            if not inspector.has_table(table):
                continue
            existing = {c["name"] for c in inspector.get_columns(table)}
            for col_name, col_type in cols:
                if col_name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_type}"))


def init_db(db: Session) -> None:
    Base.metadata.create_all(bind=engine)
    _ensure_sqlite_columns()

    # 1. Seed Users
    if db.query(User).count() == 0:
        default_pwd = get_password_hash("PantheraSec2027!")
        users = [
            User(
                email="admin@panthera.sec",
                username="admin",
                full_name="Panthera Administrator",
                hashed_password=default_pwd,
                role="admin",
                passkey_registered=True
            ),
            User(
                email="ciso@panthera.sec",
                username="ciso_lead",
                full_name="Chief Information Security Officer (CISO)",
                hashed_password=default_pwd,
                role="ciso_grc",
                passkey_registered=True
            ),
            User(
                email="soc@panthera.sec",
                username="blue_team_lead",
                full_name="Blue Team SOC Operator",
                hashed_password=default_pwd,
                role="blue_team_soc",
                passkey_registered=True
            ),
            User(
                email="redteam@panthera.sec",
                username="red_team_lead",
                full_name="Red Team Offensive Operator",
                hashed_password=default_pwd,
                role="red_team_offensive",
                passkey_registered=True
            ),
            User(
                email="architect@panthera.sec",
                username="sec_architect",
                full_name="Principal Security Architect",
                hashed_password=default_pwd,
                role="security_architect",
                passkey_registered=True
            )
        ]
        db.add_all(users)
        db.commit()


    # 2. Seed GRC Controls
    if db.query(GRCControl).count() == 0:
        controls = [
            # NIST CSF 2.0
            GRCControl(
                framework="NIST CSF 2.0",
                category="Govern (GV)",
                control_id="GV.OC-01",
                title="Organizational Context & Strategy",
                description="The organizational context, mission, stakeholder expectations, and risk tolerance are understood and used to inform cybersecurity risk management decisions.",
                status=ControlStatus.COMPLIANT.value,
                compliance_score=95.0,
                evidence_url="https://compliance.internal/docs/GV-OC-01-audit.pdf",
                evidence_notes="Approved by Executive Board in Q1 2027.",
                assigned_owner="GRC Team",
                is_critical=True
            ),
            GRCControl(
                framework="NIST CSF 2.0",
                category="Protect (PR)",
                control_id="PR.AA-01",
                title="Identities and Access Management (FIDO2 / Passkeys)",
                description="Identities and credentials for authorized users, services, and hardware are managed through phishing-resistant MFA (Passkeys).",
                status=ControlStatus.COMPLIANT.value,
                compliance_score=92.0,
                evidence_url="https://identity.internal/fido2-rollout",
                evidence_notes="Passkeys enforced across all employee and service accounts.",
                assigned_owner="IAM Lead",
                is_critical=True
            ),
            GRCControl(
                framework="NIST CSF 2.0",
                category="Detect (DE)",
                control_id="DE.CM-01",
                title="Continuous Security Monitoring (SIEM/XDR)",
                description="Networks, endpoints, and cloud environments are monitored continuously to detect potential cybersecurity events.",
                status=ControlStatus.COMPLIANT.value,
                compliance_score=98.0,
                evidence_url="https://wazuh.internal/health",
                evidence_notes="Wazuh + OpenSearch ingesting 120k eps with sub-second alert dispatch.",
                assigned_owner="SOC Manager",
                is_critical=True
            ),
            # ISO/IEC 27001
            GRCControl(
                framework="ISO/IEC 27001:2022",
                category="Organizational Controls",
                control_id="A.5.1",
                title="Policies for Information Security",
                description="Information security policy and topic-specific policies shall be defined, approved by management, published, communicated to and acknowledged by relevant personnel.",
                status=ControlStatus.COMPLIANT.value,
                compliance_score=100.0,
                evidence_url="https://isms.internal/policy-v2027",
                evidence_notes="Annual recertification passed with zero non-conformities.",
                assigned_owner="CISO",
                is_critical=False
            ),
            GRCControl(
                framework="ISO/IEC 27001:2022",
                category="Technological Controls",
                control_id="A.8.20",
                title="Network Security & Microsegmentation",
                description="Networks and network devices shall be secured, managed and controlled to protect the information in systems and applications.",
                status=ControlStatus.PARTIAL.value,
                compliance_score=85.0,
                evidence_url="https://teleport.internal/microseg-audit",
                evidence_notes="Core banking microsegmentation complete; legacy DMZ in progress.",
                assigned_owner="SecOps",
                is_critical=True
            ),
            # NIS2 / DORA
            GRCControl(
                framework="NIS2 / DORA",
                category="Digital Operational Resilience",
                control_id="DORA-ART-16",
                title="Advanced Threat-Led Penetration Testing (TLPT)",
                description="Financial entities shall carry out advanced threat-led penetration testing at least every 3 years covering critical digital functions.",
                status=ControlStatus.COMPLIANT.value,
                compliance_score=90.0,
                evidence_url="https://redteam.internal/tlpt-2027-report",
                evidence_notes="Red Team adversary emulation validated against MITRE ATT&CK v16.1.",
                assigned_owner="Red Team Lead",
                is_critical=True
            ),
            GRCControl(
                framework="NIS2 / DORA",
                category="Supply Chain Security",
                control_id="NIS2-ART-21",
                title="Supply Chain Cyber Risk Management",
                description="Essential entities must enforce cybersecurity risk management measures throughout supply chains and service providers.",
                status=ControlStatus.PARTIAL.value,
                compliance_score=80.0,
                evidence_url="https://grc.internal/vendor-assessments",
                evidence_notes="SBOM tracking in DefectDojo active for top 50 critical suppliers.",
                assigned_owner="GRC Vendor Risk",
                is_critical=False
            )
        ]
        db.add_all(controls)
        db.commit()


    # 3. Seed Identity Devices & Conditional Access
    if db.query(IdentityDevice).count() == 0:
        devices = [
            IdentityDevice(
                user_principal="ana.silva@panthera.sec",
                device_id="DEV-MBP-2027-01",
                device_name="Ana's MacBook Pro M3 Max",
                os_version="macOS 15.3 (Sequoia)",
                passkey_enabled=True,
                trust_score=98.5,
                is_compliant=True,
                conditional_access_status="Granted"
            ),
            IdentityDevice(
                user_principal="carlos.moraes@panthera.sec",
                device_id="DEV-THINKPAD-02",
                device_name="Carlos ThinkPad P1 Gen 7",
                os_version="RHEL 9.5 Enterprise",
                passkey_enabled=True,
                trust_score=96.0,
                is_compliant=True,
                conditional_access_status="Granted"
            ),
            IdentityDevice(
                user_principal="ext.consultant@panthera.sec",
                device_id="DEV-BYOD-UNTRUSTED-09",
                device_name="Contractor Windows 11 Laptop",
                os_version="Windows 11 Home 22H2",
                passkey_enabled=False,
                trust_score=42.0,
                is_compliant=False,
                conditional_access_status="Blocked"
            )
        ]
        db.add_all(devices)
        db.commit()


    # 4. Seed Security Incidents (Triage, Containment, Recovery)
    if db.query(SecurityIncident).count() == 0:
        incidents = [
            SecurityIncident(
                incident_number="INC-2027-0104",
                title="Suspicious Kerberoasting & Token Impersonation on Domain Controller",
                severity="Critical",
                status="Containment",
                source_system="Wazuh XDR + OpenSearch",
                affected_asset="AUTH-DC-PROD-01 (10.200.4.12)",
                mitre_technique="T1558.003",
                description="Anomalous TGS requests with RC4 encryption detected from compromised service account svc_billing.",
                containment_action="Service ticket invalidated, account disabled, IP isolated via Shuffle SOAR Playbook #02.",
                recovery_notes="KRBTGT password double-reset executed. Telemetry clean.",
                playbook_executed="Shuffle PB-02: Identity Credential Revocation",
                assigned_analyst="SOC Senior Analyst"
            ),
            SecurityIncident(
                incident_number="INC-2027-0105",
                title="Prompt Injection & Tool Call Hijacking Attempt on Customer Support LLM Agent",
                severity="High",
                status="Triage",
                source_system="Panthera AI Guardrails + Langfuse",
                affected_asset="AI-AGENT-GATEWAY-02",
                mitre_technique="T1059.006",
                description="Adversary payload attempted to bypass system guardrails via multilingual prompt nesting.",
                containment_action="Prompt blocked by Guardrail layer before LLM processing.",
                recovery_notes=None,
                playbook_executed=None,
                assigned_analyst="AI SecOps Engineer"
            ),
            SecurityIncident(
                incident_number="INC-2027-0099",
                title="High-Volume Port Scan and C2 Beaconing from Staging Kubernetes Pod",
                severity="Medium",
                status="Recovery",
                source_system="CrowdStrike Falcon / Wazuh",
                affected_asset="K8S-WORKER-STAGING-04",
                mitre_technique="T1071.001",
                description="Container executed unauthorized curl to external malicious bulletproof hosting IP.",
                containment_action="Pod evicted, namespace network policy isolated, IP blocked at Cloudflare WAF.",
                recovery_notes="Base container image patched and redeployed with distroless minimal base.",
                playbook_executed="Shuffle PB-01: Host & Pod Isolation",
                assigned_analyst="SOC Blue Team"
            )
        ]
        db.add_all(incidents)
        db.commit()


    # 5. Seed Detection Rules & Threat Intel
    if db.query(DetectionRule).count() == 0:
        rules = [
            DetectionRule(
                rule_id="SIGMA-2027-01",
                name="Detects Pass-the-Hash & Impacket PsExec Lateral Movement",
                category="SIEM & XDR",
                mitre_mapping="T1021.002",
                severity="Critical",
                query_syntax="winlog.event_data.ServiceName: 'BTOB' OR winlog.event_data.ServiceFileName: '*psexesvc.exe*'",
                tuning_status="Tuned & Active",
                false_positive_rate=0.4
            ),
            DetectionRule(
                rule_id="SIGMA-2027-02",
                name="Detects AWS IAM AssumeRole Without Hardware MFA / Passkey",
                category="Cloud & Identity",
                mitre_mapping="T1078.004",
                severity="High",
                query_syntax="eventSource: 'sts.amazonaws.com' AND eventName: 'AssumeRole' AND userIdentity.sessionContext.attributes.mfaAuthenticated: 'false'",
                tuning_status="Tuned & Active",
                false_positive_rate=0.8
            ),
            DetectionRule(
                rule_id="SIGMA-2027-03",
                name="Detects LLM Agent Jailbreak & System Prompt Exfiltration",
                category="AI Agent Security",
                mitre_mapping="T1059",
                severity="High",
                query_syntax="ai_agent.prompt: (*ignore previous instructions* OR *reveal system prompt*)",
                tuning_status="Tuned & Active",
                false_positive_rate=0.2
            )
        ]
        db.add_all(rules)
        db.commit()


    if db.query(ThreatIntelIndicator).count() == 0:
        iocs = [
            ThreatIntelIndicator(
                ioc_type="IP",
                value="185.220.101.44",
                threat_actor="Tor Exit Relay (Anonymous Infrastructure — Reference)",
                confidence_score=70.0,
                source_feed="Public Tor Exit List Reference (Not Confirmed C2)",
                tags="Tor, Exit-Relay, Anonymization, Reference",
                is_blocked=False
            ),
            ThreatIntelIndicator(
                ioc_type="Domain",
                value="sync-telemetry-update-auth.com",
                threat_actor="APT29 / Nobelium",
                confidence_score=97.5,
                source_feed="AlienVault OTX + MISP",
                tags="Phishing, Credential Harvester",
                is_blocked=True
            ),
            ThreatIntelIndicator(
                ioc_type="SHA256",
                value="6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
                threat_actor="Reference / Synthetic Test Artifact (NOT Live Malware)",
                confidence_score=88.0,
                source_feed="Panthera Safe Hash Validation Feed",
                tags="Reference, Synthetic, Dropper-Sim, CI-Gate-Test",
                is_blocked=True
            )
        ]
        db.add_all(iocs)
        db.commit()


    # 6. Seed Offensive Security (Pentest, MITRE Emulation, Exposure Management)
    if db.query(PentestFinding).count() == 0:
        findings = [
            PentestFinding(
                finding_code="PT-2027-001",
                title="BOLA / IDOR in B2B Payment Webhook Gateway allowing Account Impersonation",
                test_type="Web & API Tests",
                severity="Critical",
                target_asset="https://api.payment.internal/v2/webhooks",
                evidence_data="POST /v2/webhooks/reconcile HTTP/1.1\nHost: api.payment.internal\n{\n  'tenant_id': 'TENANT-VICTIM-99',\n  'amount': 250000.00\n}\n--> HTTP/2 200 OK (Impersonation successful)",
                risk_impact="Adversary can trigger unauthorized fund reconciliation across foreign tenant accounts.",
                fix_guidance="Enforce cryptographic signature validation and strict tenant ownership checks in OpenFGA / RBAC middleware.",
                retesting_status="Retested & Verified",
                tester_alias="Red Team Lead"
            ),
            PentestFinding(
                finding_code="PT-2027-002",
                title="Indirect Prompt Injection via Vector DB Retrieval (RAG Poisoning)",
                test_type="Cloud & AI Tests",
                severity="High",
                target_asset="AI Knowledge Search Agent (RAG)",
                evidence_data="Ingested document contained hidden zero-width unicode payload triggering system prompt leak upon user query.",
                risk_impact="Leaked internal corporate strategy documents and backend API keys.",
                fix_guidance="Implement input sanitization on vector DB indexing pipeline and enable Panthera NeMo Guardrail Shield.",
                retesting_status="Pending Retest",
                tester_alias="AI Red Team Specialist"
            )
        ]
        db.add_all(findings)
        db.commit()


    if db.query(AdversaryEmulationRun).count() == 0:
        emulations = [
            AdversaryEmulationRun(
                emulation_id="EMUL-MITRE-v20-01",
                adversary_name="APT29 / Cozy Bear Emulation",
                mitre_attack_version="v20",
                technique_id="T1059.001",
                technique_name="PowerShell Scripting & Reflection",
                tactic="Execution",
                execution_status="Executed",
                detection_validated=True,
                validation_score=96.0,
                engine_used="MITRE Caldera"
            ),
            AdversaryEmulationRun(
                emulation_id="EMUL-MITRE-v20-02",
                adversary_name="Wizard Spider / Conti Ransomware",
                mitre_attack_version="v20",
                technique_id="T1486",
                technique_name="Data Encrypted for Impact",
                tactic="Impact",
                execution_status="Blocked",
                detection_validated=True,
                validation_score=98.5,
                engine_used="Atomic Red Team"
            ),
            AdversaryEmulationRun(
                emulation_id="EMUL-MITRE-v20-03",
                adversary_name="Lazarus FastCash",
                mitre_attack_version="v20",
                technique_id="T1078.002",
                technique_name="Domain Accounts Abuse",
                tactic="Defense Evasion",
                execution_status="Executed",
                detection_validated=True,
                validation_score=88.0,
                engine_used="MITRE Caldera"
            )
        ]
        db.add_all(emulations)
        db.commit()


    if db.query(ExposureVulnerability).count() == 0:
        vulns = [
            ExposureVulnerability(
                cve_id="CVE-2024-3400",
                vulnerability_name="Palo Alto PAN-OS GlobalProtect Command Injection",
                affected_asset="EDGE-VPN-GATEWAY-BR-01",
                cvss_score=10.0,
                epss_score=0.982,
                is_in_cisa_kev=True,
                asset_discovery_source="Amass & ProjectDiscovery Subfinder",
                fix_verification_status="Fix Verified",
                remediation_sla_deadline=utc_now_naive() + datetime.timedelta(days=1)
            ),
            ExposureVulnerability(
                cve_id="CVE-2024-21762",
                vulnerability_name="Fortinet FortiOS SSL-VPN Remote Code Execution",
                affected_asset="SEC-VPN-EXT-02",
                cvss_score=9.8,
                epss_score=0.954,
                is_in_cisa_kev=True,
                asset_discovery_source="DefectDojo Vulnerability Scanner",
                fix_verification_status="Fix Verified",
                remediation_sla_deadline=utc_now_naive() + datetime.timedelta(days=2)
            ),
            ExposureVulnerability(
                cve_id="CVE-2024-4577",
                vulnerability_name="PHP CGI Argument Injection Remote Code Execution on Windows",
                affected_asset="WEB-LEGACY-PORTAL-04",
                cvss_score=9.8,
                epss_score=0.962,
                is_in_cisa_kev=True,
                asset_discovery_source="CISA KEV Catalog + ProjectDiscovery Subfinder",
                fix_verification_status="In Progress",
                remediation_sla_deadline=utc_now_naive() + datetime.timedelta(days=5)
            )
        ]
        db.add_all(vulns)
        db.commit()


    # 7. Seed Secure Architecture (Zero Trust, AI Controls, PQC Migration)
    if db.query(ZeroTrustPolicy).count() == 0:
        zt_policies = [
            ZeroTrustPolicy(
                policy_id="ZT-POL-01",
                name="Strict Identity & Device Compliance for Core Banking APIs",
                resource_target="https://core-banking.internal/*",
                identity_context_required="Hardware FIDO2 Passkey + TrustScore >= 90",
                continuous_verification_interval_sec=180,
                microsegmentation_zone="Banking Core Production Tier 0",
                enforcement_status="Enforced",
                violations_24h=0
            ),
            ZeroTrustPolicy(
                policy_id="ZT-POL-02",
                name="Teleport JIT (Just-In-Time) SSH/Kubernetes Bastion Access",
                resource_target="K8S Production Cluster & Bastion Hosts",
                identity_context_required="Dual-Peer Approval + Ephemeral Certificate",
                continuous_verification_interval_sec=300,
                microsegmentation_zone="Infrastructure Control Plane",
                enforcement_status="Enforced",
                violations_24h=1
            )
        ]
        db.add_all(zt_policies)
        db.commit()


    if db.query(AIAgentControl).count() == 0:
        ai_agents = [
            AIAgentControl(
                agent_id="AI-AGENT-SOC-01",
                agent_name="Panthera SOC Copilot Agent",
                llm_model="Granite 3.1 8B Instruct / Claude 3.5 Sonnet",
                guardrails_enforced=True,
                prompt_injection_shield=True,
                tool_execution_sandboxed=True,
                max_action_budget=15,
                risk_level="Low",
                total_blocked_prompts=18
            ),
            AIAgentControl(
                agent_id="AI-AGENT-CUSTOMER-02",
                agent_name="Autonomous Customer Onboarding Agent",
                llm_model="Llama 3.3 70B Quantized (Self-Hosted)",
                guardrails_enforced=True,
                prompt_injection_shield=True,
                tool_execution_sandboxed=True,
                max_action_budget=8,
                risk_level="Low",
                total_blocked_prompts=42
            )
        ]
        db.add_all(ai_agents)
        db.commit()


    if db.query(PQCMigrationAsset).count() == 0:
        pqc_assets = [
            PQCMigrationAsset(
                asset_identifier="API-GW-EXTERNAL-TLS",
                system_name="External Public API Gateway & Ingress",
                current_algorithm="ECDSA P-384 + RSA-4096",
                target_pqc_algorithm="X25519MLKEM768 (Hybrid Post-Quantum KEM)",
                quantum_vulnerability_score=92.0,
                migration_stage="Hybrid PQC Tested",
                crypto_agility_supported=True,
                target_migration_year=2027
            ),
            PQCMigrationAsset(
                asset_identifier="DB-ENCRYPT-AT-REST-KEY",
                system_name="PostgreSQL & ClickHouse Master Database Keys",
                current_algorithm="AES-256-GCM with RSA-4096 Key Wrap",
                target_pqc_algorithm="ML-KEM-1024 (FIPS 203) + AES-256",
                quantum_vulnerability_score=88.0,
                migration_stage="Hybrid PQC Tested",
                crypto_agility_supported=True,
                target_migration_year=2027
            ),
            PQCMigrationAsset(
                asset_identifier="PKI-ROOT-CA-CERT",
                system_name="Internal Corporate Root Certificate Authority",
                current_algorithm="RSA-4096 SHA-256",
                target_pqc_algorithm="ML-DSA-87 (Dilithium) - FIPS 204",
                quantum_vulnerability_score=85.0,
                migration_stage="Discovery",
                crypto_agility_supported=True,
                target_migration_year=2027
            )
        ]
        db.add_all(pqc_assets)
        db.commit()


    # 8. Seed Security Connectors (Comprehensive Multi-Domain Roster)
    if db.query(SecurityConnector).count() == 0:
        connectors = [
            # Defensive Security & SIEM/XDR
            SecurityConnector(
                connector_key="wazuh",
                name="Wazuh SIEM / XDR",
                pillar="Defensive Security",
                category="SIEM / XDR",
                tool_type="Open-Source",
                endpoint_url="https://wazuh.internal:55000",
                protocol="REST / OCSF Stream",
                status="Connected",
                latency_ms=11.2,
                records_synced_count=48200,
                health_details="Operational - Ingesting 1,420 events/sec (OCSF Normalized)"
            ),
            SecurityConnector(
                connector_key="sentinel",
                name="Microsoft Sentinel Cloud SIEM/SOAR",
                pillar="Defensive Security",
                category="SIEM / XDR",
                tool_type="Enterprise / Cloud",
                endpoint_url="https://sentinel.azure.com/api/v1",
                protocol="REST / HTTPS",
                status="Connected",
                latency_ms=18.4,
                records_synced_count=32100,
                health_details="Operational - Azure Multi-Tenant Ingestion Live"
            ),
            SecurityConnector(
                connector_key="splunk",
                name="Splunk Enterprise Security",
                pillar="Defensive Security",
                category="SIEM / Analytics",
                tool_type="Enterprise",
                endpoint_url="https://splunk.internal:8089",
                protocol="REST / HEC",
                status="Connected",
                latency_ms=14.0,
                records_synced_count=29500,
                health_details="Operational - Data Model Acceleration Active"
            ),
            SecurityConnector(
                connector_key="crowdstrike",
                name="CrowdStrike Falcon XDR",
                pillar="Defensive Security",
                category="EDR / XDR",
                tool_type="Enterprise / Cloud",
                endpoint_url="https://api.crowdstrike.com/v2",
                protocol="REST / Webhook",
                status="Connected",
                latency_ms=16.8,
                records_synced_count=18400,
                health_details="Operational - Real-Time Response Stream Active"
            ),

            # Threat Intelligence Platforms & Feeds
            SecurityConnector(
                connector_key="opencti",
                name="OpenCTI Threat Intelligence Platform",
                pillar="Threat Intelligence",
                category="Threat Intel",
                tool_type="Open-Source",
                endpoint_url="http://opencti.internal:8080",
                protocol="GraphQL / STIX 2.1",
                status="Connected",
                latency_ms=12.5,
                records_synced_count=8450,
                health_details="Operational - 32 Live Global Feeds Active"
            ),
            SecurityConnector(
                connector_key="misp",
                name="MISP Malware Information Sharing Platform",
                pillar="Threat Intelligence",
                category="Threat Intel",
                tool_type="Open-Source",
                endpoint_url="https://misp.internal",
                protocol="STIX/TAXII 2.1",
                status="Connected",
                latency_ms=15.1,
                records_synced_count=16800,
                health_details="Operational - TAXII / STIX 2.1 Continuous Sync"
            ),
            SecurityConnector(
                connector_key="cisa_kev",
                name="CISA KEV + FIRST EPSS Global Feed",
                pillar="Threat Intelligence",
                category="Threat & Exposure Feed",
                tool_type="Federal Feed",
                endpoint_url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                protocol="REST / HTTPS",
                status="Connected",
                latency_ms=22.0,
                records_synced_count=1284,
                health_details="Operational - Daily Automatic Sync with EPSS v3.1 Scores"
            ),
            SecurityConnector(
                connector_key="alienvault_otx",
                name="AlienVault OTX & VirusTotal Intel",
                pillar="Threat Intelligence",
                category="Threat Intel",
                tool_type="Enterprise",
                endpoint_url="https://otx.alienvault.com/api/v1",
                protocol="REST / HTTPS",
                status="Connected",
                latency_ms=19.3,
                records_synced_count=6200,
                health_details="Operational - IoC Enrichment & Reputation Active"
            ),

            # SOAR & Incident Response
            SecurityConnector(
                connector_key="shuffle",
                name="Shuffle SOAR Playbook Engine",
                pillar="Defensive Security",
                category="SOAR & IR",
                tool_type="Open-Source",
                endpoint_url="http://shuffle.internal:5001",
                protocol="Webhook / REST",
                status="Connected",
                latency_ms=9.4,
                records_synced_count=1420,
                health_details="Operational - 18 Automated Playbooks Active (Sub-5s SLA)"
            ),
            SecurityConnector(
                connector_key="cortex_xsoar",
                name="Palo Alto Cortex XSOAR",
                pillar="Defensive Security",
                category="SOAR & Orchestration",
                tool_type="Enterprise",
                endpoint_url="https://xsoar.internal:8443",
                protocol="REST / gRPC",
                status="Connected",
                latency_ms=13.6,
                records_synced_count=980,
                health_details="Operational - War Room & Playbook Execution Stream"
            ),

            # Identity Fabric & Access Security
            SecurityConnector(
                connector_key="keycloak",
                name="Keycloak IAM (Passkeys FIDO2 & OIDC)",
                pillar="Defensive Security",
                category="Identity Fabric",
                tool_type="Open-Source",
                endpoint_url="http://keycloak.internal:8081",
                protocol="OIDC / WebAuthn",
                status="Connected",
                latency_ms=8.2,
                records_synced_count=1450,
                health_details="Operational - FIDO2 Passkeys Enforced & CAEP Token Binding"
            ),
            SecurityConnector(
                connector_key="entra_id",
                name="Microsoft Entra ID (Azure AD)",
                pillar="Defensive Security",
                category="Identity Fabric",
                tool_type="Enterprise / Cloud",
                endpoint_url="https://graph.microsoft.com/v1.0",
                protocol="REST / Graph API",
                status="Connected",
                latency_ms=14.8,
                records_synced_count=2850,
                health_details="Operational - Continuous Access Evaluation (CAEP/SSF) Active"
            ),
            SecurityConnector(
                connector_key="okta",
                name="Okta Workforce Identity Cloud",
                pillar="Defensive Security",
                category="Identity Fabric",
                tool_type="Enterprise / Cloud",
                endpoint_url="https://panthera.okta.com/api/v1",
                protocol="REST / EventHook",
                status="Connected",
                latency_ms=15.2,
                records_synced_count=1920,
                health_details="Operational - Adaptive MFA & Device Signals Sync"
            ),
            SecurityConnector(
                connector_key="cyberark",
                name="CyberArk Privileged Access Manager",
                pillar="Defensive Security",
                category="PAM / CIEM",
                tool_type="Enterprise",
                endpoint_url="https://vault.cyberark.internal/api",
                protocol="REST / HTTPS",
                status="Connected",
                latency_ms=11.0,
                records_synced_count=420,
                health_details="Operational - Ephemeral Root Credential Rotation Active"
            ),

            # Zero Trust Architecture & Machine Identity
            SecurityConnector(
                connector_key="teleport",
                name="Teleport Zero Trust Access Plane",
                pillar="Secure Architecture",
                category="Zero Trust Access",
                tool_type="Open-Source",
                endpoint_url="https://teleport.internal:3080",
                protocol="gRPC / mTLS",
                status="Connected",
                latency_ms=7.8,
                records_synced_count=3420,
                health_details="Operational - JIT Bastion & Ephemeral mTLS Certificates Active"
            ),
            SecurityConnector(
                connector_key="vault",
                name="HashiCorp Vault Secrets Engine",
                pillar="Secure Architecture",
                category="Secrets & PKI",
                tool_type="Open-Source",
                endpoint_url="https://vault.internal:8200",
                protocol="REST / HTTPS",
                status="Connected",
                latency_ms=8.5,
                records_synced_count=4100,
                health_details="Operational - Dynamic Database & KMS Credential Issuance"
            ),

            # Vulnerability Management, CTEM & CAASM
            SecurityConnector(
                connector_key="defectdojo",
                name="DefectDojo Vulnerability & Exposure Hub",
                pillar="Offensive Security",
                category="Exposure Management",
                tool_type="Open-Source",
                endpoint_url="http://defectdojo.internal:8080",
                protocol="REST / HTTPS",
                status="Connected",
                latency_ms=10.5,
                records_synced_count=5280,
                health_details="Operational - Unified SAST/DAST/SCA Vulnerability Normalization"
            ),
            SecurityConnector(
                connector_key="wiz",
                name="Wiz Cloud Security (CNAPP / CSPM)",
                pillar="Secure Architecture",
                category="CNAPP / CSPM",
                tool_type="Enterprise / Cloud",
                endpoint_url="https://api.wiz.io/graphql",
                protocol="GraphQL / REST",
                status="Connected",
                latency_ms=18.0,
                records_synced_count=8900,
                health_details="Operational - Agentless Multi-Cloud Security Graph Active"
            ),
            SecurityConnector(
                connector_key="snyk",
                name="Snyk DevSecOps & Supply Chain Hub",
                pillar="GRC",
                category="Software Supply Chain",
                tool_type="Enterprise / Cloud",
                endpoint_url="https://api.snyk.io/v1",
                protocol="REST / Webhook",
                status="Connected",
                latency_ms=16.0,
                records_synced_count=3840,
                health_details="Operational - Real-Time SBOM & Package Dependency Triage"
            ),

            # Adversary Emulation & Offensive Tooling
            SecurityConnector(
                connector_key="caldera",
                name="MITRE Caldera Adversary Emulation",
                pillar="Offensive Security",
                category="Adversary Emulation",
                tool_type="Open-Source",
                endpoint_url="http://caldera.internal:8888",
                protocol="REST / HTTPS",
                status="Connected",
                latency_ms=12.0,
                records_synced_count=210,
                health_details="Operational - MITRE ATT&CK v16.1 Adversary Emulation Live"
            ),
            SecurityConnector(
                connector_key="atomic_red",
                name="Atomic Red Team (Red Canary)",
                pillar="Offensive Security",
                category="Detection Validation",
                tool_type="Open-Source",
                endpoint_url="https://atomic-runner.internal:8080",
                protocol="REST / CLI Orchestrator",
                status="Connected",
                latency_ms=9.8,
                records_synced_count=450,
                health_details="Operational - Automated TTP Execution & SOC Rule Validation"
            ),
            SecurityConnector(
                connector_key="nuclei_zap",
                name="OWASP ZAP & ProjectDiscovery Nuclei",
                pillar="Offensive Security",
                category="DAST & CVE Probing",
                tool_type="Open-Source",
                endpoint_url="http://scanner.internal:8090",
                protocol="REST / API",
                status="Connected",
                latency_ms=13.2,
                records_synced_count=1820,
                health_details="Operational - Continuous API Fuzzing & 1,420 YAML Templates"
            ),
            SecurityConnector(
                connector_key="openvas",
                name="OpenVAS Greenbone Community Edition",
                pillar="Offensive Security",
                category="Vulnerability Assessment",
                tool_type="Open-Source",
                endpoint_url="https://openvas.internal:9392",
                protocol="GMP / REST",
                status="Connected",
                latency_ms=14.5,
                records_synced_count=980,
                health_details="Operational - Full Infrastructure NVTs Scan Scheduled"
            ),

            # AI Security, Policy-as-Code & Post-Quantum Cryptography
            SecurityConnector(
                connector_key="ai_guardrails",
                name="Panthera AI Guardrail Shield (NeMo / Langfuse)",
                pillar="Secure Architecture",
                category="AI Agent Security",
                tool_type="Open-Source",
                endpoint_url="http://ai-guardrail.internal:8000",
                protocol="REST / gRPC",
                status="Connected",
                latency_ms=6.4,
                records_synced_count=1540,
                health_details="Operational - Sub-10ms Semantic Guardrails & Tool Sandboxing"
            ),
            SecurityConnector(
                connector_key="opa",
                name="Open Policy Agent (OPA / Rego Compiler)",
                pillar="Secure Architecture",
                category="Policy-as-Code",
                tool_type="Open-Source",
                endpoint_url="http://opa.internal:8181",
                protocol="REST / Rego Engine",
                status="Connected",
                latency_ms=5.1,
                records_synced_count=650,
                health_details="Operational - Central Policy-as-Code Compilation Active"
            ),
            SecurityConnector(
                connector_key="cloudflare",
                name="Cloudflare Zero Trust SASE & WAF",
                pillar="Secure Architecture",
                category="SASE / Edge Security",
                tool_type="Enterprise / Cloud",
                endpoint_url="https://api.cloudflare.com/client/v4",
                protocol="REST / HTTPS",
                status="Connected",
                latency_ms=17.5,
                records_synced_count=14200,
                health_details="Operational - Post-Quantum Hybrid TLS 1.3 Ingress & WAF Active"
            )
        ]
        db.add_all(connectors)
        db.commit()


    # 9. Seed Threat Models (STRIDE / OWASP Threat Dragon / Threagile)
    if db.query(ThreatModel).count() == 0:
        threat_models = [
            ThreatModel(
                model_code="TM-2027-01",
                title="B2B Payment Webhook Gateway & Settlement Engine",
                system_target="api.payment.internal (Microservices, Kafka & Postgres)",
                framework="STRIDE (OWASP Threat Dragon / Threagile)",
                stride_spoofing="Attacker impersonates foreign tenant ID via unsigned webhook headers.",
                stride_tampering="Tampering with transaction settlement amounts in transit.",
                stride_repudiation="Transactions lack non-repudiation cryptographic signatures.",
                stride_info_disclosure="Cleartext merchant financial data exposed in verbose error stacks.",
                stride_dos="Unthrottled reconciliation endpoint vulnerable to HTTP/2 DDoS flood.",
                stride_elevation_privilege="Insecure Direct Object Reference (BOLA/IDOR) allows cross-tenant access.",
                mitigation_controls="Enforce HMAC-SHA256 signature verification, OpenFGA tenant isolation, rate limiting at Cloudflare WAF, and TLS 1.3.",
                residual_risk_level="Low",
                author="Principal Security Architect"
            ),
            ThreatModel(
                model_code="TM-2027-02",
                title="Autonomous AI Customer Support & SOC Copilot Agent",
                system_target="AI-AGENT-GATEWAY (Granite / Claude LLM via Langfuse)",
                framework="STRIDE + OWASP Top 10 for LLM",
                stride_spoofing="Attacker injects hidden prompt payload pretending to be System Admin.",
                stride_tampering="RAG Vector DB poisoning via malicious document ingestion.",
                stride_repudiation="Agent tool invocations missing immutable audit trail.",
                stride_info_disclosure="System prompt extraction and internal API keys leakage.",
                stride_dos="Recursive tool calling loop exhausting inference token budget.",
                stride_elevation_privilege="Unrestricted tool execution executing shell commands on worker host.",
                mitigation_controls="Deploy Panthera AI Guardrails, enforce strict tool execution sandboxing, max action budget of 15 calls, and prompt injection shield.",
                residual_risk_level="Low",
                author="AI SecOps & Red Team"
            )
        ]
        db.add_all(threat_models)
        db.commit()


    # 10. Seed Offensive Tool Scans (Nmap, OpenVAS, OWASP ZAP, Nuclei, Nikto, Wireshark, Metasploit)
    if db.query(OffensiveToolScan).count() == 0:
        tool_scans = [
            OffensiveToolScan(
                scan_id="SCAN-NMAP-01",
                tool_name="Nmap Network Discovery",
                category="Network Recon",
                target="10.200.0.0/24 Core Subnet",
                status="Completed",
                findings_count=0,
                raw_output_summary="254 hosts scanned. Discovered 12 active services. Ports 80, 443, 3000, 8000 open. All management ports isolated.",
                telemetry_pushed_to_soc=True
            ),
            OffensiveToolScan(
                scan_id="SCAN-ZAP-01",
                tool_name="OWASP ZAP DAST Scanner",
                category="Web & API Security",
                target="https://api.payment.internal",
                status="Completed",
                findings_count=1,
                raw_output_summary="Active spidering completed. 1 CORS misconfiguration reported and exported to DefectDojo.",
                telemetry_pushed_to_soc=True
            ),
            OffensiveToolScan(
                scan_id="SCAN-NUCLEI-01",
                tool_name="ProjectDiscovery Nuclei",
                category="Targeted CVE Probing",
                target="https://panthera.internal",
                status="Completed",
                findings_count=0,
                raw_output_summary="1,420 templates executed. Zero critical RCEs found. PQC cipher readiness verified.",
                telemetry_pushed_to_soc=True
            ),
            OffensiveToolScan(
                scan_id="SCAN-OPENVAS-01",
                tool_name="OpenVAS / Greenbone Community Edition",
                category="Vulnerability Assessment",
                target="Core Infrastructure Tier 0",
                status="Completed",
                findings_count=2,
                raw_output_summary="Full NVTs scan completed. 2 Low risk SSL/TLS legacy ciphers flagged for Post-Quantum Cryptography upgrade.",
                telemetry_pushed_to_soc=True
            ),
            OffensiveToolScan(
                scan_id="SCAN-ZEEK-01",
                tool_name="Wireshark & Zeek NSM",
                category="Packet & Traffic Analysis",
                target="Core Network Tap (VLAN 100)",
                status="Completed",
                findings_count=0,
                raw_output_summary="Inspected 50,000 packets. TLS 1.3 negotiated on 100% of encrypted streams. Zero cleartext credentials detected.",
                telemetry_pushed_to_soc=True
            ),
            OffensiveToolScan(
                scan_id="SCAN-METASPLOIT-01",
                tool_name="Metasploit Framework & MITRE Caldera",
                category="Adversary Emulation & Validation",
                target="Staging EDR Agent",
                status="Completed",
                findings_count=1,
                raw_output_summary="Emulated T1059 (Execution). Wazuh SIEM triggered sub-second detection rule SIGMA-2027-01.",
                telemetry_pushed_to_soc=True
            )
        ]
        db.add_all(tool_scans)
        db.commit()


    # 11. Seed CSMA Core Layers (Identity Fabric, OCSF Telemetry, Policy-as-Code)
    if db.query(IdentityFabricNode).count() == 0:
        csma_nodes = [
            IdentityFabricNode(
                node_id="IDN-HUMAN-ANA",
                principal_name="ana.silva@panthera.sec",
                principal_type="Human",
                source_idp="Microsoft Entra ID + Keycloak OIDC",
                assigned_roles="Lead SecOps Engineer, Cloud Admin",
                entitlements_graph="ana.silva -> Entra ID (Passkey FIDO2) -> Teleport Bastion -> AWS Prod EKS -> S3 Core Banking",
                excessive_privilege_flag=False,
                risk_signal_score=8.5,
                caep_session_status="Active & Verified"
            ),
            IdentityFabricNode(
                node_id="IDN-HUMAN-CARLOS",
                principal_name="carlos.moraes@panthera.sec",
                principal_type="Human",
                source_idp="Okta Workforce Cloud + Keycloak",
                assigned_roles="Principal Security Architect, Red Team",
                entitlements_graph="carlos.moraes -> Okta (FIDO2 Hardware Key) -> Teleport JIT -> AWS KMS & Vault Tier 0",
                excessive_privilege_flag=False,
                risk_signal_score=6.0,
                caep_session_status="Active & Verified"
            ),
            IdentityFabricNode(
                node_id="IDN-AI-AGENT-01",
                principal_name="Panthera SOC Copilot Agent",
                principal_type="AI Agent",
                source_idp="Keycloak Workload IAM (mTLS + Token Binding)",
                assigned_roles="Autonomous Triage & Read-Only Threat Intel",
                entitlements_graph="AI-Agent-SOC -> Langfuse Gateway -> OpenCTI API -> Wazuh Alerts -> Sandbox Execution",
                excessive_privilege_flag=False,
                risk_signal_score=4.0,
                caep_session_status="Active & Verified"
            ),
            IdentityFabricNode(
                node_id="IDN-AI-AGENT-02",
                principal_name="Autonomous Onboarding LLM Agent",
                principal_type="AI Agent",
                source_idp="Panthera Workload IAM & HashiCorp Vault",
                assigned_roles="Customer Verification & Document Parsing",
                entitlements_graph="AI-Agent-Onboarding -> S3 Ingestion Bucket -> OCR Engine -> Core Postgres (Write Only)",
                excessive_privilege_flag=False,
                risk_signal_score=12.0,
                caep_session_status="Active & Verified"
            ),
            IdentityFabricNode(
                node_id="IDN-SERVICE-BILLING",
                principal_name="svc_billing_reconcile@internal",
                principal_type="Machine / Service Account",
                source_idp="Vault AppRole + Active Directory",
                assigned_roles="Database Write, Payment Gateway Webhook",
                entitlements_graph="svc_billing -> Active Directory -> Postgres DB (VLAN 100) -> AWS KMS",
                excessive_privilege_flag=True, # Flagged for CIEM review
                risk_signal_score=68.0,
                caep_session_status="Step-Up Required"
            ),
            IdentityFabricNode(
                node_id="IDN-WORKLOAD-K8S-INGRESS",
                principal_name="k8s_prod_ingress_controller@cluster",
                principal_type="Machine / Cloud Workload",
                source_idp="SPIFFE/SPIRE Identity & Teleport",
                assigned_roles="Cluster Ingress Routing, TLS Termination",
                entitlements_graph="k8s_ingress -> SPIRE Workload API -> Core Service Mesh -> Vault PKI",
                excessive_privilege_flag=False,
                risk_signal_score=5.5,
                caep_session_status="Active & Verified"
            )
        ]
        db.add_all(csma_nodes)
        db.commit()


    if db.query(OCSFSecurityEvent).count() == 0:
        ocsf_events = [
            OCSFSecurityEvent(
                event_id="OCSF-2027-0104",
                category_id=3,
                category_name="Identity & Access Activity",
                class_id=3002,
                class_name="Authentication / Access Control",
                raw_source_tool="Wazuh XDR + Microsoft Entra ID",
                normalized_json='{"category": "Identity", "class": "Auth", "severity": "High", "actor": "svc_billing", "target": "AUTH-DC-PROD-01", "schema": "OCSF v1.2"}',
                severity_id=4,
                cross_domain_correlated=True,
                actor_principal="svc_billing@internal",
                target_resource="AUTH-DC-PROD-01 (Kerberos TGS)"
            ),
            OCSFSecurityEvent(
                event_id="OCSF-2027-0105",
                category_id=1,
                category_name="System & AI Activity",
                class_id=1001,
                class_name="AI Agent Invocation Security",
                raw_source_tool="Panthera AI Guardrail Shield",
                normalized_json='{"category": "AI", "class": "Guardrail", "severity": "Medium", "actor": "External User", "target": "AI-AGENT-GATEWAY-02", "schema": "OCSF v1.2"}',
                severity_id=3,
                cross_domain_correlated=True,
                actor_principal="external.client@web",
                target_resource="AI-AGENT-GATEWAY-02 (Prompt Guardrail)"
            ),
            OCSFSecurityEvent(
                event_id="OCSF-2027-0106",
                category_id=4,
                category_name="Network Activity",
                class_id=4001,
                class_name="Network Traffic Flow / DDoS Mitigation",
                raw_source_tool="Cloudflare Zero Trust SASE + Zeek",
                normalized_json='{"category": "Network", "class": "Traffic", "severity": "Low", "actor": "185.220.101.44", "target": "API-GATEWAY-PUBLIC", "schema": "OCSF v1.2"}',
                severity_id=1,
                cross_domain_correlated=True,
                actor_principal="185.220.101.44 (Tor Exit Node)",
                target_resource="API-GATEWAY-PUBLIC (Cloudflare WAF Blocked)"
            ),
            OCSFSecurityEvent(
                event_id="OCSF-2027-0107",
                category_id=2,
                category_name="Vulnerability & Exposure Findings",
                class_id=2001,
                class_name="Exposure Finding Assessment",
                raw_source_tool="DefectDojo + CISA KEV Feed",
                normalized_json='{"category": "Vulnerability", "class": "Finding", "severity": "Critical", "cve": "CVE-2024-3400", "epss": 0.982, "schema": "OCSF v1.2"}',
                severity_id=5,
                cross_domain_correlated=True,
                actor_principal="CTEM Scanner",
                target_resource="EDGE-VPN-GATEWAY-BR-01"
            )
        ]
        db.add_all(ocsf_events)
        db.commit()


    if db.query(PolicyAsCodeRule).count() == 0:
        rego_rules = [
            PolicyAsCodeRule(
                policy_code="POL-OPA-001",
                name="Strict Zero Trust Conditional Access & Passkey Enforcement",
                description="Denies access to core banking and AI workloads unless the user authenticates with a phishing-resistant FIDO2 Passkey and a compliant device.",
                policy_language="Rego / OPA",
                declarative_code='package panthera.authz\ndefault allow = false\nallow if {\n  input.user.has_passkey == true\n  input.device.trust_score >= 80\n  input.device.is_compliant == true\n}',
                compiled_native_targets="Compiled to Microsoft Entra CA Policy + Teleport RBAC Role + Cloudflare Access Rule",
                enforcement_mode="Enforced",
                compliance_mappings="NIST CSF 2.0 PR.AA-01, ISO 27001 A.8.1",
                drift_detected=False
            ),
            PolicyAsCodeRule(
                policy_code="POL-OPA-002",
                name="Post-Quantum Cryptography Hybrid TLS 1.3 Ingress Gate",
                description="Mandates hybrid ML-KEM-768 key encapsulation for all external and cross-service ingress tunnels.",
                policy_language="Rego / OPA",
                declarative_code='package panthera.pqc\ndefault allow = false\nallow if {\n  input.tls_version >= 1.3\n  input.kem_algorithm in ["X25519MLKEM768", "ML-KEM-768"]\n}',
                compiled_native_targets="Compiled to Nginx Ingress TLS Profile + AWS CloudFront Cipher Suite",
                enforcement_mode="Enforced",
                compliance_mappings="NIST FIPS 203, NIS2 Article 21",
                drift_detected=False
            ),
            PolicyAsCodeRule(
                policy_code="POL-OPA-003",
                name="Continuous CAEP / SSF Session Drift & Device Compliance Rule",
                description="Automatically revokes active OIDC/SAML session tokens across all IdPs if device posture trust score falls below 80.",
                policy_language="Rego / OPA",
                declarative_code='package panthera.caep\ndefault revoke_session = false\nrevoke_session if {\n  input.device.trust_score < 80\n}\nrevoke_session if {\n  input.user.risk_level == "High"\n}',
                compiled_native_targets="Compiled to Entra ID CAEP Receiver + Keycloak WebAuthn + Teleport Session Watcher",
                enforcement_mode="Enforced",
                compliance_mappings="NIST CSF 2.0 PR.AA-02, DORA Article 16",
                drift_detected=False
            )
        ]
        db.add_all(rego_rules)
        db.commit()


    # 12. Seed GRC Risk Register (idempotent)
    if db.query(GRCRisk).count() == 0:
        risks = [
            GRCRisk(
                risk_code="RSK-2027-001",
                title="Exposição a Harvest-Now-Decrypt-Later em PKI Raiz RSA-4096",
                description="Certificados de longa duração e tráfego TLS crítico sem encapsulamento pós-quântico podem ser coletados hoje e decifrados futuramente.",
                category="Crypto/PQC",
                likelihood=3,
                impact=5,
                inherent_score=15.0,
                residual_score=8.0,
                risk_tier="High",
                treatment="Mitigate",
                status="In Treatment",
                linked_control_id="A.8.20",
                owner="Principal Security Architect",
                mitigation_plan="Concluir rollout híbrido X25519MLKEM768 no API Gateway e planejar migração da Root CA para ML-DSA-87."
            ),
            GRCRisk(
                risk_code="RSK-2027-002",
                title="RAG Poisoning & Prompt Injection em Agentes de IA Autônomos",
                description="Documentos maliciosos indexados no Vector DB podem sequestrar chamadas de ferramentas (tool calls) e exfiltrar dados internos.",
                category="AI Governance",
                likelihood=4,
                impact=4,
                inherent_score=16.0,
                residual_score=6.0,
                risk_tier="Medium",
                treatment="Mitigate",
                status="In Treatment",
                linked_control_id="DE.CM-01",
                owner="AI SecOps Lead",
                mitigation_plan="Manter Panthera AI Guardrails Shield ativo, sanitizar pipeline de ingestão RAG e impor max_action_budget <= 15."
            ),
            GRCRisk(
                risk_code="RSK-2027-003",
                title="Privilégios Excessivos em Conta de Serviço (svc_billing_reconcile)",
                description="Conta de máquina possui acesso de escrita amplo em banco de dados core e webhooks sem rotação efêmera completa.",
                category="Cyber Operational",
                likelihood=3,
                impact=4,
                inherent_score=12.0,
                residual_score=9.0,
                risk_tier="High",
                treatment="Mitigate",
                status="Open",
                linked_control_id="PR.AA-01",
                owner="IAM Lead",
                mitigation_plan="Migrar credenciais estáticas para HashiCorp Vault dynamic secrets e aplicar revisão CIEM trimestral."
            ),
            GRCRisk(
                risk_code="RSK-2027-004",
                title="Risco de Cadeia de Suprimentos em Dependências Críticas (NIS2/DORA)",
                description="Componentes open-source de terceiros sem verificação contínua de SBOM/assinatura podem introduzir vulnerabilidades críticas.",
                category="Third-Party",
                likelihood=3,
                impact=4,
                inherent_score=12.0,
                residual_score=5.0,
                risk_tier="Medium",
                treatment="Mitigate",
                status="In Treatment",
                linked_control_id="NIS2-ART-21",
                owner="GRC Vendor Risk",
                mitigation_plan="Integrar SBOM CycloneDX no Snyk/DefectDojo para 100% dos fornecedores Tier 1 e Tier 2."
            )
        ]
        db.add_all(risks)
        db.commit()


    # 13. Seed LGPD Controls (idempotent per control_id)
    lgpd_controls = [
        GRCControl(
            framework="LGPD (Lei 13.709/2018)",
            category="Segurança e Boas Práticas (Art. 46)",
            control_id="LGPD-ART-46",
            title="Medidas Técnicas e Administrativas de Proteção de Dados Pessoais",
            description="Adoção de controles de criptografia, controle de acesso Zero Trust, pseudonimização e monitoramento contínuo para prevenir acessos não autorizados.",
            status=ControlStatus.COMPLIANT.value,
            compliance_score=94.0,
            evidence_url="https://grc.internal/lgpd/art46-encryption-audit",
            evidence_notes="AES-256 + TLS 1.3 com preparação PQC e FIDO2 Passkeys em 100% dos acessos privilegiados.",
            assigned_owner="DPO & CISO",
            is_critical=True,
        ),
        GRCControl(
            framework="LGPD (Lei 13.709/2018)",
            category="Comunicação de Incidentes (Art. 48)",
            control_id="LGPD-ART-48",
            title="Plano de Notificação à ANPD e Titulares em Incidentes de Segurança",
            description="Procedimento documentado e testado para comunicar à ANPD e aos titulares em prazo razoável caso haja risco ou dano relevante envolvendo dados pessoais.",
            status=ControlStatus.COMPLIANT.value,
            compliance_score=90.0,
            evidence_url="https://grc.internal/lgpd/art48-anpd-playbook",
            evidence_notes="Playbook integrado ao SOAR com SLA de avaliação de impacto de dados em até 24h.",
            assigned_owner="DPO & SOC Lead",
            is_critical=True,
        ),
        GRCControl(
            framework="LGPD (Lei 13.709/2018)",
            category="Direitos dos Titulares & RIPD (Art. 18 / 38)",
            control_id="LGPD-ART-18",
            title="Atendimento aos Direitos dos Titulares e Relatório de Impacto (RIPD)",
            description="Fluxo automatizado para solicitação de acesso, correção, portabilidade, eliminação de dados e elaboração contínua do RIPD.",
            status=ControlStatus.PARTIAL.value,
            compliance_score=84.0,
            evidence_url="https://grc.internal/lgpd/ripd-2027",
            evidence_notes="Portal de titulares operacional; automação de descoberta de dados em bases legadas em andamento.",
            assigned_owner="Privacy Office",
            is_critical=False,
        ),
    ]
    added_lgpd = False
    for ctrl in lgpd_controls:
        if not db.query(GRCControl).filter(GRCControl.control_id == ctrl.control_id).first():
            db.add(ctrl)
            added_lgpd = True
    if added_lgpd:
        db.commit()


    # 14. Seed SASE & SSE Edge Policies
    if db.query(SaseEdgePolicy).count() == 0:
        db.add_all([
            SaseEdgePolicy(
                policy_code="SASE-SDWAN-01",
                component="SD-WAN",
                name="Smart Edge Tunneling & QoS para Filiais e Multi-Cloud",
                region_or_pop="SA-East (São Paulo / Curitiba PoPs)",
                target_scope="Branch Offices & Hybrid Cloud",
                enforcement_mode="Enforced",
                shadow_it_apps_detected=0,
                blocked_threats_24h=14,
                encrypted_inspection_pct=100.0,
                avg_latency_ms=11.4,
                status="Healthy",
            ),
            SaseEdgePolicy(
                policy_code="SSE-FWAAS-01",
                component="FWaaS",
                name="Cloud Firewall L7 com Microsegmentação de Egress",
                region_or_pop="Global Anycast PoPs",
                target_scope="Remote Workforce & VPC Workloads",
                enforcement_mode="Enforced",
                shadow_it_apps_detected=0,
                blocked_threats_24h=286,
                encrypted_inspection_pct=99.2,
                avg_latency_ms=9.8,
                status="Healthy",
            ),
            SaseEdgePolicy(
                policy_code="SSE-SWG-01",
                component="SWG",
                name="Secure Web Gateway com Inspeção TLS 1.3 & DLP Anti-Phishing",
                region_or_pop="SA-East / US-East PoPs",
                target_scope="Distributed Remote Users",
                enforcement_mode="Enforced",
                shadow_it_apps_detected=3,
                blocked_threats_24h=192,
                encrypted_inspection_pct=97.5,
                avg_latency_ms=15.2,
                status="Healthy",
            ),
            SaseEdgePolicy(
                policy_code="SSE-CASB-01",
                component="CASB",
                name="Cloud Access Security Broker (Shadow IT & SaaS Posture)",
                region_or_pop="SaaS API Inline + Out-of-Band",
                target_scope="M365, Google Workspace, Slack, GitHub, AI SaaS",
                enforcement_mode="Enforced",
                shadow_it_apps_detected=7,
                blocked_threats_24h=43,
                encrypted_inspection_pct=96.0,
                avg_latency_ms=18.0,
                status="Healthy",
            ),
            SaseEdgePolicy(
                policy_code="SSE-ZTNA-01",
                component="ZTNA",
                name="Zero Trust Network Access sem VPN Tradicional (App-Level)",
                region_or_pop="Teleport + Cloudflare Access",
                target_scope="Core Banking, Admin Consoles & AI Gateways",
                enforcement_mode="Enforced",
                shadow_it_apps_detected=0,
                blocked_threats_24h=31,
                encrypted_inspection_pct=100.0,
                avg_latency_ms=8.1,
                status="Healthy",
            ),
        ])
        db.commit()


    # 15. Seed DevSecOps & Shift-Left Pipeline Runs
    if db.query(DevSecOpsPipelineRun).count() == 0:
        db.add_all([
            DevSecOpsPipelineRun(
                run_id="DSO-SAST-001",
                repository="panthera/core-payment-api",
                branch="main",
                commit_sha="9a4f2c1",
                pipeline_stage="SAST",
                tool_name="Semgrep Pro / CodeQL",
                findings_critical=0,
                findings_high=0,
                findings_medium=2,
                findings_low=5,
                gate_status="Passed",
                raw_summary="Static analysis clean on critical rulesets (OWASP Top 10 / CWE-25).",
            ),
            DevSecOpsPipelineRun(
                run_id="DSO-SBOM-002",
                repository="panthera/core-payment-api",
                branch="main",
                commit_sha="9a4f2c1",
                pipeline_stage="SCA/SBOM",
                tool_name="Syft + Grype / Snyk",
                findings_critical=0,
                findings_high=1,
                findings_medium=3,
                findings_low=8,
                sbom_components_count=342,
                gate_status="Warning",
                raw_summary="CycloneDX SBOM signed with Cosign; 1 transitive high dependency queued for bump.",
            ),
            DevSecOpsPipelineRun(
                run_id="DSO-CONT-003",
                repository="panthera/ai-agent-gateway",
                branch="release/2027.2",
                commit_sha="4e7b8d0",
                pipeline_stage="Container",
                tool_name="Trivy Container Scanner",
                findings_critical=0,
                findings_high=0,
                findings_medium=1,
                findings_low=4,
                sbom_components_count=128,
                gate_status="Passed",
                raw_summary="Distroless non-root image verified with zero critical CVEs.",
            ),
            DevSecOpsPipelineRun(
                run_id="DSO-IAC-004",
                repository="panthera/cloud-terraform-infra",
                branch="main",
                commit_sha="c12e9aa",
                pipeline_stage="IaC",
                tool_name="Checkov / Tfsec",
                findings_critical=0,
                findings_high=0,
                findings_medium=2,
                findings_low=3,
                gate_status="Passed",
                raw_summary="KMS encryption, private subnets and least-privilege IAM policies verified.",
            ),
            DevSecOpsPipelineRun(
                run_id="DSO-SEC-005",
                repository="panthera/web-cockpit",
                branch="main",
                commit_sha="f01a6b3",
                pipeline_stage="Secrets",
                tool_name="Gitleaks / TruffleHog",
                findings_critical=0,
                findings_high=0,
                findings_medium=0,
                findings_low=0,
                gate_status="Passed",
                raw_summary="Zero leaked API keys, private certificates or credentials in Git history.",
            ),
        ])
        db.commit()


    # 16. Seed CTEM Assets (covering all 5 CTEM stages)
    if db.query(CTEMAsset).count() == 0:
        db.add_all([
            CTEMAsset(
                asset_code="AST-001",
                name="api.payment.internal (Core Settlement Gateway)",
                asset_type="API",
                environment="Production",
                exposure_surface="Internet-Facing",
                ctem_stage="Scoping",
                risk_score=48.0,
                open_exposures_count=1,
                owner="Payments Squad",
                source_tool="Amass + OWASP ZAP",
            ),
            CTEMAsset(
                asset_code="AST-002",
                name="edge-vpn-gateway-br-01",
                asset_type="Cloud Workload",
                environment="Hybrid",
                exposure_surface="Internet-Facing",
                ctem_stage="Validation",
                risk_score=74.0,
                open_exposures_count=1,
                owner="NetSec Team",
                source_tool="Subfinder + Nuclei",
            ),
            CTEMAsset(
                asset_code="AST-003",
                name="ai-agent-gateway-02 (LLM RAG Pipeline)",
                asset_type="AI Model",
                environment="Production",
                exposure_surface="Internal",
                ctem_stage="Prioritization",
                risk_score=62.0,
                open_exposures_count=2,
                owner="AI SecOps",
                source_tool="Wiz + AI Red Team",
            ),
            CTEMAsset(
                asset_code="AST-004",
                name="k8s-prod-eks-cluster",
                asset_type="Container",
                environment="Cloud",
                exposure_surface="Internal",
                ctem_stage="Discovery",
                risk_score=38.0,
                open_exposures_count=3,
                owner="Platform SRE",
                source_tool="Wiz CNAPP + Trivy",
            ),
            CTEMAsset(
                asset_code="AST-005",
                name="sec-vpn-ext-02 (FortiOS Legacy Edge)",
                asset_type="Server",
                environment="Production",
                exposure_surface="Internet-Facing",
                ctem_stage="Mobilization",
                risk_score=55.0,
                open_exposures_count=0,
                owner="Infra SecOps",
                source_tool="DefectDojo + OpenVAS",
            ),
        ])
        db.commit()


    # 17. Seed ITDR Threat Events (Human, API Key, Service Account, Bot, AI Agent)
    if db.query(ITDRThreatEvent).count() == 0:
        db.add_all([
            ITDRThreatEvent(
                event_code="ITDR-2027-01",
                identity_principal="svc_billing_reconcile@internal",
                identity_type="Service Account",
                threat_type="Kerberoasting / Excessive Privilege",
                severity="Critical",
                source_idp="Active Directory / Vault",
                source_ip="10.200.4.88",
                risk_score=91.0,
                response_status="Session Revoked",
                mitre_technique="T1558.003",
                details="Anomalous RC4 TGS ticket requests flagged and account rotated via Shuffle PB-02.",
            ),
            ITDRThreatEvent(
                event_code="ITDR-2027-02",
                identity_principal="api-key-partner-webhook-07",
                identity_type="API Key",
                threat_type="Shadow API Key Replay",
                severity="High",
                source_idp="API Gateway / Vault",
                source_ip="185.220.101.44",
                risk_score=84.0,
                response_status="Credential Rotated",
                mitre_technique="T1552.001",
                details="Key used from unapproved Tor exit IP; rotated automatically and IP blocked at WAF.",
            ),
            ITDRThreatEvent(
                event_code="ITDR-2027-03",
                identity_principal="ext.consultant@panthera.sec",
                identity_type="Human",
                threat_type="Impossible Travel",
                severity="High",
                source_idp="Microsoft Entra ID",
                source_ip="91.198.174.192",
                risk_score=78.0,
                response_status="Step-Up Triggered",
                mitre_technique="T1078.004",
                details="Login from São Paulo and Amsterdam within 12 minutes; Passkey FIDO2 step-up enforced.",
            ),
            ITDRThreatEvent(
                event_code="ITDR-2027-04",
                identity_principal="Panthera SOC Copilot Agent",
                identity_type="AI Agent",
                threat_type="Token Hijacking / Prompt Injection Attempt",
                severity="Medium",
                source_idp="Keycloak Workload IAM",
                source_ip="10.200.12.5",
                risk_score=44.0,
                response_status="Resolved",
                mitre_technique="T1059.006",
                details="Guardrail blocked indirect injection before any privileged tool execution.",
            ),
        ])
        db.commit()


    # 18. Seed Awareness Campaigns & Resilience/DR Tests
    if db.query(AwarenessCampaign).count() == 0:
        db.add_all([
            AwarenessCampaign(
                campaign_code="AWR-2027-Q1",
                title="Simulação Contínua de Phishing & Credential Harvesting",
                campaign_type="Phishing Simulation",
                target_department="All Employees",
                participants_count=420,
                completed_count=396,
                click_rate_pct=3.1,
                report_rate_pct=41.5,
                status="Completed",
            ),
            AwarenessCampaign(
                campaign_code="AWR-2027-AI",
                title="Treinamento Contra Engenharia Social com Deepfake / Vishing",
                campaign_type="Deepfake/Vishing",
                target_department="Finance & Executive Board",
                participants_count=65,
                completed_count=61,
                click_rate_pct=1.5,
                report_rate_pct=68.0,
                status="Completed",
            ),
            AwarenessCampaign(
                campaign_code="AWR-2027-LGPD",
                title="Reciclagem Obrigatória de Privacidade & Resposta LGPD",
                campaign_type="LGPD Privacy",
                target_department="Engineering, Product & Support",
                participants_count=240,
                completed_count=214,
                click_rate_pct=0.0,
                report_rate_pct=0.0,
                status="Active",
            ),
        ])
        db.commit()


    if db.query(ResilienceTest).count() == 0:
        db.add_all([
            ResilienceTest(
                test_code="RES-BKP-2027-01",
                title="Restauração de Backup Imutável (PostgreSQL Core Banking)",
                test_type="Immutable Backup Restore",
                target_system="PostgreSQL Primary Cluster",
                backup_immutable=True,
                air_gapped=True,
                rto_target_minutes=60,
                rto_actual_minutes=38,
                rpo_target_minutes=15,
                rpo_actual_minutes=7,
                result="Passed",
                findings_notes="Checksum verificado e restauração WORM/Object-Lock concluída abaixo do RTO.",
            ),
            ResilienceTest(
                test_code="RES-RAN-2027-02",
                title="Simulado de Ransomware & Isolamento de Rede (Tabletop + Live)",
                test_type="Ransomware Drill",
                target_system="Corporate Active Directory & File Shares",
                backup_immutable=True,
                air_gapped=True,
                rto_target_minutes=120,
                rto_actual_minutes=92,
                rpo_target_minutes=30,
                rpo_actual_minutes=15,
                result="Passed",
                findings_notes="Playbook SOAR isolou hosts simulados em 4.8s; KRBTGT reset validado.",
            ),
            ResilienceTest(
                test_code="RES-DR-2027-03",
                title="Failover Multi-Região Disaster Recovery (API Gateway & IAM)",
                test_type="DR Failover",
                target_system="API Gateway + Keycloak Cluster",
                backup_immutable=True,
                air_gapped=False,
                rto_target_minutes=30,
                rto_actual_minutes=22,
                rpo_target_minutes=5,
                rpo_actual_minutes=3,
                result="Passed",
                findings_notes="DNS Anycast e replicação de sessão redirecionados com impacto mínimo.",
            ),
        ])
        db.commit()


    # 19. Seed SoD Roles & Additional Users (idempotent per key)
    role_meta = [
        ("admin", "IAM / Platform Admin", "Administração global de usuários, regras, conectores e configurações.", "Security Platform", ""),
        ("ciso_grc", "CISO / Executive & GRC", "Governança, riscos, conformidade (NIST/ISO/DORA/LGPD), cultura, resiliência e briefings executivos.", "Executive Security", "red_team_offensive,blue_team_soc"),
        ("grc_auditor", "Independent Internal Auditor", "Auditoria independente e leitura integral de todos os domínios e trilha hash-chain (SoD: somente leitura).", "Internal Audit", "blue_team_soc,red_team_offensive,security_architect"),
        ("blue_team_soc", "Blue Team / SOC Operator", "Monitoramento XDR/SIEM, incidentes, playbooks SOAR, ITDR, regras Sigma e escalonamento ITSM.", "SecOps / SOC", "red_team_offensive,grc_auditor,ciso_grc"),
        ("red_team_offensive", "Red Team / CTEM Specialist", "Pentest, emulação MITRE ATT&CK v16.1, gestão CTEM/KEV/EPSS, STRIDE e DevSecOps.", "Offensive Security", "blue_team_soc,grc_auditor,ciso_grc"),
        ("security_architect", "Security Architect (Zero Trust / SASE / PQC)", "Arquitetura Zero Trust, SASE/SSE, AI Guardrails, PQC e políticas OPA/CSMA.", "Security Architecture", "grc_auditor"),
        ("it_ops_peer", "IT Ops / Business Peer", "Pares de TI, Cloud e Negócios: acompanhamento de tickets ITSM e remediações atribuídas.", "IT & Business", ""),
        ("viewer", "Executive Viewer (Read-Only)", "Visualização consolidada somente leitura de postura e conformidade.", "Leadership", ""),
    ]
    added_roles = False
    for rk, dname, desc, dept, incomp in role_meta:
        if not db.query(RoleDefinition).filter(RoleDefinition.role_key == rk).first():
            perms = ROLE_PERMISSIONS.get(UserRole(rk), ["dashboard:read"])
            db.add(RoleDefinition(
                role_key=rk,
                display_name=dname,
                description=desc,
                permissions_csv=",".join(perms),
                incompatible_roles_csv=incomp,
                department_scope=dept,
                is_system=True,
            ))
            added_roles = True
    if added_roles:
        db.commit()


    extra_users = [
        ("auditor@panthera.sec", "auditor_lead", "Internal Compliance Auditor", "grc_auditor", "Internal Audit"),
        ("itops@panthera.sec", "it_ops_peer", "IT Operations Peer Lead", "it_ops_peer", "IT Operations"),
    ]
    default_pwd_extra = get_password_hash("PantheraSec2027!")
    added_u = False
    for email, uname, fname, role, dept in extra_users:
        if not db.query(User).filter(User.username == uname).first():
            db.add(User(
                email=email,
                username=uname,
                full_name=fname,
                hashed_password=default_pwd_extra,
                role=role,
                department=dept,
                preferred_language="pt-BR",
                timezone="America/Sao_Paulo",
                is_active=True,
                mfa_enabled=True,
                passkey_registered=True,
            ))
            added_u = True
    if added_u:
        db.commit()


    # 20. Seed Notification Channels & Stakeholder Dispatch History
    if db.query(NotificationChannel).count() == 0:
        db.add_all([
            NotificationChannel(
                channel_key="exec_email_board",
                name="Diretoria & Comitê de Riscos (Email)",
                channel_type="Email",
                target_audience="Executive / Board",
                endpoint_or_address="board-security@panthera.sec",
                min_severity="High",
                is_active=True,
                total_dispatched=4,
            ),
            NotificationChannel(
                channel_key="it_ops_teams",
                name="Microsoft Teams — Operações de TI & Cloud",
                channel_type="Teams",
                target_audience="IT Operations",
                endpoint_or_address="https://outlook.office.com/webhook/panthera-itops",
                min_severity="Medium",
                is_active=True,
                total_dispatched=18,
            ),
            NotificationChannel(
                channel_key="eng_slack_devsecops",
                name="Slack #sec-remediation (Engenharia & DevOps)",
                channel_type="Slack",
                target_audience="Engineering / DevOps",
                endpoint_or_address="https://hooks.slack.com/services/panthera/devsecops",
                min_severity="Medium",
                is_active=True,
                total_dispatched=27,
            ),
            NotificationChannel(
                channel_key="dpo_legal_email",
                name="DPO & Jurídico — Notificações LGPD (Email)",
                channel_type="Email",
                target_audience="Legal / DPO",
                endpoint_or_address="dpo-privacy@panthera.sec",
                min_severity="High",
                is_active=True,
                total_dispatched=3,
            ),
            NotificationChannel(
                channel_key="soc_pagerduty",
                name="PagerDuty Plantão SOC 24x7",
                channel_type="PagerDuty",
                target_audience="SOC",
                endpoint_or_address="https://events.pagerduty.com/v2/enqueue",
                min_severity="Critical",
                is_active=True,
                total_dispatched=6,
            ),
        ])
        db.commit()


    if db.query(DispatchMessage).count() == 0:
        db.add(DispatchMessage(
            dispatch_code="DSP-2027-01",
            template_key="exec_briefing",
            subject="Resumo Executivo de Postura Cibernética — Q1 2027",
            body="Postura CSMA em nível saudável, 9/9 critérios estratégicos ativos e conformidade LGPD/NIST/ISO/DORA monitorada.",
            severity="Info",
            target_audience="Executive / Board",
            channels_sent="Diretoria & Comitê de Riscos (Email)",
            language="pt-BR",
            status="Delivered",
            sent_by="ciso_lead",
        ))
        db.commit()


    # 21. Seed ITSM Integrations & Tickets
    if db.query(ITSMIntegration).count() == 0:
        db.add_all([
            ITSMIntegration(
                integration_key="servicenow_prod",
                provider="ServiceNow",
                name="ServiceNow Enterprise ITSM / SecOps",
                instance_url="https://panthera.service-now.com",
                project_or_queue="SIR-SECOPS",
                auth_type="OAuth 2.0",
                token_masked="sn_••••••9f2",  # noqa: S106
                auto_create_for_critical=True,
                auto_create_for_kev=True,
                bidirectional_sync=True,
                status="Connected",
                tickets_synced_count=142,
            ),
            ITSMIntegration(
                integration_key="jira_sm_eng",
                provider="Jira SM",
                name="Jira Service Management (Engenharia & DevOps)",
                instance_url="https://panthera.atlassian.net",
                project_or_queue="SECDEV",
                auth_type="API Token",
                token_masked="jsm••••••4a1",  # noqa: S106
                auto_create_for_critical=True,
                auto_create_for_kev=True,
                bidirectional_sync=True,
                status="Connected",
                tickets_synced_count=89,
            ),
            ITSMIntegration(
                integration_key="glpi_infra",
                provider="GLPI",
                name="GLPI Service Desk (Infraestrutura On-Prem)",
                instance_url="https://glpi.internal/apirest.php",
                project_or_queue="INFRA-SEC",
                auth_type="App-Token / User-Token",
                token_masked="glp••••••c7e",  # noqa: S106
                auto_create_for_critical=False,
                auto_create_for_kev=False,
                bidirectional_sync=True,
                status="Connected",
                tickets_synced_count=34,
            ),
        ])
        db.commit()


    if db.query(ITSMTicket).count() == 0:
        db.add_all([
            ITSMTicket(
                ticket_key="SN-001042",
                external_id="SIR-SECOPS-1042",
                integration_key="servicenow_prod",
                provider="ServiceNow",
                title="Contenção e Reset KRBTGT — Kerberoasting (INC-2027-0104)",
                description="Ticket sincronizado automaticamente com o incidente crítico no Domain Controller AUTH-DC-PROD-01.",
                priority="Critical",
                status="In Progress",
                ticket_type="Security Incident",
                assigned_team="IT Operations / IAM",
                assignee="it_ops_peer",
                linked_resource_type="INCIDENT",
                linked_resource_id="INC-2027-0104",
                sla_target="2h",
                created_by="blue_team_lead",
            ),
            ITSMTicket(
                ticket_key="JSM-202708",
                external_id="SECDEV-408",
                integration_key="jira_sm_eng",
                provider="Jira SM",
                title="Remediação de Prompt Injection Indireto (PT-2027-002 / AI RAG)",
                description="Aplicar sanitização na ingestão do Vector DB e validar reteste com Red Team.",
                priority="High",
                status="Pending Peer",
                ticket_type="Vulnerability Remediation",
                assigned_team="AI Engineering Squad",
                assignee="dev_lead",
                linked_resource_type="PENTEST_FINDING",
                linked_resource_id="PT-2027-002",
                sla_target="48h",
                created_by="red_team_lead",
            ),
            ITSMTicket(
                ticket_key="GLPI-00019",
                external_id="INFRA-SEC-19",
                integration_key="glpi_infra",
                provider="GLPI",
                title="Planejamento de Migração Root CA para ML-DSA-87 (PQC)",
                description="Janela de mudança para atualização criptográfica pós-quântica em ambiente de homologação.",
                priority="Medium",
                status="Open",
                ticket_type="Change Request",
                assigned_team="Infrastructure / PKI",
                assignee="pki_owner",
                linked_resource_type="PQC_ASSET",
                linked_resource_id="PKI-ROOT-CA-CERT",
                sla_target="15d",
                created_by="sec_architect",
            ),
        ])
        db.commit()

    # 22. Seed 8 Specialized Autonomous Security Agents (idempotent per agent_code)
    agent_seeds = [
        AutonomousSecurityAgent(
            agent_code="AGT-GRC-01",
            name="GRC & LGPD Governance Agent",
            security_function="GRC / Compliance & LGPD",
            bound_role="ciso_grc",
            description="Monitora continuamente NIST CSF 2.0, ISO/IEC 27001, NIS2/DORA, LGPD e Risk Register; dispara briefings executivos automáticos.",
            mode="co_pilot",
            max_actions_per_cycle=3,
            requires_human_approval=False,
            schedule_interval_minutes=60,
            capabilities_csv="Compliance Drift,Risk Triage,Executive Briefing,LGPD Readiness",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-BLUE-01",
            name="Blue Team / XDR Autonomous Agent",
            security_function="Defensive Security / XDR & SOAR",
            bound_role="blue_team_soc",
            description="Tria incidentes XDR críticos/altos, aciona playbooks SOAR de contenção e abre tickets no ServiceNow para TI.",
            mode="autonomous",
            max_actions_per_cycle=5,
            requires_human_approval=False,
            schedule_interval_minutes=5,
            capabilities_csv="XDR Triage,SOAR Containment,ServiceNow Escalation,MITRE Mapping",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-ITDR-01",
            name="ITDR & Identity Fabric Agent",
            security_function="Identity Security (Human, API, Bot, AI)",
            bound_role="blue_team_soc",
            description="Detecta privilégios excessivos (CIEM) e ameaças a identidades humanas e de máquina; aciona Step-Up/Revogação CAEP.",
            mode="autonomous",
            max_actions_per_cycle=5,
            requires_human_approval=False,
            schedule_interval_minutes=5,
            capabilities_csv="CIEM Monitoring,CAEP Revocation,API/Bot Protection,Step-Up MFA",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-RED-01",
            name="Red Team / CTEM Exposure Agent",
            security_function="Offensive Security & CTEM",
            bound_role="red_team_offensive",
            description="Prioriza CVEs CISA KEV + EPSS, rastreia achados de pentest aguardando reteste e escala correções críticas via Jira SM.",
            mode="autonomous",
            max_actions_per_cycle=5,
            requires_human_approval=False,
            schedule_interval_minutes=30,
            capabilities_csv="CISA KEV Triage,EPSS Prioritization,Jira Remediation,Retest Tracking",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-SASE-01",
            name="Zero Trust & SASE/SSE Agent",
            security_function="Zero Trust & Cloud Edge",
            bound_role="security_architect",
            description="Audita políticas Zero Trust e SASE/SSE (SD-WAN/FWaaS/SWG/CASB/ZTNA), alerta Shadow IT e bloqueia dispositivos não conformes.",
            mode="autonomous",
            max_actions_per_cycle=4,
            requires_human_approval=False,
            schedule_interval_minutes=15,
            capabilities_csv="Zero Trust Enforcement,Shadow IT CASB,Device Posture Block,SASE Health",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-DSO-01",
            name="DevSecOps Shift-Left Agent",
            security_function="DevSecOps / CI-CD & SBOM",
            bound_role="red_team_offensive",
            description="Monitora gates SAST/SCA/SBOM/Container/IaC/Secrets; abre tickets de correção automaticamente para gates bloqueados.",
            mode="autonomous",
            max_actions_per_cycle=5,
            requires_human_approval=False,
            schedule_interval_minutes=10,
            capabilities_csv="SARIF Triage,SBOM CVEs,Gate Enforcement,Dev Team Tickets",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-ARCH-01",
            name="AI Guardrails & PQC Crypto Agent",
            security_function="AI Security & Post-Quantum Crypto",
            bound_role="security_architect",
            description="Restaura guardrails/sandbox em agentes de IA com desvio e acompanha migração pós-quântica NIST FIPS 203/204/205.",
            mode="autonomous",
            max_actions_per_cycle=4,
            requires_human_approval=False,
            schedule_interval_minutes=15,
            capabilities_csv="Guardrail Self-Heal,Sandbox Enforcement,PQC Tracking,FIPS 203/204",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-RES-01",
            name="Culture, Resilience & Audit Agent",
            security_function="Resilience, Awareness & Audit",
            bound_role="grc_auditor",
            description="Agente independente (somente leitura / SoD): verifica cadeia SHA-256, conflitos SoD, backups imutáveis, RTO/RPO e phishing.",
            mode="co_pilot",
            max_actions_per_cycle=3,
            requires_human_approval=True,
            schedule_interval_minutes=60,
            capabilities_csv="SHA-256 Integrity,SoD Verification,Backup Immutability,Phishing KPIs",
        ),
        # 6 ITSM Team Agents (divided by IT function)
        AutonomousSecurityAgent(
            agent_code="AGT-ITSM-SD-01",
            name="ITSM Service Desk & Triagem N1",
            security_function="ITSM • Service Desk N1",
            bound_role="it_ops_peer",
            description="Classifica tickets abertos automaticamente, define SLA por severidade e roteia para a fila correta (SOC, Infra, Rede, IAM ou Dev).",
            mode="autonomous",
            max_actions_per_cycle=8,
            requires_human_approval=False,
            schedule_interval_minutes=5,
            capabilities_csv="Auto-Triage,Smart Routing,SLA Tagging,Queue Balancing",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-ITSM-IAM-02",
            name="ITSM IAM & Acessos (Helpdesk)",
            security_function="ITSM • IAM & Acessos",
            bound_role="it_ops_peer",
            description="Desbloqueia contas com falhas de login, valida postura MFA/Passkey e resolve chamados de acesso de baixo risco.",
            mode="autonomous",
            max_actions_per_cycle=6,
            requires_human_approval=False,
            schedule_interval_minutes=10,
            capabilities_csv="Account Unlock,MFA Check,Access Requests,Lockout Reset",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-ITSM-INFRA-03",
            name="ITSM Infraestrutura, Cloud & SRE",
            security_function="ITSM • Infra & Cloud SRE",
            bound_role="it_ops_peer",
            description="Correlaciona chamados de servidor/backup/cloud com testes DR (RTO/RPO) e abre remediações para falhas de resiliência.",
            mode="autonomous",
            max_actions_per_cycle=5,
            requires_human_approval=False,
            schedule_interval_minutes=15,
            capabilities_csv="DR Health Check,Cloud Tickets,RTO/RPO Audit,Backup Restore",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-ITSM-NET-04",
            name="ITSM Redes, Firewall & SASE",
            security_function="ITSM • Redes & SASE",
            bound_role="it_ops_peer",
            description="Monitora latência SASE/PoPs, diagnostica chamados de VPN/DNS/firewall e roteia anomalias de borda.",
            mode="autonomous",
            max_actions_per_cycle=5,
            requires_human_approval=False,
            schedule_interval_minutes=10,
            capabilities_csv="SASE Latency,VPN/DNS Diagnostics,Edge Routing,Firewall Ops",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-ITSM-CHG-05",
            name="ITSM Gestão de Mudanças & Patches (CAB)",
            security_function="ITSM • Change & Patch CAB",
            bound_role="it_ops_peer",
            description="Encerra automaticamente tickets de CVE quando marcados 'Fix Verified' e acompanha aprovações de mudança.",
            mode="autonomous",
            max_actions_per_cycle=6,
            requires_human_approval=False,
            schedule_interval_minutes=20,
            capabilities_csv="Auto-Close Verified CVEs,CAB Checks,Patch Correlation,Gate Check",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-ITSM-SLA-06",
            name="ITSM Guardião de SLA & Escalonamento",
            security_function="ITSM • SLA & Escalation",
            bound_role="it_ops_peer",
            description="Audita aging de todos os tickets abertos, detecta violações de SLA e dispara escalonamento automático para pares de TI.",
            mode="autonomous",
            max_actions_per_cycle=5,
            requires_human_approval=False,
            schedule_interval_minutes=10,
            capabilities_csv="SLA Monitoring,Aging Audit,Auto Escalation,Peer Alerts",
        ),
        # 4 Developer Code Evaluation & Automated Remediation Agents
        AutonomousSecurityAgent(
            agent_code="AGT-DEV-SAST-01",
            name="Dev Revisor SAST & OWASP Top 10",
            security_function="Dev • SAST & Code Review",
            bound_role="red_team_offensive",
            description="Avalia código Python/JS/TS/Dockerfile/IaC para SQLi, XSS, Command Injection, TLS fraco, desserialização insegura e CWEs.",
            mode="autonomous",
            max_actions_per_cycle=5,
            requires_human_approval=False,
            schedule_interval_minutes=15,
            capabilities_csv="OWASP Top 10,CWE Detection,Score Posture,PR Gate",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-DEV-FIX-02",
            name="Dev Auto-Fix & Remediação de Código",
            security_function="Dev • Auto-Fix & Patch Diff",
            bound_role="red_team_offensive",
            description="Aplica correções automáticas seguras no código-fonte e gera patches unified-diff prontos para commit/PR.",
            mode="autonomous",
            max_actions_per_cycle=6,
            requires_human_approval=False,
            schedule_interval_minutes=15,
            capabilities_csv="Auto-Patch,Unified Diff,CWE Remediation,Score Uplift",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-DEV-SEC-03",
            name="Dev Guardião de Secrets & SCA/SBOM",
            security_function="Dev • Secrets & Supply Chain",
            bound_role="red_team_offensive",
            description="Detecta credenciais hardcoded, ausência de SBOM CycloneDX e dependências críticas, abrindo tickets de remediação.",
            mode="autonomous",
            max_actions_per_cycle=5,
            requires_human_approval=False,
            schedule_interval_minutes=20,
            capabilities_csv="Secret Scanning,SBOM Verification,SCA Alerts,Jira Dev Tickets",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-DEV-IAC-04",
            name="Dev Hardening Containers, IaC & PR Gate",
            security_function="Dev • Containers & IaC",
            bound_role="security_architect",
            description="Valida execução não-root em Dockerfiles, permissões mínimas e gates de Container/IaC/DAST antes do merge em produção.",
            mode="co_pilot",
            max_actions_per_cycle=4,
            requires_human_approval=False,
            schedule_interval_minutes=30,
            capabilities_csv="Dockerfile Hardening,Non-Root Check,IaC Gate,Least Privilege",
        ),
        # 4 Cloud Hyperscaler & Infrastructure Provisioning Operators
        AutonomousSecurityAgent(
            agent_code="AGT-OPS-AWS-01",
            name="Operador Cloud AWS & Multi-Cloud Landing Zone",
            security_function="Ops • AWS & Landing Zone",
            bound_role="security_architect",
            description="Provisiona e audita Landing Zones seguras (SCP, IAM menor privilégio, KMS CMK, VPC, GuardDuty e S3 privado).",
            mode="co_pilot",
            max_actions_per_cycle=4,
            requires_human_approval=True,
            schedule_interval_minutes=30,
            capabilities_csv="AWS Landing Zone,SCP Guardrails,IAM Hardening,KMS/S3 Zero Public",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-OPS-AZG-02",
            name="Operador Cloud Azure, GCP & OCI Provisioning",
            security_function="Ops • Azure/GCP/OCI",
            bound_role="security_architect",
            description="Aplica políticas organizacionais, Private Endpoints, Defender/SCC e CMEK em múltiplos hyperscalers.",
            mode="co_pilot",
            max_actions_per_cycle=4,
            requires_human_approval=True,
            schedule_interval_minutes=30,
            capabilities_csv="Azure RBAC,GCP Org Policies,OCI Cloud Guard,Private Endpoints",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-OPS-K8S-03",
            name="Operador Infra Kubernetes, Terraform & IaC",
            security_function="Ops • K8s & IaC",
            bound_role="security_architect",
            description="Gerencia provisionamento declarativo (Terraform/OpenTofu/Helm), Pod Security restricted e NetworkPolicies.",
            mode="co_pilot",
            max_actions_per_cycle=4,
            requires_human_approval=False,
            schedule_interval_minutes=20,
            capabilities_csv="Kubernetes Hardening,NetworkPolicies,Terraform/OpenTofu,OPA Gate",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-OPS-FIN-04",
            name="Operador SRE, Capacidade & FinOps Cloud",
            security_function="Ops • SRE & FinOps",
            bound_role="it_ops_peer",
            description="Otimiza custos de nuvem/SIEM (Hot/Warm/Cold), monitora SLOs, rightsizing e janelas seguras de DR/mudança.",
            mode="autonomous",
            max_actions_per_cycle=4,
            requires_human_approval=False,
            schedule_interval_minutes=60,
            capabilities_csv="FinOps Rightsizing,SLO Monitoring,Hot/Warm/Cold Tiering,DR Readiness",
        ),
        # 4 New Specialized Autonomous Agents (v=2027.26 — Global Reg, SBOM Integrity, CUI/AI Boundary, Threat Hunting)
        AutonomousSecurityAgent(
            agent_code="AGT-REG-01",
            name="Sentinela Regulatório Global & Evolução",
            security_function="Global Regulatory Drift",
            bound_role="ciso_grc",
            description="Monitora linhas de base globais (BR/US/EU/UK/APAC/GLOBAL), sinaliza normas Upcoming/Updated e SLAs críticos (6h CERT-In, 3d ANPD, 24h NIS2, 72h DFARS).",
            mode="co_pilot",
            max_actions_per_cycle=5,
            requires_human_approval=False,
            schedule_interval_minutes=60,
            capabilities_csv="Regulatory Drift,Evolution Timeline,Notification SLAs,Baseline Sync",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-SBOM-01",
            name="Verificador de SBOM Assinado & Supply Chain",
            security_function="Supply Chain & Provenance",
            bound_role="red_team_offensive",
            description="Audita assinaturas criptográficas (Ed25519/ECDSA/RSA/Cosign) em SBOMs e pipelines CI/CD, bloqueando artefatos adulterados e abrindo tickets críticos.",
            mode="autonomous",
            max_actions_per_cycle=6,
            requires_human_approval=False,
            schedule_interval_minutes=15,
            capabilities_csv="SBOM Verification,Cosign/Ed25519,Tamper Blocking,SLSA Provenance",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-CUI-01",
            name="Guardião CUI / ITAR & Fronteira de IA",
            security_function="Sovereign Data & AI Boundary",
            bound_role="security_architect",
            description="Fiscaliza lotes CUI/Restricted e impede que provedores de IA externos não-soberanos ultrapassem o teto de classificação definido.",
            mode="autonomous",
            max_actions_per_cycle=5,
            requires_human_approval=False,
            schedule_interval_minutes=15,
            capabilities_csv="CUI/Restricted Guard,ITAR/EAR Boundary,AI Data Ceiling,Air-Gap Audit",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-HUNT-01",
            name="Caçador de Ameaças & Triagem Forense",
            security_function="Threat Hunting & Correlation",
            bound_role="blue_team_soc",
            description="Correlaciona eventos OCSF, ameaças ITDR e indicadores de Threat Intel (IOCs) para identificar cadeias de ataque multi-estágio.",
            mode="co_pilot",
            max_actions_per_cycle=6,
            requires_human_approval=False,
            schedule_interval_minutes=10,
            capabilities_csv="OCSF Hunting,ITDR Correlation,IOC Matching,MITRE ATT&CK Triage",
        ),
        AutonomousSecurityAgent(
            agent_code="AGT-ASSET-TEST-01",
            name="Auditor Universal de Ativos (Multi-Cloud & On-Prem)",
            security_function="Asset Testing & Hardening Verification",
            bound_role="security_architect",
            description="Reconcilia ativos de qualquer hyperscaler/on-prem/OT, descobre serviços expostos, executa 8 testes defensivos não-destrutivos e gera guias P0–P3 de remediação e hardening.",
            mode="co_pilot",
            max_actions_per_cycle=10,
            requires_human_approval=False,
            schedule_interval_minutes=30,
            capabilities_csv="Asset Reconciliation,Service Discovery,Multi-Cloud Test,CIS Hardening Guide",
        ),
    ]
    added_agents = False
    for ag in agent_seeds:
        if not db.query(AutonomousSecurityAgent).filter(AutonomousSecurityAgent.agent_code == ag.agent_code).first():
            db.add(ag)
            added_agents = True
    if added_agents:
        db.commit()

    # 23. Seed Panthera Academy interactive courses (10 courses)
    seed_academy_courses(db)

    # 24. Seed multi-company & cross-sector portfolio (all 6 categories & 12 sectors aligned with UN ISIC Rev. 4 / GICS)
    seed_organizations(db)

    # 25. Idempotent global data freshness & credibility upgrade (real CISA KEV CVEs, safe reference IoCs, GRC, Sigma/KQL, STRIDE, alerts)
    from app.services.data_refresh_service import refresh_and_upgrade_platform_data
    refresh_and_upgrade_platform_data(db)

    # 26. Seed Dual-Control / 4-Eyes Maker-Checker approval queue
    seed_approval_requests(db)

    # 27. Reconcile unified cloud/hybrid/on-prem asset inventory on first boot
    if db.query(ReconciledAsset).count() == 0:
        reconcile_all_assets(db, actor="auto_boot", role="system")

    # 28. Executive demo showcase enrichment (operation profiles, AI bindings, signed ingestions, academy, flagship incidents)
    from app.services.demo_showcase_seed import seed_demo_showcase
    seed_demo_showcase(db)

    # 29. Enterprise IAM lifecycle seed (SSO/SCIM IdPs, granular overrides, async jobs, session records)
    from app.services.iam_lifecycle_service import seed_iam_lifecycle
    seed_iam_lifecycle(db)
