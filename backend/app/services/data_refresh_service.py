"""Global Data Freshness, Credibility Remediation & Multi-Sector Seed Enrichment Service (v2027.34).

Idempotently upgrades existing SQLite/PostgreSQL databases without losing operator data:
- Fixes legacy credibility issues (empty SHA-256 hash, mislabeled Tor exit relay, fictional CVE-2026-9912, MITRE v20 label).
- Enriches Exposure Management with documented CISA KEV vulnerabilities.
- Enriches Threat Intel IoCs with clearly labeled safe reference indicators (no dangerous live malware hashes or false attribution).
- Enriches GRC Controls across NIST CSF 2.0, ISO/IEC 27001:2022, CMMC 2.0 / NIST 800-171, BACEN 4.893, DORA, NIS2, CRA, AI Act & LGPD.
- Enriches Sigma / KQL / YARA Detection Rules mapped to MITRE ATT&CK v16.1 technique IDs.
- Enriches STRIDE Threat Models, Pentest Findings, and offline reference Regulatory Alerts.
"""

import datetime
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.core.time_utils import utc_now_naive
from app.models.defensive import DetectionRule, ThreatIntelIndicator
from app.models.grc import ControlStatus, GRCControl
from app.models.offensive import AdversaryEmulationRun, ExposureVulnerability, PentestFinding
from app.models.regulatory import RegulatoryAlert
from app.models.threat_modeling import ThreatModel

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

CURATED_IOCS: List[Dict[str, Any]] = [
    {
        "ioc_type": "IP",
        "value": "198.51.100.42",
        "threat_actor": "Reference / APT29 Simulation (RFC 5737 TEST-NET-2)",
        "confidence_score": 92.0,
        "source_feed": "Panthera Reference Intel Pack (Safe Lab)",
        "tags": "Reference, C2-Sim, RFC5737, TLS-Beacon",
        "is_blocked": True,
    },
    {
        "ioc_type": "IP",
        "value": "203.0.113.77",
        "threat_actor": "Reference / Volt Typhoon LOTL Drill (RFC 5737 TEST-NET-3)",
        "confidence_score": 94.0,
        "source_feed": "Panthera Reference Intel Pack (Safe Lab)",
        "tags": "Reference, OT-Scan, RFC5737, Living-off-the-Land",
        "is_blocked": True,
    },
    {
        "ioc_type": "IP",
        "value": "192.0.2.118",
        "threat_actor": "Reference / Akira Ransomware Drill (RFC 5737 TEST-NET-1)",
        "confidence_score": 96.0,
        "source_feed": "Panthera Reference Intel Pack (Safe Lab)",
        "tags": "Reference, VPN-Spray, RFC5737, Ransomware",
        "is_blocked": True,
    },
    {
        "ioc_type": "Domain",
        "value": "sso-verify-token.invalid.example",
        "threat_actor": "Reference / Scattered Spider Phishing Pattern",
        "confidence_score": 97.0,
        "source_feed": "Panthera Reference Intel Pack (RFC 2606 .example)",
        "tags": "Reference, Phishing, AiTM, Credential-Harvest",
        "is_blocked": True,
    },
    {
        "ioc_type": "Domain",
        "value": "cdn-firmware-ota.invalid.example",
        "threat_actor": "Reference / Supply Chain Update Spoof",
        "confidence_score": 91.0,
        "source_feed": "Panthera Reference Intel Pack (RFC 2606 .example)",
        "tags": "Reference, Supply-Chain, Unsigned-OTA, SBOM",
        "is_blocked": True,
    },
    {
        "ioc_type": "Domain",
        "value": "telemetry-exfil-s3.invalid.example",
        "threat_actor": "Reference / Cl0p Managed File Transfer Exfil",
        "confidence_score": 95.0,
        "source_feed": "Panthera Reference Intel Pack (RFC 2606 .example)",
        "tags": "Reference, Exfiltration, MFT, TLP:AMBER",
        "is_blocked": True,
    },
    {
        "ioc_type": "SHA256",
        "value": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
        "threat_actor": "Reference / Synthetic Test Artifact (NOT Live Malware)",
        "confidence_score": 88.0,
        "source_feed": "Panthera Safe Hash Validation Feed",
        "tags": "Reference, Synthetic, Dropper-Sim, CI-Gate-Test",
        "is_blocked": True,
    },
    {
        "ioc_type": "SHA256",
        "value": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
        "threat_actor": "Reference / Tampered SBOM Container Fixture (Safe Lab)",
        "confidence_score": 93.0,
        "source_feed": "Panthera Safe Hash Validation Feed",
        "tags": "Reference, Synthetic, SBOM-Tamper, Cosign-Mismatch",
        "is_blocked": True,
    },
    {
        "ioc_type": "URL",
        "value": "https://login-passkey-reset.invalid.example/oauth/callback",
        "threat_actor": "Reference / OAuth Device-Code Phishing Drill",
        "confidence_score": 96.5,
        "source_feed": "Panthera Reference Intel Pack (RFC 2606 .example)",
        "tags": "Reference, ITDR, OAuth-Phishing, CAEP-Revoke",
        "is_blocked": True,
    },
    {
        "ioc_type": "URL",
        "value": "https://edge-vpn-probe.invalid.example/dana-na/auth/url_default",
        "threat_actor": "Reference / Edge Appliance Exploitation Pattern",
        "confidence_score": 94.5,
        "source_feed": "CISA KEV Advisory Pattern (Reference)",
        "tags": "Reference, SSL-VPN, Edge-Exploit, Initial-Access",
        "is_blocked": True,
    },
]

CURATED_CISA_KEV_CVES: List[Dict[str, Any]] = [
    {
        "cve_id": "CVE-2023-4966",
        "vulnerability_name": "Citrix NetScaler ADC & Gateway Sensitive Information Disclosure (Citrix Bleed)",
        "affected_asset": "EDGE-ADC-GATEWAY-01",
        "cvss_score": 9.4,
        "epss_score": 0.974,
        "is_in_cisa_kev": True,
        "asset_discovery_source": "CISA KEV Catalog + Nuclei",
        "fix_verification_status": "Fix Verified",
        "sla_days": 3,
    },
    {
        "cve_id": "CVE-2024-1709",
        "vulnerability_name": "ConnectWise ScreenConnect Authentication Bypass (CWE-288)",
        "affected_asset": "IT-REMOTE-SUPPORT-01",
        "cvss_score": 10.0,
        "epss_score": 0.971,
        "is_in_cisa_kev": True,
        "asset_discovery_source": "CISA KEV Catalog + DefectDojo",
        "fix_verification_status": "Fix Verified",
        "sla_days": 2,
    },
    {
        "cve_id": "CVE-2024-4577",
        "vulnerability_name": "PHP CGI Argument Injection Remote Code Execution on Windows",
        "affected_asset": "WEB-LEGACY-PORTAL-04",
        "cvss_score": 9.8,
        "epss_score": 0.962,
        "is_in_cisa_kev": True,
        "asset_discovery_source": "CISA KEV Catalog + Subfinder",
        "fix_verification_status": "In Progress",
        "sla_days": 5,
    },
    {
        "cve_id": "CVE-2024-3094",
        "vulnerability_name": "XZ Utils Backdoor (liblzma Supply Chain Compromise, CVE-2024-3094)",
        "affected_asset": "CI-BUILD-LINUX-RUNNER-02",
        "cvss_score": 10.0,
        "epss_score": 0.728,
        "is_in_cisa_kev": False,
        "asset_discovery_source": "Trivy SBOM + CycloneDX Gate",
        "fix_verification_status": "Fix Verified",
        "sla_days": 1,
    },
    {
        "cve_id": "CVE-2024-6387",
        "vulnerability_name": "OpenSSH Server Signal Handler Race Condition (regreSSHion)",
        "affected_asset": "BASTION-SSH-PROD-01",
        "cvss_score": 8.1,
        "epss_score": 0.614,
        "is_in_cisa_kev": False,
        "asset_discovery_source": "OpenVAS + Teleport SSH Inventory",
        "fix_verification_status": "Fix Verified",
        "sla_days": 7,
    },
    {
        "cve_id": "CVE-2024-0012",
        "vulnerability_name": "Palo Alto PAN-OS Management Web Interface Authentication Bypass",
        "affected_asset": "FW-MGMT-PLANE-BR-01",
        "cvss_score": 9.8,
        "epss_score": 0.958,
        "is_in_cisa_kev": True,
        "asset_discovery_source": "CISA KEV Catalog + Nmap",
        "fix_verification_status": "Fix Verified",
        "sla_days": 2,
    },
    {
        "cve_id": "CVE-2024-47575",
        "vulnerability_name": "Fortinet FortiManager Missing Authentication for Critical Function (FortiJump)",
        "affected_asset": "NET-FORTIMANAGER-CORE",
        "cvss_score": 9.8,
        "epss_score": 0.946,
        "is_in_cisa_kev": True,
        "asset_discovery_source": "CISA KEV Catalog + Wazuh SCA",
        "fix_verification_status": "In Progress",
        "sla_days": 3,
    },
    {
        "cve_id": "CVE-2025-0282",
        "vulnerability_name": "Ivanti Connect Secure Stack-Based Buffer Overflow RCE",
        "affected_asset": "EDGE-ICS-VPN-EU-01",
        "cvss_score": 9.0,
        "epss_score": 0.931,
        "is_in_cisa_kev": True,
        "asset_discovery_source": "CISA KEV Catalog + Qualys/OpenVAS",
        "fix_verification_status": "In Progress",
        "sla_days": 2,
    },
    {
        "cve_id": "CVE-2025-24813",
        "vulnerability_name": "Apache Tomcat Partial PUT Path Equivalence Remote Code Execution",
        "affected_asset": "APP-JAVA-TOMCAT-PAY-03",
        "cvss_score": 9.8,
        "epss_score": 0.892,
        "is_in_cisa_kev": True,
        "asset_discovery_source": "CISA KEV Catalog + OWASP ZAP",
        "fix_verification_status": "Pending Fix",
        "sla_days": 4,
    },
    {
        "cve_id": "CVE-2024-38077",
        "vulnerability_name": "Windows Remote Desktop Licensing Service RCE (MadLicense)",
        "affected_asset": "WIN-RDLS-CORP-02",
        "cvss_score": 9.8,
        "epss_score": 0.684,
        "is_in_cisa_kev": False,
        "asset_discovery_source": "DefectDojo + Defender Export",
        "fix_verification_status": "Fix Verified",
        "sla_days": 7,
    },
]

CURATED_GRC_CONTROLS: List[Dict[str, Any]] = [
    {"framework": "NIST CSF 2.0", "category": "Identify (ID)", "control_id": "ID.AM-01", "title": "Inventário Contínuo de Ativos & SBOM", "description": "Inventários de hardware, software, nuvem e SBOMs CycloneDX mantidos atualizados e classificados.", "status": ControlStatus.COMPLIANT.value, "compliance_score": 94.0, "assigned_owner": "SecOps & CMDB", "is_critical": True},
    {"framework": "NIST CSF 2.0", "category": "Protect (PR)", "control_id": "PR.DS-01", "title": "Proteção de Dados em Repouso (AES-256 / Classificação ABAC)", "description": "Rotulagem Public/Internal/CUI/Restricted e criptografia de dados sensíveis com chaves protegidas em cofre.", "status": ControlStatus.COMPLIANT.value, "compliance_score": 91.0, "assigned_owner": "Data Security", "is_critical": True},
    {"framework": "NIST CSF 2.0", "category": "Respond (RS)", "control_id": "RS.MI-01", "title": "Contenção Automatizada de Incidentes (SOAR / CAEP)", "description": "Playbooks de isolamento de endpoint, revogação de sessão e bloqueio de IoCs com SLA auditável.", "status": ControlStatus.COMPLIANT.value, "compliance_score": 93.0, "assigned_owner": "SOC Lead", "is_critical": True},
    {"framework": "NIST CSF 2.0", "category": "Recover (RC)", "control_id": "RC.RP-01", "title": "Recuperação Resiliente & Backups Imutáveis", "description": "Execução periódica de testes de restauração e planos de continuidade contra ransomware.", "status": ControlStatus.PARTIAL.value, "compliance_score": 84.0, "assigned_owner": "SRE / DR Team", "is_critical": True},
    {"framework": "ISO/IEC 27001:2022", "category": "Organizational Controls", "control_id": "A.5.24", "title": "Planejamento e Preparação para Gestão de Incidentes", "description": "Responsabilidades, SLAs de notificação regulatória (ANPD/BACEN/NIS2) e canais de crise definidos.", "status": ControlStatus.COMPLIANT.value, "compliance_score": 95.0, "assigned_owner": "CISO / CSIRT", "is_critical": True},
    {"framework": "ISO/IEC 27001:2022", "category": "Technological Controls", "control_id": "A.8.9", "title": "Gestão de Configuração Segura (Hardening / IaC)", "description": "Baselines CIS Benchmarks e validação Shift-Left em Terraform/Kubernetes antes do deploy.", "status": ControlStatus.PARTIAL.value, "compliance_score": 82.0, "assigned_owner": "Platform Eng", "is_critical": False},
    {"framework": "ISO/IEC 27001:2022", "category": "Technological Controls", "control_id": "A.8.24", "title": "Uso de Criptografia & Prontidão PQC (CBOM)", "description": "Política criptográfica alinhada a TLS 1.3 e transição planejada para FIPS 203/204/205.", "status": ControlStatus.COMPLIANT.value, "compliance_score": 89.0, "assigned_owner": "Security Architect", "is_critical": True},
    {"framework": "CMMC 2.0 / NIST 800-171", "category": "Access Control", "control_id": "AC.L2-3.1.1", "title": "Restrição de Acesso a CUI / Menor Privilégio", "description": "Acesso restrito a usuários/processos autorizados com segregação ABAC e revisão contínua.", "status": ControlStatus.COMPLIANT.value, "compliance_score": 90.0, "assigned_owner": "Defense IAM", "is_critical": True},
    {"framework": "CMMC 2.0 / NIST 800-171", "category": "Incident Response", "control_id": "IR.L2-3.6.1", "title": "Capacidade Operacional de Resposta e Notificação DFARS", "description": "Triagem, análise forense, preservação SHA-256 e reporte estruturado (72h DFARS 7012).", "status": ControlStatus.PARTIAL.value, "compliance_score": 83.0, "assigned_owner": "CSIRT Defense", "is_critical": True},
    {"framework": "CMMC 2.0 / NIST 800-171", "category": "System Integrity", "control_id": "SI.L2-3.14.1", "title": "Identificação e Remediação de Falhas & SBOM Assinado", "description": "Verificação criptográfica Ed25519/Cosign/RSA-PSS de artefatos com bloqueio automático de gate.", "status": ControlStatus.COMPLIANT.value, "compliance_score": 92.0, "assigned_owner": "DevSecOps", "is_critical": True},
    {"framework": "BACEN CMN 4.893", "category": "Resiliência Cibernética", "control_id": "RES-4893-01", "title": "Testes de Continuidade & Gestão de Terceiros em Nuvem", "description": "Governança de provedores cloud críticos, rastreabilidade e comunicação tempestiva ao BCB.", "status": ControlStatus.COMPLIANT.value, "compliance_score": 94.0, "assigned_owner": "GRC Finance", "is_critical": True},
    {"framework": "NIS2 / DORA", "category": "ICT Risk Management", "control_id": "DORA-ART-11", "title": "Resposta e Recuperação de Serviços Críticos de TIC", "description": "Metas RTO/RPO mensuradas, failover multi-região e exercícios tabletop anuais.", "status": ControlStatus.COMPLIANT.value, "compliance_score": 88.0, "assigned_owner": "Resilience Lead", "is_critical": True},
    {"framework": "EU CRA", "category": "Vulnerability Handling", "control_id": "CRA-ART-14", "title": "Obrigação de Notificação de Vulnerabilidade Explorada (24h/72h)", "description": "Monitoramento contínuo de CVEs/SBOMs com reporte estruturado ENISA/CSIRT.", "status": ControlStatus.PARTIAL.value, "compliance_score": 79.0, "assigned_owner": "AppSec Lead", "is_critical": True},
    {"framework": "EU AI Act", "category": "Risk Management (Art. 9)", "control_id": "AIACT-ART-9", "title": "Guardrails, Redação PII & Teto de Classificação para IA", "description": "Controle contínuo contra prompt injection, vazamento de dados e execução autônoma não autorizada.", "status": ControlStatus.COMPLIANT.value, "compliance_score": 91.0, "assigned_owner": "AI Governance", "is_critical": True},
]

CURATED_DETECTION_RULES: List[Dict[str, Any]] = [
    {"rule_id": "SIGMA-LSASS-01", "name": "LSASS Memory Access / Credential Dumping Attempt", "category": "EDR / Endpoint", "mitre_mapping": "T1003.001", "severity": "Critical", "query_syntax": "logsource: windows/process_access | TargetImage|endswith: '\\lsass.exe' | GrantedAccess: ('0x1010','0x1410','0x1fffff')", "tuning_status": "Tuned & Active", "false_positive_rate": 0.4},
    {"rule_id": "KQL-KERB-02", "name": "Abnormal RC4 Kerberoasting Ticket Requests (Event 4769)", "category": "ITDR / Identity", "mitre_mapping": "T1558.003", "severity": "High", "query_syntax": "SecurityEvent | where EventID == 4769 and TicketEncryptionType == '0x17' and ServiceName !endswith '$' | summarize count() by Account", "tuning_status": "Tuned & Active", "false_positive_rate": 0.8},
    {"rule_id": "SIGMA-PS-ENC-03", "name": "Obfuscated / Encoded PowerShell Execution", "category": "SIEM & XDR", "mitre_mapping": "T1059.001", "severity": "High", "query_syntax": "process.name: powershell.exe AND command_line: (*-enc* OR *-EncodedCommand* OR *FromBase64String* OR *IEX*)", "tuning_status": "Tuned & Active", "false_positive_rate": 1.1},
    {"rule_id": "KQL-CLOUD-IAM-04", "name": "Cloud IAM Cross-Account Role Assumption / Privilege Escalation", "category": "Cloud Security", "mitre_mapping": "T1078.004", "severity": "Critical", "query_syntax": "AWSCloudTrail | where EventName in ('AttachRolePolicy','PutRolePolicy','AssumeRole') and PolicyArn contains 'AdministratorAccess'", "tuning_status": "Tuned & Active", "false_positive_rate": 0.5},
    {"rule_id": "SIGMA-K8S-ESC-05", "name": "Privileged Container Spawn with Host PID/Network Namespace", "category": "Container / K8s", "mitre_mapping": "T1611", "severity": "Critical", "query_syntax": "k8s.audit.verb: create AND objectRef.resource: pods AND spec.securityContext.privileged: true", "tuning_status": "Tuned & Active", "false_positive_rate": 0.3},
    {"rule_id": "YARA-SBOM-06", "name": "Unsigned or Tampered Release Artifact / Build Pipeline Anomaly", "category": "DevSecOps / Supply Chain", "mitre_mapping": "T1195.002", "severity": "Critical", "query_syntax": "rule sbom_cosign_mismatch { condition: artifact.signature_valid == false and ci.stage == 'release' }", "tuning_status": "Tuned & Active", "false_positive_rate": 0.1},
    {"rule_id": "SIGMA-OT-MODBUS-07", "name": "Unauthorized Modbus/TCP Write Coil Command Outside Maintenance Window", "category": "OT / ICS", "mitre_mapping": "T0855", "severity": "Critical", "query_syntax": "proto: modbus AND function_code in (5,6,15,16) AND NOT src_ip in $authorized_eng_workstations", "tuning_status": "Tuned & Active", "false_positive_rate": 0.2},
]

CURATED_THREAT_MODELS: List[Dict[str, Any]] = [
    {
        "model_code": "TM-2027-03",
        "title": "Defense & Aerospace Air-Gapped CUI Engineering Enclave",
        "system_target": "CUI-CAD-PLM-ENCLAVE (Air-Gapped, HSM, One-Way Diode)",
        "framework": "STRIDE + NIST SP 800-171 / DO-326A",
        "stride_spoofing": "Compromised contractor badge or spoofed engineering workstation identity.",
        "stride_tampering": "Malicious modification of avionics firmware or CAD blueprints inside CI pipeline.",
        "stride_repudiation": "Missing immutable audit chain on CUI export/transfer across data diode.",
        "stride_info_disclosure": "Accidental ITAR/EAR deemed export via cloud LLM or unauthorized USB media.",
        "stride_dos": "Availability disruption of PLM repository during certification milestones.",
        "stride_elevation_privilege": "Shared local admin credentials enabling lateral pivot to flight-test bench.",
        "mitigation_controls": "Hardware FIDO2 MFA, ABAC CUI/Restricted ceiling forcing AI-LOCAL, Ed25519/Cosign signed firmware, one-way optical diode, SHA-256 audit chain.",
        "residual_risk_level": "Low",
        "author": "Defense Security Architect",
    },
    {
        "model_code": "TM-2027-04",
        "title": "Hospital HL7/FHIR Interoperability & Connected IoMT Infusion Pumps",
        "system_target": "FHIR-GW + VLAN-IOMT-ICU (Clinical Network)",
        "framework": "STRIDE + LINDDUN (Privacy / HIPAA / LGPD Art. 11)",
        "stride_spoofing": "Unauthenticated HL7 v2 sender injecting falsified patient vitals or orders.",
        "stride_tampering": "Altered medication dosage telemetry on poorly segmented clinical Wi-Fi.",
        "stride_repudiation": "Clinician EHR access lacking tamper-evident audit attribution.",
        "stride_info_disclosure": "PHI/sensitive health data exposure via verbose FHIR search endpoints.",
        "stride_dos": "Ransomware encrypting EHR/PACS database causing life-safety clinical diversion.",
        "stride_elevation_privilege": "Default vendor credentials on IoMT gateway bridging into AD domain.",
        "mitigation_controls": "mTLS SMART-on-FHIR, strict clinical microsegmentation, immutable offline backups (4h RPO drill), LGPD/HIPAA data minimization.",
        "residual_risk_level": "Medium",
        "author": "Healthcare CISO & Privacy DPO",
    },
    {
        "model_code": "TM-2027-05",
        "title": "Electrical Substation SCADA / IEC 61850 & Remote Maintenance ZTNA",
        "system_target": "SUB-SCADA-01 (Purdue Level 1-3, IEC 62443 Zone/Conduit)",
        "framework": "STRIDE + IEC 62443-3-2",
        "stride_spoofing": "Forged remote contractor VPN session impersonating protection engineer.",
        "stride_tampering": "Unauthorized IEC 61850 GOOSE / Modbus write commands tripping breakers.",
        "stride_repudiation": "Unattributed PLC ladder logic changes during emergency shift.",
        "stride_info_disclosure": "Topology/single-line diagram leakage via exposed historian API.",
        "stride_dos": "Flooding of industrial Ethernet disabling HMI visibility during load peak.",
        "stride_elevation_privilege": "IT-to-OT jump via dual-homed historian server.",
        "mitigation_controls": "Purdue Level 3.5 DMZ, ephemeral ZTNA remote access w/ session recording, passive OT DPI (Nozomi/Claroty), signed PLC backups.",
        "residual_risk_level": "Medium",
        "author": "OT/ICS Principal Engineer",
    },
]

CURATED_PENTEST_FINDINGS: List[Dict[str, Any]] = [
    {
        "finding_code": "PT-2027-003",
        "title": "Over-Permissioned Cloud IAM Role Allowing Cross-Account Privilege Escalation",
        "test_type": "Cloud & AI Tests",
        "severity": "Critical",
        "target_asset": "arn:aws:iam::prod:role/ci-deploy-worker",
        "evidence_data": "Role granted iam:PassRole + iam:AttachRolePolicy on Resource:* allowing escalation to OrganizationAccountAccessRole in lab validation.",
        "risk_impact": "Compromise of a single CI runner can yield full multi-account cloud takeover.",
        "fix_guidance": "Apply least-privilege IAM permission boundaries, SCP deny rules, and short-lived OIDC federation tokens.",
        "retesting_status": "Retested & Verified",
        "tester_alias": "Cloud Red Team",
    },
    {
        "finding_code": "PT-2027-004",
        "title": "Service Principal Kerberoasting Risk with Legacy RC4 SPN Encryption",
        "test_type": "Infra",
        "severity": "High",
        "target_asset": "AD-DC-CORP-01 / SVC_SQL_REPORT",
        "evidence_data": "Service account SPN configured without AES-256 enforcement and with 14-char non-rotated password (offline crack exposure in audit).",
        "risk_impact": "Lateral movement to database reporting tier and potential Tier-0 credential exposure.",
        "fix_guidance": "Migrate service accounts to gMSA (Group Managed Service Accounts) and enforce AES-256-HMAC-SHA1-96 Kerberos only.",
        "retesting_status": "Pending Retest",
        "tester_alias": "AD Offensive Specialist",
    },
    {
        "finding_code": "PT-2027-005",
        "title": "Mobile OAuth 2.0 Flow Missing Strict PKCE Code Challenge Enforcement",
        "test_type": "Web & API Tests",
        "severity": "Medium",
        "target_asset": "mobile-api.panthera.internal/oauth/token",
        "evidence_data": "Authorization endpoint accepted authorization_code exchange without code_verifier parameter in backward-compatibility flag.",
        "risk_impact": "Authorization code interception risk on shared/compromised mobile OS intent handlers.",
        "fix_guidance": "Enforce RFC 7636 PKCE (S256) strictly and disable legacy plain/optional fallback.",
        "retesting_status": "Retested & Verified",
        "tester_alias": "AppSec Team",
    },
    {
        "finding_code": "PT-2027-006",
        "title": "Unauthenticated Read/Write Exposure on Legacy OT Lab Modbus TCP Simulator",
        "test_type": "Infra",
        "severity": "High",
        "target_asset": "10.200.40.15:502 (OT Lab Zone)",
        "evidence_data": "Isolated lab PLC simulator accepted FC03/FC06 register reads/writes without firewall conduit restriction from DMZ jump host.",
        "risk_impact": "Potential unauthorized actuator manipulation if mirrored in production Purdue zones.",
        "fix_guidance": "Enforce IEC 62443 unidirectional conduit ACLs, ZTNA brokering, and SIGMA-OT-MODBUS-07 alerting.",
        "retesting_status": "Pending Retest",
        "tester_alias": "OT/ICS Red Team",
    },
]

CURATED_REGULATORY_ALERTS: List[Dict[str, Any]] = [
    {
        "alert_code": "ALT-REF-BR-ANPD-01",
        "source_code": "SRC-BR-ANPD",
        "baseline_code": "BR-LGPD",
        "title": "[Referência Offline] Revisão operacional de prazo de comunicação de incidentes — Res. CD/ANPD nº 15/2024",
        "authority": "ANPD (Brasil)",
        "region": "BR",
        "sectors_csv": "all",
        "operational_tier": "regulated_critical",
        "detected_version": "Res. 15/2024 (Check)",
        "detected_sla": "3 dias úteis (ANPD + titulares)",
        "impact_level": "High",
        "alert_type": "version_update",
        "reference_url": "https://www.gov.br/anpd/",
        "summary": "Checklist de referência para validar runbooks de notificação à ANPD e registro em trilha SHA-256 em menos de 3 dias úteis.",
        "status": "new",
    },
    {
        "alert_code": "ALT-REF-US-CISA-02",
        "source_code": "SRC-US-CISA",
        "baseline_code": "US-CIRCIA",
        "title": "[Referência Offline] Acompanhamento de critérios de reporte rápido — CISA KEV & CIRCIA",
        "authority": "CISA (EUA)",
        "region": "US",
        "sectors_csv": "finance,healthcare,industrial,telecom,defense_aerospace,technology",
        "operational_tier": "regulated_critical",
        "detected_version": "KEV / CIRCIA Ref.",
        "detected_sla": "72h incidente / 24h pagamento ransomware",
        "impact_level": "Critical",
        "alert_type": "rss_bulletin",
        "reference_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "summary": "Alerta de referência vinculando o catálogo CISA KEV ao motor CTEM para priorização de CVEs exploradas ativamente (ex.: CVE-2025-24813, CVE-2025-0282).",
        "status": "new",
    },
    {
        "alert_code": "ALT-REF-EU-ENISA-03",
        "source_code": "SRC-EU-ENISA",
        "baseline_code": "EU-CRA",
        "title": "[Referência Offline] Preparação SBOM & reporte de vulnerabilidades — EU Cyber Resilience Act (CRA)",
        "authority": "ENISA (União Europeia)",
        "region": "EU",
        "sectors_csv": "technology,industrial,telecom,defense_aerospace",
        "operational_tier": "regulated_critical",
        "detected_version": "CRA Art. 14",
        "detected_sla": "24h alerta inicial / 72h notificação",
        "impact_level": "High",
        "alert_type": "new_regulation",
        "reference_url": "https://www.enisa.europa.eu/",
        "summary": "Recomendação de habilitar assinatura criptográfica CycloneDX/Cosign (Ed25519/ECDSA) nos pipelines CI/CD antes dos prazos escalonados do CRA.",
        "status": "new",
    },
    {
        "alert_code": "ALT-REF-US-DOD-04",
        "source_code": "SRC-US-DOD",
        "baseline_code": "US-CMMC-2",
        "title": "[Referência Offline] Faseamento contratual CMMC 2.0 (32 CFR) — Controles CUI & AI-LOCAL",
        "authority": "DoD CIO (EUA)",
        "region": "US",
        "sectors_csv": "defense_aerospace",
        "operational_tier": "sovereign_defense",
        "detected_version": "32 CFR Part 170",
        "detected_sla": "72h DFARS 252.204-7012",
        "impact_level": "Critical",
        "alert_type": "version_update",
        "reference_url": "https://dodcio.defense.gov/CMMC/",
        "summary": "Verifique se fluxos contendo dados CUI utilizam exclusivamente teto CUI/Restricted com inferência AI-LOCAL e revisão humana.",
        "status": "new",
    },
]


def refresh_and_upgrade_platform_data(db: Session) -> Dict[str, Any]:
    """Idempotently repair inaccurate seed rows and enrich operational datasets."""
    stats = {
        "iocs_repaired": 0,
        "iocs_added": 0,
        "cves_repaired": 0,
        "cves_added": 0,
        "grc_updated": 0,
        "grc_added": 0,
        "rules_added": 0,
        "threat_models_added": 0,
        "pentest_added": 0,
        "alerts_added": 0,
        "mitre_emulations_updated": 0,
    }

    # 1. Repair legacy empty SHA-256 hash & mislabeled Tor exit relay
    empty_ioc = db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.value == EMPTY_SHA256).first()
    if empty_ioc:
        db.delete(empty_ioc)
        stats["iocs_repaired"] += 1

    tor_ioc = db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.value == "185.220.101.44").first()
    if tor_ioc and "FIN7" in (tor_ioc.threat_actor or ""):
        tor_ioc.threat_actor = "Tor Exit Relay (Anonymous Infrastructure — Reference)"
        tor_ioc.source_feed = "Public Tor Exit List Reference (Not Confirmed C2)"
        tor_ioc.tags = "Tor, Exit-Relay, Anonymization, Reference"
        tor_ioc.confidence_score = 70.0
        tor_ioc.is_blocked = False
        stats["iocs_repaired"] += 1

    # Repair fictional CVE-2026-9912 -> real documented CISA KEV CVE-2024-4577 if present, or remove
    fictional = db.query(ExposureVulnerability).filter(ExposureVulnerability.cve_id == "CVE-2026-9912").first()
    if fictional:
        db.delete(fictional)
        stats["cves_repaired"] += 1

    # Fix MITRE ATT&CK v20 references inside existing DB rows
    for c in db.query(GRCControl).filter(GRCControl.evidence_notes.like("%ATT&CK v20%")).all():
        c.evidence_notes = (c.evidence_notes or "").replace("MITRE ATT&CK v20", "MITRE ATT&CK v16.1")
        stats["grc_updated"] += 1

    for em in db.query(AdversaryEmulationRun).filter(AdversaryEmulationRun.mitre_attack_version == "v20").all():
        em.mitre_attack_version = "v16.1"
        stats["mitre_emulations_updated"] += 1

    db.flush()

    # 2. Enrich IoCs
    for item in CURATED_IOCS:
        if not db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.value == item["value"]).first():
            db.add(ThreatIntelIndicator(**item))
            stats["iocs_added"] += 1

    # 3. Enrich real documented CISA KEV CVEs
    now = utc_now_naive()
    for item in CURATED_CISA_KEV_CVES:
        if not db.query(ExposureVulnerability).filter(ExposureVulnerability.cve_id == item["cve_id"]).first():
            data = {k: v for k, v in item.items() if k != "sla_days"}
            data["remediation_sla_deadline"] = now + datetime.timedelta(days=item["sla_days"])
            db.add(ExposureVulnerability(**data))
            stats["cves_added"] += 1

    # 4. Enrich GRC Controls
    for item in CURATED_GRC_CONTROLS:
        if not db.query(GRCControl).filter(GRCControl.control_id == item["control_id"]).first():
            db.add(GRCControl(
                **item,
                evidence_url=f"https://compliance.internal/controls/{item['control_id']}",
                evidence_notes="Validado via inventário contínuo e evidência automatizada Panthera onca v2027.34.",
            ))
            stats["grc_added"] += 1

    # 5. Enrich Sigma / KQL / YARA Detection Rules
    for item in CURATED_DETECTION_RULES:
        if not db.query(DetectionRule).filter(DetectionRule.rule_id == item["rule_id"]).first():
            db.add(DetectionRule(**item))
            stats["rules_added"] += 1

    # 6. Enrich STRIDE Threat Models
    for item in CURATED_THREAT_MODELS:
        if not db.query(ThreatModel).filter(ThreatModel.model_code == item["model_code"]).first():
            db.add(ThreatModel(**item))
            stats["threat_models_added"] += 1

    # 7. Enrich Pentest Findings
    for item in CURATED_PENTEST_FINDINGS:
        if not db.query(PentestFinding).filter(PentestFinding.finding_code == item["finding_code"]).first():
            db.add(PentestFinding(**item))
            stats["pentest_added"] += 1

    # 8. Enrich offline reference Regulatory Alerts
    for item in CURATED_REGULATORY_ALERTS:
        if not db.query(RegulatoryAlert).filter(RegulatoryAlert.alert_code == item["alert_code"]).first():
            db.add(RegulatoryAlert(**item))
            stats["alerts_added"] += 1

    db.commit()
    return stats
