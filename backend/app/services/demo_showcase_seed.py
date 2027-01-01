"""Idempotent executive showcase seed data for world-class Panthera onca demos.

Populates previously empty showcase modules (Operation Profiles, Agent-to-AI Bindings,
Signed/Classified Ingestion History, Team Academy Progress, and Flagship Incidents)
using realistic, safe, standards-aligned scenarios (NIST CSF 2.0, ISO 27001, LGPD,
BACEN 4.893, DORA, HIPAA, CMMC 2.0, CISA KEV, CycloneDX, STIX 2.1).
"""

import datetime
import hashlib
import json

from sqlalchemy.orm import Session

from app.core.time_utils import utc_now_naive
from app.models.academy import TrainingEnrollment
from app.models.ai_providers import AgentAIBinding
from app.models.defensive import SecurityIncident
from app.models.platform_pillars import IngestionRecord
from app.models.regulatory import OperationProfile


def _sha256(seed_text: str) -> str:
    return hashlib.sha256(seed_text.encode("utf-8")).hexdigest()


def seed_demo_showcase(db: Session) -> dict:
    """Idempotently populate high-signal demo data across showcase tables."""
    now = utc_now_naive()
    added = {
        "operation_profiles": 0,
        "agent_ai_bindings": 0,
        "ingestion_records": 0,
        "training_enrollments": 0,
        "security_incidents": 0,
    }

    # 1. CISO Operation Profiles (multi-tier, regulated & sovereign defense)
    profiles = [
        OperationProfile(
            profile_code="OP-BANK-TIER1-BR",
            operation_name="Banco Digital & Meios de Pagamento Tier-1 (BR)",
            description="Operação financeira 24x7 com PIX, Open Finance, core bancário em AWS/GCP híbrido e telemetria contínua sob BACEN 4.893, LGPD e PCI-DSS 4.0.",
            operational_tier="regulated_critical",
            regions_json=json.dumps(["BR", "US", "EU"]),
            sector_key="finance",
            data_types_json=json.dumps(["PII", "PCI-DSS", "Financial Ledger", "API Tokens"]),
            exposure="Internet-Facing",
            data_classification_floor="CUI",
            autonomy_ceiling="co_pilot",
            matched_baselines_json=json.dumps(["BACEN-4893", "LGPD", "PCI-DSS-4.0", "DORA", "NIST-CSF-2.0"]),
            notification_slas_json=json.dumps(["ANPD: 3 dias úteis", "BACEN: imediato / incidente relevante", "DORA: 4h inicial / 72h intermediário"]),
            privacy_requirements_json=json.dumps(["RIPD obrigatório", "Mascaramento de CPF/PAN em prompts de IA", "Trilha imutável de acesso"]),
            recommended_modules_json=json.dumps(["Zero Trust & ITDR", "War-Room Mass Containment", "Dual-Control 4-Eyes", "PQC Inventory"]),
            recommended_operators_json=json.dumps(["AGT-BLUE-01", "AGT-ITDR-01", "AGT-GRC-01", "AGT-REG-01"]),
            readiness_score=91.4,
            applied_controls_count=22,
            is_active=True,
            created_by="ciso_lead",
        ),
        OperationProfile(
            profile_code="OP-HEALTH-HOSP-BR",
            operation_name="Rede Hospitalar & Diagnóstico Digital",
            description="Hospitais, prontuários eletrônicos (PEP), imagem médica DICOM e telemedicina com proteção reforçada contra ransomware e disponibilidade clínica.",
            operational_tier="regulated_critical",
            regions_json=json.dumps(["BR", "US"]),
            sector_key="healthcare",
            data_types_json=json.dumps(["PHI", "PII", "Medical Devices IoMT", "Clinical Backups"]),
            exposure="Hybrid",
            data_classification_floor="Restricted",
            autonomy_ceiling="co_pilot",
            matched_baselines_json=json.dumps(["LGPD", "HIPAA", "ISO-27001", "NIST-CSF-2.0", "ANVISA-RDC"]),
            notification_slas_json=json.dumps(["ANPD: 3 dias úteis", "HIPAA: 60 dias (critério >500 pacientes)", "Plano de continuidade clínica: RTO < 1h"]),
            privacy_requirements_json=json.dumps(["Minimização de dados sensíveis de saúde", "Segregação de IoMT/VLAN clínica", "Backups imutáveis 3-2-1-1"]),
            recommended_modules_json=json.dumps(["Resilience & Immutable Backups", "Asset Reconciliation", "SASE/SSE Remote Doctors"]),
            recommended_operators_json=json.dumps(["AGT-RES-01", "AGT-SASE-01", "AGT-ASSET-TEST-01", "AGT-ITSM-INFRA-03"]),
            readiness_score=87.2,
            applied_controls_count=19,
            is_active=True,
            created_by="sec_architect",
        ),
        OperationProfile(
            profile_code="OP-AERO-DEFENSE-01",
            operation_name="Indústria Aeroespacial & Sistemas de Defesa",
            description="Ambiente soberano air-gapped para engenharia crítica, cadeia de suprimentos de defesa, dados CUI/ITAR e assinatura criptográfica de SBOMs.",
            operational_tier="sovereign_defense",
            regions_json=json.dumps(["BR", "US", "EU"]),
            sector_key="defense",
            data_types_json=json.dumps(["CUI", "ITAR/EAR", "Classified Blueprints", "OT/ICS Telemetry"]),
            exposure="Air-Gapped",
            data_classification_floor="Restricted",
            autonomy_ceiling="manual",
            matched_baselines_json=json.dumps(["CMMC-2.0-L2", "NIST-800-171", "DFARS-7012", "IEC-62443", "ISO-27001"]),
            notification_slas_json=json.dumps(["DFARS/DoD: 72h", "DIBNet evidências forenses: 90 dias", "Revisão 4-Olhos obrigatória em Tier-0"]),
            privacy_requirements_json=json.dumps(["Zero envio de CUI para IA externa", "Apenas provedores air-gapped (Ollama/Local)", "Assinatura Ed25519 obrigatória em artefatos"]),
            recommended_modules_json=json.dumps(["SBOM Signature Gate", "CUI AI Boundary", "Evidence Pack Ed25519", "Air-Gap Regulatory Drops"]),
            recommended_operators_json=json.dumps(["AGT-CUI-01", "AGT-SBOM-01", "AGT-ARCH-01", "AGT-RES-01"]),
            readiness_score=84.8,
            applied_controls_count=18,
            is_active=True,
            created_by="ciso_lead",
        ),
    ]
    for p in profiles:
        if not db.query(OperationProfile).filter(OperationProfile.profile_code == p.profile_code).first():
            db.add(p)
            added["operation_profiles"] += 1

    # 2. Agent-to-AI Provider Bindings (sovereign/CUI strictly air-gapped!)
    bindings = [
        ("AGT-CUI-01", "AI-OLLAMA", "llama3.1:8b", "AI-LOCAL", 0.0, True, "Boundary guard strictly pinned to air-gapped inference; never egresses CUI/ITAR data."),
        ("AGT-SBOM-01", "AI-LOCAL", "panthera-rules-v2", "AI-LOCAL", 0.0, True, "Deterministic cryptographic signature verification with zero external LLM calls."),
        ("AGT-BLUE-01", "AI-AZURE-OAI", "gpt-4o", "AI-OLLAMA", 0.1, True, "Enterprise private endpoint for SOC triage & containment synthesis."),
        ("AGT-HUNT-01", "AI-BEDROCK", "anthropic.claude-3-5-sonnet-20241022-v2:0", "AI-LOCAL", 0.15, True, "OCSF & ITDR multi-stage hunting correlation inside VPC boundary."),
        ("AGT-RED-01", "AI-ANTHROPIC", "claude-3-5-sonnet-latest", "AI-LOCAL", 0.2, True, "Attack path analysis & KEV/EPSS prioritization narrative."),
        ("AGT-DEV-FIX-02", "AI-OPENAI", "gpt-4o-mini", "AI-VLLM-CUSTOM", 0.1, True, "Shift-left patch suggestion and secure code remediation diffs."),
        ("AGT-ASSET-TEST-01", "AI-VLLM-CUSTOM", "mistral-small-latest", "AI-LOCAL", 0.1, True, "Multi-cloud asset posture synthesis and CIS hardening guidance."),
        ("AGT-GRC-01", "AI-GEMINI", "gemini-2.5-flash", "AI-LOCAL", 0.1, True, "NIST CSF 2.0, ISO 27001, DORA & LGPD gap analysis drafting."),
        ("AGT-REG-01", "AI-GEMINI", "gemini-2.5-flash", "AI-LOCAL", 0.1, True, "Global regulatory delta summarization and SLA impact mapping."),
        ("AGT-OPS-K8S-03", "AI-BEDROCK", "anthropic.claude-3-5-sonnet-20241022-v2:0", "AI-LOCAL", 0.15, True, "Kubernetes PSA/RBAC & Terraform hardening playbooks."),
    ]
    for code, prov, model, fb, temp, redact, prompt in bindings:
        if not db.query(AgentAIBinding).filter(AgentAIBinding.agent_code == code).first():
            db.add(AgentAIBinding(
                agent_code=code,
                provider_code=prov,
                model_override=model,
                fallback_provider_code=fb,
                temperature_override=temp,
                redact_pii_override=redact,
                system_prompt_override=prompt,
            ))
            added["agent_ai_bindings"] += 1

    # 3. Signed & Classified Ingestion History (realistic telemetry batches)
    ingestions = [
        ("ING-2027-AWS-001", "cloud_telemetry", "AWS CloudTrail (OCSF v1.3)", 1420, 1418, 1, "Completed", "Internal", "verified", "ed25519", "ED25519:3DC22840F109", "Lote de eventos IAM/KMS/S3 ingerido e normalizado para OCSF v1.3."),
        ("ING-2027-AZ-002", "xdr_alerts", "Microsoft Defender XDR", 312, 312, 1, "Completed", "Internal", "verified", "hmac-sha256", "HMAC:AZ-SENTINEL-PROD", "Alertas de endpoint e identidade correlacionados com ITDR."),
        ("ING-2027-GCP-003", "cloud_audit", "Google Cloud Audit Logs", 890, 890, 0, "Completed", "Internal", "verified", "ed25519", "ED25519:7AA9123B40CE", "Logs de Cloud Audit / IAM / Secret Manager normalizados."),
        ("ING-2027-SBOM-004", "sbom_cyclonedx", "GitHub Actions / Cosign", 48, 48, 1, "Completed", "CUI", "verified", "cosign-ecdsa", "ECDSA:P256-CI-SIGNER", "SBOM CycloneDX 1.6 verificado; 1 dependência crítica encaminhada ao Shift-Left."),
        ("ING-2027-SARIF-005", "sast_sarif", "Semgrep + Trivy (Shift-Left)", 164, 162, 0, "Completed", "Internal", "verified", "ed25519", "ED25519:99BC104D2F18", "Varredura SARIF concluída; 2 falsos positivos suprimidos por baseline."),
        ("ING-2027-STIX-006", "threat_intel", "ISAC Financeiro (STIX 2.1)", 86, 86, 0, "Completed", "CUI", "verified", "ed25519", "ED25519:ISAC-FIN-BR01", "Indicadores TLP:AMBER validados e prontos para distribuição taxii/firewall."),
        ("ING-2027-KEV-007", "vulnerability_scan", "CISA KEV + Qualys VMDR", 12, 12, 2, "Completed", "Internal", "verified", "sha256-manifest", "SHA256:CISA-KEV-2026Q4", "Conciliação de vulnerabilidades ativamente exploradas concluída."),
        ("ING-2027-OT-008", "ot_network_flow", "Zeek / Suricata (Subestação)", 540, 540, 1, "Completed", "Restricted", "verified", "ed25519", "ED25519:OT-COLLECTOR-01", "Telemetria passiva Purdue Nível 2-3 ingerida em modo air-gapped."),
    ]
    for idx, (bid, stype, vendor, recv, pers, incs, status, cls, sig_st, sig_alg, fp, summ) in enumerate(ingestions):
        if not db.query(IngestionRecord).filter(IngestionRecord.batch_id == bid).first():
            db.add(IngestionRecord(
                batch_id=bid,
                source_type=stype,
                source_vendor=vendor,
                records_received=recv,
                records_persisted=pers,
                correlated_incidents_created=incs,
                status=status,
                data_classification=cls,
                artifact_sha256=_sha256(f"{bid}:{vendor}:{recv}"),
                signature_status=sig_st,
                signature_algorithm=sig_alg,
                signer_fingerprint=fp,
                signature_details=f"Integridade conferida via {sig_alg} ({fp}). Sem sinais de adulteração.",
                summary=summ,
                ingested_by="AGT-ASSET-TEST-01" if "KEV" in bid else "ingestion_gateway",
                ingested_at=now - datetime.timedelta(hours=(idx + 1) * 3),
            ))
            added["ingestion_records"] += 1

    # 4. Panthera Academy team progress enrollments
    enrollments = [
        ("ciso_lead::CRS-GOV-LGPD-06", "ciso_lead", "CRS-GOV-LGPD-06", ["L1", "L2", "L3", "L4"], 100.0, 95.0, 1, "completed", "CERT-PO-2027-CISO06"),
        ("blue_team_lead::CRS-CTEM-XDR-04", "blue_team_lead", "CRS-CTEM-XDR-04", ["L1", "L2", "L3", "L4"], 100.0, 92.5, 1, "completed", "CERT-PO-2027-BLUE04"),
        ("red_team_lead::CRS-ROLE-RED-09", "red_team_lead", "CRS-ROLE-RED-09", ["L1", "L2", "L3"], 75.0, None, 0, "in_progress", None),
        ("sec_architect::CRS-AI-PQC-05", "sec_architect", "CRS-AI-PQC-05", ["L1", "L2", "L3", "L4"], 100.0, 98.0, 1, "completed", "CERT-PO-2027-ARCH05"),
        ("auditor_lead::CRS-ROLE-CISO-07", "auditor_lead", "CRS-ROLE-CISO-07", ["L1", "L2", "L3", "L4"], 100.0, 90.0, 2, "completed", "CERT-PO-2027-AUD07"),
        ("it_ops_peer::CRS-ROLE-PEER-10", "it_ops_peer", "CRS-ROLE-PEER-10", ["L1", "L2"], 50.0, None, 0, "in_progress", None),
    ]
    for key, user, course, lessons, pct, quiz, attempts, status, cert in enrollments:
        if not db.query(TrainingEnrollment).filter(TrainingEnrollment.enrollment_key == key).first():
            db.add(TrainingEnrollment(
                enrollment_key=key,
                username=user,
                course_code=course,
                completed_lessons_json=json.dumps(lessons),
                progress_pct=pct,
                quiz_score_pct=quiz,
                quiz_attempts=attempts,
                status=status,
                certificate_code=cert,
                completed_at=now - datetime.timedelta(days=2) if status == "completed" else None,
            ))
            added["training_enrollments"] += 1

    # 5. Additional flagship realistic incidents (avoiding duplicates)
    incidents = [
        SecurityIncident(
            incident_number="INC-2027-0106",
            title="Attempted Ransomware Lateral Movement on ERP Backup Target",
            severity="Critical",
            status="Containment",
            source_system="EDR / Immutable Backup Vault",
            affected_asset="BACKUP-IMMUTABLE-BR-01",
            mitre_technique="T1486 / T1490",
            description="Processo suspeito tentou remover snapshots locais e enumerar shares SMB em horário atípico. Política WORM/Object Lock bloqueou a deleção e disparou isolamento preventivo.",
            containment_action="Segmentação SMB aplicada via War-Room; snapshots imutáveis preservados.",
            playbook_executed="PB-RANSOMWARE-CONTAIN-01",
            assigned_analyst="blue_team_lead",
        ),
        SecurityIncident(
            incident_number="INC-2027-0107",
            title="Unsigned Container Image Blocked in Payments CI/CD Pipeline",
            severity="High",
            status="Eradication",
            source_system="DevSecOps Gate / Cosign",
            affected_asset="APP-JAVA-TOMCAT-PAY-03",
            mitre_technique="T1195.002",
            description="Deploy de imagem de container sem atestação Ed25519/Cosign válida foi barrado pelo gate Shift-Left antes da promoção para produção.",
            containment_action="Promoção bloqueada; ticket automático encaminhado para squad de pagamentos.",
            playbook_executed="PB-SUPPLY-CHAIN-GATE-01",
            assigned_analyst="sec_architect",
        ),
        SecurityIncident(
            incident_number="INC-2027-0108",
            title="Anomalous Remote Access Attempt on OT/ICS Substation Gateway",
            severity="Critical",
            status="Triage",
            source_system="Zeek / OT ZTNA Bastion",
            affected_asset="EDGE-ICS-VPN-EU-01",
            mitre_technique="T1133 / T0886",
            description="Múltiplas tentativas de autenticação fora da janela de manutenção originadas de endereço de saída Tor (referência RFC/Tor monitorada) contra gateway VPN ICS.",
            containment_action="Aguardando aprovação 4-Olhos para bloqueio total de conduíte IEC 62443.",
            playbook_executed="PB-OT-CONDUIT-ISOLATE-01",
            assigned_analyst="blue_team_lead",
        ),
    ]
    for inc in incidents:
        if not db.query(SecurityIncident).filter(SecurityIncident.incident_number == inc.incident_number).first():
            db.add(inc)
            added["security_incidents"] += 1

    db.commit()
    return added
