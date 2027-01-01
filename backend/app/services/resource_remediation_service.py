"""Role-Based Notifications, Remote Resource Remediation Connectors & Specialized Agent Recommender (v2027.41)."""

import hashlib
import uuid
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.time_utils import utc_now_naive
from app.models.agents import AutonomousSecurityAgent
from app.models.approvals import ApprovalRequest
from app.models.asset_inventory import ReconciledAsset
from app.models.defensive import SecurityIncident
from app.models.offensive import ExposureVulnerability, PentestFinding
from app.models.regulatory import RegulatoryAlert
from app.services.approval_service import create_approval_request
from app.services.asset_reconciliation_service import PROVIDER_LABELS, apply_asset_improvement
from app.services.sod_service import append_chained_audit_log

REMOTE_CONNECTORS: List[Dict[str, Any]] = [
    {"key": "aws_ssm", "name": "AWS SSM / IAM / Security Groups", "providers": ["aws"], "protocol": "HTTPS SigV4", "auth": "IAM Role / OIDC"},
    {"key": "azure_run", "name": "Azure Run Command / NSG / Defender", "providers": ["azure"], "protocol": "REST OAuth2", "auth": "Managed Identity / Workload ID"},
    {"key": "gcp_osconfig", "name": "GCP OS Config / VPC Firewall / IAM", "providers": ["gcp"], "protocol": "REST / gRPC", "auth": "Workload Identity Federation"},
    {"key": "oci_bastion", "name": "OCI Cloud Guard / Bastion / NSG", "providers": ["oci"], "protocol": "HTTPS Signed", "auth": "Instance Principal"},
    {"key": "ibm_alibaba", "name": "IBM Cloud / Alibaba Cloud API", "providers": ["ibm_cloud", "alibaba"], "protocol": "HTTPS STS", "auth": "STS / IAM Token"},
    {"key": "k8s_api", "name": "Kubernetes API (NetworkPolicy / PSS)", "providers": ["kubernetes"], "protocol": "mTLS 6443", "auth": "Kubeconfig / ServiceAccount"},
    {"key": "ssh_ansible", "name": "On-Premises SSH / Ansible / WinRM", "providers": ["on_prem", "hybrid"], "protocol": "SSH ED25519 / WinRM TLS", "auth": "Short-Lived Cert / Vault"},
    {"key": "edge_fw", "name": "Edge Firewall / VPN / WAF API", "providers": ["edge_network"], "protocol": "HTTPS mTLS", "auth": "API Key (Vault)"},
    {"key": "ot_ztna", "name": "OT / ICS ZTNA Conduit (Purdue L1–L3)", "providers": ["ot_ics"], "protocol": "ZTNA / mTLS", "auth": "FIDO2 + 4-Eyes Approval"},
]

REMOTE_ACTIONS: List[Dict[str, str]] = [
    {"key": "apply_hardening", "label": "Aplicar Hardening / Baseline CIS", "mode": "proactive"},
    {"key": "isolate_network", "label": "Isolar Rede / Restringir Ingress", "mode": "reactive"},
    {"key": "patch_upgrade", "label": "Aplicar Patch / Upgrade de Segurança", "mode": "remediation"},
    {"key": "rotate_credentials", "label": "Rotacionar Credenciais / Revogar Sessão", "mode": "reactive"},
    {"key": "verify_backup", "label": "Validar Snapshot / Backup Imutável", "mode": "resilience"},
]


def default_connector_for_provider(provider: str) -> str:
    for c in REMOTE_CONNECTORS:
        if provider in c["providers"]:
            return c["key"]
    return "ssh_ansible"


def build_remote_command_blueprint(asset: ReconciledAsset, connector_key: str, action_key: str) -> Dict[str, Any]:
    """Generate safe, accurate, provider-native remediation/containment command blueprint (zero shell exec)."""
    uid = asset.asset_uid
    reg = asset.region or "sa-east-1"

    templates = {
        ("aws_ssm", "apply_hardening"): f"aws ssm send-command --region {reg} --document-name 'AWS-RunShellScript' --parameters commands='CIS-hardening-baseline.sh' --targets Key=tag:AssetUID,Values={uid}",
        ("aws_ssm", "isolate_network"): f"aws ec2 modify-instance-attribute --region {reg} --instance-id <INSTANCE_ID> --groups <SG_QUARANTINE_ID>  # Isolate {uid}",
        ("aws_ssm", "patch_upgrade"): f"aws ssm send-command --region {reg} --document-name 'AWS-RunPatchBaseline' --parameters Operation=Install --targets Key=tag:AssetUID,Values={uid}",
        ("aws_ssm", "rotate_credentials"): f"aws iam list-access-keys --user-name <PRINCIPAL> && aws secretsmanager rotate-secret --secret-id panthera/{uid}",
        ("aws_ssm", "verify_backup"): f"aws backup list-recovery-points-by-resource --region {reg} --resource-arn <ARN_FOR_{uid}>",
        ("azure_run", "isolate_network"): f"az network nsg rule create -g <RG> --nsg-name <NSG> -n Quarantine-{uid[:16]} --priority 100 --access Deny --direction Inbound --source-address-prefixes '*'",
        ("azure_run", "apply_hardening"): f"az vm run-command invoke -g <RG> -n {uid} --command-id RunShellScript --scripts '@cis-hardening.sh'",
        ("azure_run", "patch_upgrade"): f"az vm assess-patches -g <RG> -n {uid} && az vm install-patches -g <RG> -n {uid} --maximum-duration PT2H",
        ("gcp_osconfig", "isolate_network"): f"gcloud compute firewall-rules create quarantine-{uid.lower()[:20]} --action=DENY --rules=all --direction=INGRESS --target-tags={uid.lower()[:20]}",
        ("gcp_osconfig", "apply_hardening"): f"gcloud compute os-config os-policy-assignments create cis-{uid.lower()[:16]} --location={reg} --file=cis-policy.yaml",
        ("k8s_api", "isolate_network"): f"kubectl apply -f -  # NetworkPolicy default-deny-ingress in namespace for {uid} (podSelector: app={uid.lower()})",
        ("k8s_api", "apply_hardening"): f"kubectl label ns <NAMESPACE> pod-security.kubernetes.io/enforce=restricted --overwrite  # {uid}",
        ("edge_fw", "isolate_network"): f"POST /api/v2/firewall/quarantine  {{\"asset_uid\": \"{uid}\", \"action\": \"DENY_EXTERNAL_INGRESS\", \"tls_min\": \"1.3\"}}",
        ("ot_ztna", "isolate_network"): f"IEC62443-Conduit ACL: restrict {uid} (Purdue {reg}) to authorized engineering ZTNA bastion only (4-Eyes required)",
        ("ssh_ansible", "apply_hardening"): f"ansible-playbook -i inventory.ini playbooks/cis_hardening.yml --limit {uid} --check  # remove --check after approval",
        ("ssh_ansible", "patch_upgrade"): f"ansible-playbook -i inventory.ini playbooks/security_patch.yml --limit {uid}",
        ("ssh_ansible", "isolate_network"): f"ansible {uid} -m community.general.ufw -a 'state=enabled policy=deny'  # preserve management CIDR",
    }
    cmd = templates.get(
        (connector_key, action_key),
        f"# [{connector_key}] Action={action_key} Target={uid} Region={reg} Provider={asset.provider} (configure live API token to execute)",
    )
    conn_meta = next((c for c in REMOTE_CONNECTORS if c["key"] == connector_key), REMOTE_CONNECTORS[-3])
    return {
        "connector": conn_meta,
        "action_key": action_key,
        "asset_uid": uid,
        "command_blueprint": cmd,
        "requires_dual_control": (action_key in ("isolate_network", "rotate_credentials") and asset.criticality == "Tier-0"),
    }


def recommend_agents_for_asset(db: Session, asset: ReconciledAsset) -> List[Dict[str, Any]]:
    """Rank specialized Panthera agents best suited to remediate, contain, or test this exact resource."""
    agents = {a.agent_code: a for a in db.query(AutonomousSecurityAgent).all()}
    recs: List[Dict[str, Any]] = []

    def add(code: str, score: int, reason: str, priority_action: str):
        ag = agents.get(code)
        if not ag or any(r["agent_code"] == code for r in recs):
            return
        recs.append({
            "agent_code": code,
            "name": ag.name,
            "mode": ag.mode,
            "bound_role": ag.bound_role,
            "match_score": score,
            "reason": reason,
            "priority_action": priority_action,
        })

    # Always recommend universal tester
    add("AGT-ASSET-TEST-01", 96, f"Testa 8 controles defensivos específicos para {PROVIDER_LABELS.get(asset.provider, asset.provider)} / {asset.asset_category}.", "Testar & gerar guia P0–P3")

    # Hyperscaler / Platform operators
    if asset.provider == "aws":
        add("AGT-OPS-AWS-01", 98, "Operador especializado em AWS (IAM, Security Groups, S3, KMS, IMDSv2).", "Auditar/endurecer conta AWS")
    elif asset.provider in ("azure", "gcp"):
        add("AGT-OPS-AZG-02", 97, f"Operador especializado em {PROVIDER_LABELS.get(asset.provider)} (IAM, NSG/VPC, Private Endpoint).", "Auditar/endurecer recurso cloud")
    elif asset.provider == "kubernetes" or asset.asset_category == "Container":
        add("AGT-OPS-K8S-03", 98, "Especialista Kubernetes (PSS Restricted, NetworkPolicy, RBAC, imagens assinadas).", "Blindar namespace/pod")

    # Issue-driven specialists
    if asset.open_cves_count > 0:
        add("AGT-RED-01", 95, f"{asset.open_cves_count} CVE(s) aberta(s) — valida explorabilidade real e priorização KEV/EPSS.", "Validar & priorizar CVE")
        add("AGT-DEV-FIX-02", 91, "Sugere correção/patch automatizado e valida pipeline Shift-Left.", "Gerar remediação de código")
    if asset.open_incidents_count > 0:
        add("AGT-BLUE-01", 97, f"{asset.open_incidents_count} incidente(s) ativo(s) — orquestra triagem SOAR e contenção.", "Conter incidente ativo")
        add("AGT-HUNT-01", 89, "Correlaciona eventos OCSF e IoCs para rastrear movimento lateral.", "Caça a ameaças retroativa")
    if asset.open_findings_count > 0:
        add("AGT-DEV-SAST-01", 88, f"{asset.open_findings_count} achado(s) de pentest pendente(s) de reteste/correção.", "Revisar código & reteste")

    # Category & classification specialists
    if asset.asset_category == "Identity":
        add("AGT-ITDR-01", 96, "Ativo de identidade — avalia privilégios excessivos, MFA FIDO2 e revogação CAEP.", "Revisar IAM/CAEP")
    if asset.asset_category in ("Network", "API"):
        add("AGT-SASE-01", 92, "Superfície de rede/API — endurece WAF, TLS 1.3, mTLS e políticas ZTNA.", "Endurecer borda SASE/WAF")
        add("AGT-ITSM-NET-04", 84, "Coordena regras de firewall/DMZ e mudança com o time de redes.", "Abrir change de rede")
    if asset.asset_category in ("Database", "Storage"):
        add("AGT-RES-01", 93, "Ativo crítico de dados — valida backups imutáveis e testes de restore.", "Verificar backup WORM")
    if asset.data_classification in ("CUI", "Restricted"):
        add("AGT-CUI-01", 95, f"Classificação {asset.data_classification} — garante fronteira soberana ITAR/LGPD e teto AI-LOCAL.", "Auditar fronteira CUI")
    if asset.asset_category == "Security":
        add("AGT-ARCH-01", 92, "Ativo criptográfico/KMS — acompanha crypto-agility e transição PQC FIPS 203/204.", "Avaliar prontidão PQC")

    add("AGT-GRC-01", 78, "Verifica aderência contínua a NIST CSF 2.0, ISO 27001, DORA, CMMC e LGPD.", "Mapear evidência GRC")
    recs.sort(key=lambda r: r["match_score"], reverse=True)
    return recs[:6]


def execute_remote_resource_action(
    db: Session,
    asset_uid: str,
    connector_key: str,
    action_key: str,
    dry_run: bool = True,
    actor: str = "operator",
    role: str = "security_architect",
) -> Dict[str, Any]:
    asset = db.query(ReconciledAsset).filter(ReconciledAsset.asset_uid == asset_uid).first()
    if not asset:
        raise ValueError(f"Asset '{asset_uid}' not found.")
    bp = build_remote_command_blueprint(asset, connector_key, action_key)

    if dry_run:
        return {
            "status": "dry_run_preview",
            "delivery_mode": "preview_only",
            "blueprint": bp,
            "message": f"Preview pronto para {asset.asset_uid} via {bp['connector']['name']}.",
        }

    # Route Tier-0 destructive/containment actions through Dual-Control 4-Eyes
    if bp["requires_dual_control"]:
        req = create_approval_request(
            db=db,
            action_type="isolate_tier0_host" if action_key == "isolate_network" else "rotate_vault_key",
            title=f"[REMOTO:{connector_key}] {action_key} em {asset.asset_uid}",
            target_resource=asset.asset_uid,
            justification=f"Comando preparado: {bp['command_blueprint']}",
            requested_by=actor,
            requested_role=role,
            risk_tier="Critical",
        )
        return {
            "status": "queued_for_dual_control",
            "delivery_mode": "dual_control_4eyes",
            "approval_code": req.request_code,
            "blueprint": bp,
            "message": f"Ativo Tier-0: ação enviada para Fila 4-Olhos ({req.request_code}).",
        }

    # Safe control-plane execution + posture refresh (never runs arbitrary shell locally!)
    improvement = None
    if action_key in ("apply_hardening", "verify_backup", "patch_upgrade"):
        improvement = apply_asset_improvement(
            db,
            asset_uid=asset.asset_uid,
            mode="proactive_hardening",
            action_title=f"[{bp['connector']['name']}] {action_key}",
            actor=actor,
            role=role,
        )

    exec_code = f"RACT-{utc_now_naive().strftime('%Y%m%d')}-{uuid.uuid4().hex[:5].upper()}"
    digest = hashlib.sha256(bp["command_blueprint"].encode("utf-8")).hexdigest()
    append_chained_audit_log(
        db=db,
        actor_username=actor,
        actor_role=role,
        action="RESOURCE_REMOTE_ACTION",
        resource_type="ASSET_INVENTORY",
        resource_id=asset.asset_uid,
        details=f"{exec_code} | connector={connector_key} action={action_key} sha256={digest[:16]} | mode=control_plane_recorded",
    )
    return {
        "execution_code": exec_code,
        "status": "executed_control_plane",
        "delivery_mode": "control_plane_recorded",
        "command_sha256": digest,
        "blueprint": bp,
        "improvement": improvement,
        "message": f"Ação {action_key} registrada ({exec_code}). Use o blueprint abaixo para execução via conector real.",
    }


def build_role_notifications(db: Session, role_filter: Optional[str] = None) -> Dict[str, Any]:
    """Generate actionable, role-scoped in-app notifications linking directly to assets, remediation & agents."""
    notifs: List[Dict[str, Any]] = []
    assets = db.query(ReconciledAsset).all()
    asset_map = {a.asset_uid: a for a in assets}

    # 1. Critical / Exposed Assets with open CVEs
    for v in db.query(ExposureVulnerability).filter(ExposureVulnerability.fix_verification_status != "Fix Verified").all():
        uid_guess = next((k for k in asset_map if k in v.affected_asset.upper().replace("_", "-").replace(".", "-") or v.affected_asset.upper().replace("_", "-") in k), None)
        ag_code = "AGT-OPS-AWS-01" if (uid_guess and asset_map[uid_guess].provider == "aws") else ("AGT-RED-01")
        notifs.append({
            "id": f"NTF-CVE-{v.cve_id}",
            "severity": "Critical" if v.is_in_cisa_kev else "High",
            "category": "Vulnerability / Patch",
            "target_roles": ["admin", "ciso_grc", "red_team_offensive", "blue_team_soc", "security_architect", "it_ops_peer"],
            "title": f"{v.cve_id} aberta em {v.affected_asset}",
            "summary": f"CVSS {v.cvss_score} • EPSS {round((v.epss_score or 0)*100,1)}% • {'CISA KEV' if v.is_in_cisa_kev else 'Monitorada'}",
            "asset_uid": uid_guess,
            "target_tab": "assets" if uid_guess else "red",
            "recommended_agent": ag_code,
            "recommended_action": "Remediar CVE & Hardening",
        })

    # 2. Active Security Incidents
    for inc in db.query(SecurityIncident).filter(SecurityIncident.status != "Closed").limit(6).all():
        uid_guess = next((k for k in asset_map if (inc.affected_asset or "").upper()[:12] in k), None)
        notifs.append({
            "id": f"NTF-INC-{inc.incident_number}",
            "severity": inc.severity,
            "category": "Active Incident",
            "target_roles": ["admin", "ciso_grc", "blue_team_soc", "it_ops_peer"],
            "title": f"{inc.incident_number}: {inc.title}",
            "summary": f"Status: {inc.status} • Ativo: {inc.affected_asset}",
            "asset_uid": uid_guess,
            "target_tab": "assets" if uid_guess else "blue",
            "recommended_agent": "AGT-BLUE-01",
            "recommended_action": "Conter Incidente",
        })

    # 3. Pending Dual-Control 4-Eyes Approvals
    for ap in db.query(ApprovalRequest).filter(ApprovalRequest.status == "pending").limit(6).all():
        uid_guess = ap.target_resource if ap.target_resource in asset_map else None
        notifs.append({
            "id": f"NTF-APR-{ap.request_code}",
            "severity": ap.risk_tier,
            "category": "4-Eyes Approval",
            "target_roles": ["admin", "ciso_grc", "grc_auditor", "security_architect"],
            "title": f"Aprovação 4-Olhos pendente: {ap.request_code}",
            "summary": f"{ap.title} (Maker: {ap.requested_by})",
            "asset_uid": uid_guess,
            "target_tab": "iam",
            "recommended_agent": "AGT-GRC-01",
            "recommended_action": "Revisar & Aprovar",
        })

    # 4. Open Pentest Findings
    for f in db.query(PentestFinding).filter(PentestFinding.retesting_status != "Retested & Verified").limit(4).all():
        notifs.append({
            "id": f"NTF-PT-{f.finding_code}",
            "severity": f.severity,
            "category": "Pentest Finding",
            "target_roles": ["admin", "red_team_offensive", "security_architect", "it_ops_peer"],
            "title": f"{f.finding_code}: {f.title}",
            "summary": f"Alvo: {f.target_asset} • {f.retesting_status}",
            "asset_uid": None,
            "target_tab": "red",
            "recommended_agent": "AGT-DEV-FIX-02",
            "recommended_action": "Corrigir & Retestar",
        })

    # 5. New Regulatory Alerts
    for al in db.query(RegulatoryAlert).filter(RegulatoryAlert.status == "new").limit(4).all():
        notifs.append({
            "id": f"NTF-REG-{al.alert_code}",
            "severity": al.impact_level,
            "category": "Regulatory Alert",
            "target_roles": ["admin", "ciso_grc", "grc_auditor"],
            "title": f"[{al.region}] {al.title}",
            "summary": f"{al.authority} • SLA: {al.detected_sla or 'revisar'}",
            "asset_uid": None,
            "target_tab": "regulatory",
            "recommended_agent": "AGT-REG-01",
            "recommended_action": "Avaliar Aderência",
        })

    sev_ord = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    notifs.sort(key=lambda x: sev_ord.get(x["severity"], 9))

    if role_filter and role_filter not in ("all", ""):
        filtered = [n for n in notifs if role_filter in n["target_roles"]]
    else:
        filtered = notifs

    return {
        "role_filter": role_filter or "all",
        "total_all": len(notifs),
        "total_for_role": len(filtered),
        "shown_count": len(filtered[:40]),
        "critical_count": sum(1 for n in filtered if n["severity"] == "Critical"),
        "available_roles": ["all", "admin", "ciso_grc", "blue_team_soc", "red_team_offensive", "security_architect", "grc_auditor", "it_ops_peer"],
        "notifications": filtered[:40],
    }
