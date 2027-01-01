"""Policy-as-Code Enforcement Hub (v2027.54).

Implements the 4 canonical Policy-as-Code enforcement domains with real deterministic
policy evaluation (no mock passes), production-ready Rego/Gatekeeper/Conftest/Envoy
templates, and SHA-256 decision receipts:
1. Kubernetes         -> OPA Gatekeeper (privileged pods, required labels, allowed registries)
2. Infrastructure IaC -> Conftest / CI Gates (Terraform/OpenTofu plan checks)
3. Microservices/APIs -> Envoy / Sidecar / SDK (centralized ABAC/RBAC ext_authz)
4. AI Agents & Tools  -> Dynamic Tool-Call Interception (permissions, CUI boundary, 4-Eyes)
"""

import hashlib
import json
from typing import Any, Dict, List

from app.core.time_utils import utc_now_naive

ALLOWED_REGISTRIES = ("ghcr.io/panthera-onca/", "registry.internal.corp/", "gcr.io/panthera-prod/")
REQUIRED_K8S_LABELS = ("app", "owner", "data-classification")
SENSITIVE_AI_TOOLS = {"shell_exec", "delete_backup", "export_cui_external", "disable_firewall"}
FOUR_EYES_AI_TOOLS = {"isolate_tier0_host", "rotate_vault_key", "publish_tlp_amber"}

POLICY_CATALOG: List[Dict[str, Any]] = [
    {
        "domain_key": "kubernetes",
        "domain": "Kubernetes",
        "tool": "OPA Gatekeeper",
        "icon": "☸️",
        "objective": "Bloquear pods privilegiados, exigir labels obrigatórias e restringir repositórios de imagens.",
        "rego_template": (
            "package k8s.panthera.admission\n\n"
            "deny[msg] {\n"
            "  c := input.review.object.spec.containers[_]\n"
            "  c.securityContext.privileged == true\n"
            "  msg := sprintf(\"Container privilegiado bloqueado: %v\", [c.name])\n"
            "}\n"
            "deny[msg] {\n"
            "  required := {\"app\", \"owner\", \"data-classification\"}\n"
            "  missing := required - {k | input.review.object.metadata.labels[k]}\n"
            "  count(missing) > 0\n"
            "  msg := sprintf(\"Labels obrigatórias ausentes: %v\", [missing])\n"
            "}\n"
            "deny[msg] {\n"
            "  c := input.review.object.spec.containers[_]\n"
            "  not startswith(c.image, \"ghcr.io/panthera-onca/\")\n"
            "  msg := sprintf(\"Registry não autorizado: %v\", [c.image])\n"
            "}"
        ),
        "sample_bad": {
            "kind": "Pod",
            "metadata": {"name": "debug-pod", "labels": {"app": "debug"}},
            "spec": {"containers": [{"name": "shell", "image": "docker.io/untrusted/netcat:latest", "securityContext": {"privileged": True}}]},
        },
        "sample_good": {
            "kind": "Pod",
            "metadata": {"name": "payments-api", "labels": {"app": "payments", "owner": "secops-squad", "data-classification": "Confidential"}},
            "spec": {"containers": [{"name": "api", "image": "ghcr.io/panthera-onca/payments-api:1.4.0", "securityContext": {"privileged": False, "runAsNonRoot": True}}]},
        },
    },
    {
        "domain_key": "iac",
        "domain": "Infrastructure as Code",
        "tool": "Conftest / CI Gates",
        "icon": "🏗️",
        "objective": "Validar planos do Terraform ou OpenTofu antes do apply para impedir buckets públicos ou portas abertas.",
        "rego_template": (
            "package terraform.panthera.gate\n\n"
            "deny[msg] {\n"
            "  r := input.resource_changes[_]\n"
            "  r.type == \"aws_s3_bucket\"\n"
            "  r.change.after.acl == \"public-read\"\n"
            "  msg := sprintf(\"Bucket público bloqueado: %v\", [r.address])\n"
            "}\n"
            "deny[msg] {\n"
            "  r := input.resource_changes[_]\n"
            "  r.type == \"aws_security_group_rule\"\n"
            "  r.change.after.cidr_blocks[_] == \"0.0.0.0/0\"\n"
            "  r.change.after.from_port <= 22\n"
            "  r.change.after.to_port >= 22\n"
            "  msg := sprintf(\"SSH aberto para 0.0.0.0/0 bloqueado: %v\", [r.address])\n"
            "}"
        ),
        "sample_bad": {
            "resource_changes": [
                {"address": "aws_s3_bucket.logs", "type": "aws_s3_bucket", "change": {"after": {"acl": "public-read", "kms_encrypted": False}}},
                {"address": "aws_security_group_rule.ssh", "type": "aws_security_group_rule", "change": {"after": {"cidr_blocks": ["0.0.0.0/0"], "from_port": 22, "to_port": 22}}},
            ]
        },
        "sample_good": {
            "resource_changes": [
                {"address": "aws_s3_bucket.logs", "type": "aws_s3_bucket", "change": {"after": {"acl": "private", "kms_encrypted": True}}},
                {"address": "aws_security_group_rule.ssh", "type": "aws_security_group_rule", "change": {"after": {"cidr_blocks": ["10.200.0.0/16"], "from_port": 22, "to_port": 22}}},
            ]
        },
    },
    {
        "domain_key": "microservices",
        "domain": "Microsserviços e APIs",
        "tool": "Envoy / Sidecar / SDK",
        "icon": "🌐",
        "objective": "Centralizar regras finas de controle de acesso (ABAC/RBAC) sem duplicar código nas aplicações.",
        "rego_template": (
            "package envoy.authz\ndefault allow = false\n\n"
            "allow {\n"
            "  input.subject.tenant == input.resource.tenant\n"
            "  input.subject.clearance_level >= input.resource.required_clearance\n"
            "  input.subject.roles[_] == \"blue_team_soc\"\n"
            "  input.request.method != \"DELETE\"\n"
            "}"
        ),
        "sample_bad": {
            "subject": {"user": "ext_contractor", "role": "viewer", "tenant": "ORG-B", "clearance_level": 1},
            "resource": {"path": "/api/v1/secrets/rotate", "tenant": "ORG-A", "required_clearance": 3},
            "request": {"method": "DELETE"},
        },
        "sample_good": {
            "subject": {"user": "soc_lead", "role": "blue_team_soc", "tenant": "ORG-A", "clearance_level": 4},
            "resource": {"path": "/api/v1/defensive/incidents", "tenant": "ORG-A", "required_clearance": 2},
            "request": {"method": "POST"},
        },
    },
    {
        "domain_key": "ai_agents",
        "domain": "Agentes de IA e Ferramentas",
        "tool": "Interceptação de Tool Calls",
        "icon": "🤖",
        "objective": "Validar dinamicamente se um agente tem permissão para executar comandos ou acessar dados sensíveis.",
        "rego_template": (
            "package panthera.ai.tool_guard\ndefault decision = \"DENY\"\n\n"
            "decision = \"DENY\" {\n"
            "  input.data_classification in {\"CUI\", \"Restricted\"}\n"
            "  input.provider_air_gapped == false\n"
            "}\n"
            "decision = \"REQUIRE_4EYES\" {\n"
            "  input.tool_name in {\"isolate_tier0_host\", \"rotate_vault_key\"}\n"
            "}\n"
            "decision = \"ALLOW\" {\n"
            "  input.allowed_tools[_] == input.tool_name\n"
            "}"
        ),
        "sample_bad": {
            "agent_code": "AGT-DEV-FIX-02",
            "tool_name": "export_cui_external",
            "data_classification": "CUI",
            "provider_air_gapped": False,
            "allowed_tools": ["read_sast_report", "propose_patch"],
        },
        "sample_good": {
            "agent_code": "AGT-BLUE-01",
            "tool_name": "read_ocsf_events",
            "data_classification": "Internal",
            "provider_air_gapped": True,
            "allowed_tools": ["read_ocsf_events", "triage_incident"],
        },
    },
]


def evaluate_policy_input(domain_key: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministically evaluate a real input JSON against the chosen domain policy."""
    violations: List[str] = []
    decision = "ALLOW"
    remediation = "Nenhuma ação corretiva necessária — política atendida."

    if domain_key == "kubernetes":
        labels = (payload.get("metadata") or {}).get("labels") or {}
        missing = [k for k in REQUIRED_K8S_LABELS if not labels.get(k)]
        if missing:
            violations.append(f"Labels obrigatórias ausentes: {', '.join(missing)}")
        for c in ((payload.get("spec") or {}).get("containers") or []):
            sc = c.get("securityContext") or {}
            if sc.get("privileged") is True:
                violations.append(f"Container privilegiado bloqueado: {c.get('name', 'unnamed')}")
            img = str(c.get("image") or "")
            if not any(img.startswith(p) for p in ALLOWED_REGISTRIES):
                violations.append(f"Registry não autorizado para imagem: {img}")
        if violations:
            decision = "DENY"
            remediation = "Defina privileged=false, runAsNonRoot=true, labels (app, owner, data-classification) e imagem do registry interno."

    elif domain_key == "iac":
        for r in (payload.get("resource_changes") or []):
            addr = r.get("address", "resource")
            rtype = r.get("type", "")
            after = (r.get("change") or {}).get("after") or {}
            if rtype in ("aws_s3_bucket", "google_storage_bucket", "azurerm_storage_account"):
                if str(after.get("acl", "")).startswith("public") or after.get("public_access") is True:
                    violations.append(f"Bucket/storage público bloqueado: {addr}")
                if after.get("kms_encrypted") is False:
                    violations.append(f"Criptografia KMS/CMEK ausente: {addr}")
            if "security_group" in rtype or "firewall" in rtype:
                cidrs = after.get("cidr_blocks") or []
                fp = int(after.get("from_port", 9999) or 9999)
                tp = int(after.get("to_port", 0) or 0)
                if "0.0.0.0/0" in cidrs and ((fp <= 22 <= tp) or (fp <= 3389 <= tp)):
                    violations.append(f"Porta administrativa (SSH/RDP) exposta para 0.0.0.0/0: {addr}")
        if violations:
            decision = "DENY"
            remediation = "Configure acl='private', habilite KMS/CMEK e restrinja SSH/RDP ao CIDR corporativo/ZTNA antes do terraform apply."

    elif domain_key == "microservices":
        subj = payload.get("subject") or {}
        res = payload.get("resource") or {}
        req = payload.get("request") or {}
        if subj.get("tenant") and res.get("tenant") and subj["tenant"] != res["tenant"]:
            violations.append(f"Isolamento multi-tenant violado ({subj['tenant']} -> {res['tenant']})")
        if int(subj.get("clearance_level", 0) or 0) < int(res.get("required_clearance", 1) or 1):
            violations.append(f"Clearance insuficiente ({subj.get('clearance_level', 0)} < {res.get('required_clearance', 1)})")
        if str(req.get("method", "GET")).upper() == "DELETE" and subj.get("role") not in ("admin", "security_architect"):
            violations.append(f"Método DELETE negado para papel '{subj.get('role')}'")
        if violations:
            decision = "DENY"
            remediation = "Aplicar filtro ext_authz Envoy validando tenant, clearance e menor privilégio fora do código da aplicação."

    elif domain_key == "ai_agents":
        tool = str(payload.get("tool_name") or "")
        cls = str(payload.get("data_classification") or "Internal")
        airgap = bool(payload.get("provider_air_gapped", False))
        allowed = set(payload.get("allowed_tools") or [])
        if cls in ("CUI", "Restricted") and not airgap:
            violations.append(f"Bloqueio soberano: dados {cls} não podem sair para provedor de IA externo.")
            decision = "DENY"
        if tool in SENSITIVE_AI_TOOLS:
            violations.append(f"Tool call crítica bloqueada automaticamente: {tool}")
            decision = "DENY"
        elif tool in FOUR_EYES_AI_TOOLS:
            violations.append(f"Tool call Tier-0 ({tool}) exige aprovação humana Dual-Control 4-Olhos.")
            if decision != "DENY":
                decision = "REQUIRE_4EYES"
        elif allowed and tool not in allowed:
            violations.append(f"Agente {payload.get('agent_code', '')} não possui permissão para tool '{tool}'.")
            decision = "DENY"
        if violations:
            remediation = "Restringir allowed_tools do agente, fixar dados CUI/Restricted em provedor air-gapped (Ollama/Local) e rotear ações Tier-0 para 4-Olhos."
    else:
        raise ValueError(f"Unknown domain '{domain_key}'")

    canonical = json.dumps({"domain": domain_key, "decision": decision, "payload": payload}, sort_keys=True)
    receipt = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24].upper()
    return {
        "domain_key": domain_key,
        "decision": decision,
        "violations_count": len(violations),
        "violations": violations,
        "remediation": remediation,
        "decision_receipt_sha256": receipt,
        "evaluated_at": utc_now_naive().isoformat() + "Z",
    }


PLATFORM_DOCS_SECTIONS: List[Dict[str, Any]] = [
    {"category": "Comando & Visão", "tab": "cockpit", "icon": "🎛️", "title": "Cockpit Geral (Lentes por Função)", "summary": "Painel executivo unificado com postura CSMA, 9 critérios de segurança, cobertura MITRE ATT&CK v16.1, saúde de 8 domínios e exportação HTML/PDF/MD/CSV/JSON.", "workflow": "1) Escolha a lente (CISO, SOC, Red Team, Arquiteto, GRC ou TI). 2) Use a Busca Global para ir direto ao item. 3) Clique em Disparar para Pares ou Exportar Relatório.", "agents": ["AGT-GRC-01", "AGT-BLUE-01"]},
    {"category": "Comando & Visão", "tab": "orgs", "icon": "🏢", "title": "Empresas & Setores (UN ISIC Rev. 4 / GICS)", "summary": "Visão multiempresa cobrindo 6 categorias (Corporativo, Governo, ONGs, Universidades, Escolas, Defesa) e a Matriz Global ONU ISIC A–U + 24 divisões da Indústria de Transformação.", "workflow": "1) Selecione uma organização no topo ou crie nova. 2) Filtre pela Seção ISIC. 3) Clique em 'Aplicar Setor' para pré-configurar baselines regulatórios.", "agents": ["AGT-REG-01"]},
    {"category": "Comando & Visão", "tab": "assets", "icon": "🗺️", "title": "Ativos, Reconciliação & Mapa Global Interativo", "summary": "Conciliação universal de ativos (AWS, Azure, GCP, OCI, IBM, Alibaba, K8s, Edge, On-Prem, OT), descoberta de serviços, mapa SVG interativo com hover detalhado, agentes recomendados por recurso e conectores remotos seguros (preview dry-run).", "workflow": "1) Alterne entre Mapa e Grade Hubs. 2) Clique em um ativo para abrir o dossiê. 3) Acione o agente recomendado ou gere o comando de remediação/hardening.", "agents": ["AGT-ASSET-TEST-01", "AGT-OPS-AWS-01"]},
    {"category": "Comando & Visão", "tab": "spatial", "icon": "🖐️", "title": "Sala Espacial (XR Híbrida + MediaPipe Offline)", "summary": "Manipulação espacial com rastreamento local 21-pontos de mãos (MediaPipe Apache 2.0 em vendor/mediapipe/, zero CDN), modo Só Mãos, Tela Cheia, linha do tempo forense, filtros multidimensionais e ações contextuais por tema.", "workflow": "1) Clique em Gestos Ar (Opt-In) e use a mão para apontar/pinçar. 2) Use Tela Cheia (ESC sai) para salas de crise. 3) Clique em qualquer item para exibir ações do tema.", "agents": ["AGT-HUNT-01"]},
    {"category": "Defesa Ativa & Resposta", "tab": "blue", "icon": "🛡️", "title": "Blue Team, XDR/SOAR & War-Room de Contenção", "summary": "Fila de incidentes com playbooks SOAR, IoCs de referência, regras Sigma/KQL/YARA, War-Room de contenção em massa (5 playbooks + bloqueio de egress de IA) e alerta aos donos via canais multi-canal.", "workflow": "1) Triar incidentes abertos e acionar playbook. 2) Em ataque coordenado, use War-Room (preview dry-run → executar → restaurar).", "agents": ["AGT-BLUE-01", "AGT-ITDR-01", "AGT-HUNT-01"]},
    {"category": "Defesa Ativa & Resposta", "tab": "red", "icon": "🎯", "title": "Red Team, CTEM, Attack Paths & Pentest", "summary": "CVEs CISA KEV priorizadas por EPSS, achados de pentest, emulação de adversários, modelos STRIDE e motor de Caminhos de Ataque (3 saltos) & Blast Radius com choke points.", "workflow": "1) Priorize CVEs KEV com maior EPSS. 2) Analise Attack Paths e corrija primeiro os choke points que quebram mais cadeias.", "agents": ["AGT-RED-01", "AGT-DEV-SAST-01"]},
    {"category": "Defesa Ativa & Resposta", "tab": "csma", "icon": "🕸️", "title": "4 Camadas CSMA & Malha Interativa", "summary": "Visão estruturada das 4 camadas CSMA (Analytics, Identity Fabric/CAEP, Policy-as-Code, Operações/SOAR) e topologia interativa da malha de conectores.", "workflow": "1) Inspecione telemetria entre conectores. 2) Teste políticas de malha e eventos CAEP.", "agents": ["AGT-SASE-01", "AGT-ARCH-01"]},
    {"category": "Autonomia & Operadores", "tab": "agents", "icon": "🤖", "title": "27 Agentes & Operadores Autônomos (Agnósticos a IA)", "summary": "13 de Segurança, 6 de ITSM/TI, 4 de Dev Auto-Fix e 4 de Cloud/Infra Ops. Compatível com Ollama/vLLM air-gapped, OpenAI, Anthropic, Gemini, Azure OpenAI e AWS Bedrock com roteamento soberano.", "workflow": "1) Vincule o provedor de IA adequado (CUI/ITAR sempre em air-gapped). 2) Execute agentes individualmente ou em orquestração por grupo.", "agents": ["AGT-CUI-01", "AGT-DEV-FIX-02", "AGT-OPS-K8S-03"]},
    {"category": "Autonomia & Operadores", "tab": "itsm", "icon": "🎫", "title": "ITSM & Disparo para Pares de TI e Negócio", "summary": "Integração bidirecional com ServiceNow, Jira SM e GLPI, geração automática de tickets com playbook de resolução e mensageria via Email, Teams, Slack e PagerDuty.", "workflow": "1) Gere tickets automáticos a partir de incidentes/CVEs. 2) Abra o modal de resolução guiada para copiar o CLI de correção e encerrar.", "agents": ["AGT-ITSM-SD-01", "AGT-ITSM-NET-04"]},
    {"category": "Autonomia & Operadores", "tab": "archlab", "icon": "📐", "title": "Lab de Arquitetura (26 Blueprints ISIC A–U)", "summary": "Concepção guiada com 26 blueprints alinhados à ONU ISIC Rev. 4, matriz STRIDE, 7 princípios de Privacy by Design (LGPD), plano de endurecimento P0–P2 com ativação em 1 clique e guardrails Terraform/OpenTofu/K8s/OCI.", "workflow": "1) Filtre ou busque uma indústria. 2) Analise STRIDE/PbD. 3) Clique em Aplicar Recomendados para elevar a postura até 100% e copie o IaC.", "agents": ["AGT-ARCH-01", "AGT-DEV-IAC-04"]},
    {"category": "Infraestrutura & Dados", "tab": "sase", "icon": "☁️", "title": "SASE/SSE, DevSecOps & Policy-as-Code Hub", "summary": "Políticas SD-WAN/FWaaS/SWG/CASB, pipelines CI/CD Shift-Left e Hub executável de Policy-as-Code (OPA Gatekeeper, Conftest IaC, Envoy ABAC/RBAC e Interceptação de Tool Calls de IA).", "workflow": "1) Valide políticas SASE e runs DevSecOps. 2) No Policy-as-Code Hub, teste payloads reais (Pod, Terraform, Envoy ou Tool Call) antes de promover.", "agents": ["AGT-SASE-01", "AGT-DSO-01", "AGT-SBOM-01"]},
    {"category": "Infraestrutura & Dados", "tab": "ingest", "icon": "📥", "title": "Ingestão Guiada & Arquitetura Híbrida OCSF", "summary": "Ingestão JSON/CSV/SARIF/SBOM com verificação de assinatura (Ed25519/Cosign), classificação CUI/Restricted e Plano Híbrido OCSF v1.3 (Hot Real-Time + 5 origens federadas Zero-Copy + Simulador FinOps).", "workflow": "1) Envie lotes de telemetria com verificação de integridade. 2) Use a Busca Híbrida OCSF para consultar Hot SQL ao vivo e planos pushdown federados.", "agents": ["AGT-SBOM-01", "AGT-CUI-01"]},
    {"category": "Governança & Resiliência", "tab": "iam", "icon": "🔐", "title": "Usuários, SoD, 4-Olhos, SCIM 2.0 & Cache Stateless", "summary": "RBAC + exceções granulares (allow/deny), fila Maker-Checker 4-Olhos, SSO OIDC/SAML + SCIM 2.0, troca de senha inicial, suspensão reversível, cache read-through, avatar via presign CDN, workers assíncronos e DAU/MAU por papel.", "workflow": "1) Aprove/rejeite ações Tier-0 na fila 4-Olhos (anti-autoaprovação). 2) Gerencie exceções granulares, status de conta e jobs SCIM no Inspetor de Perfil.", "agents": ["AGT-ITSM-IAM-02", "AGT-GRC-01"]},
    {"category": "Governança & Resiliência", "tab": "regulatory", "icon": "⚖️", "title": "Regulação, Linhas de Base & Perfis CISO", "summary": "27 linhas de base globais (BR/US/EU/UK/APAC/GLOBAL), monitoramento de novas regulações com SLA crítico, pacotes offline JSON/Air-Gap e perfis customizados por operação (Padrão, Crítico Regulado, Soberano/Defesa).", "workflow": "1) Crie o perfil da operação do CISO. 2) Monitore alertas regulatórios e importe pacotes JSON em ambientes isolados.", "agents": ["AGT-REG-01", "AGT-GRC-01"]},
    {"category": "Governança & Resiliência", "tab": "grc", "icon": "📋", "title": "GRC, Riscos & Conformidade", "summary": "Controles mapeados em NIST CSF 2.0, ISO/IEC 27001 e LGPD com gestão de riscos residuais, tratamento e rastreabilidade.", "workflow": "1) Revise controles com menor aderência. 2) Vincule planos de tratamento e acompanhe a evolução do score.", "agents": ["AGT-GRC-01"]},
    {"category": "Governança & Resiliência", "tab": "resilience", "icon": "🛟", "title": "Resiliência, Cofre & Break-the-Glass", "summary": "Cofre Fernet AES de segredos, backups imutáveis com verificação de integridade, testes de DR/RTO/RPO e sessões emergenciais Break-the-Glass com TTL e auditoria reforçada.", "workflow": "1) Valide backups imutáveis periodicamente. 2) Em emergência real, ative Break-the-Glass com justificativa formal e revogue após uso.", "agents": ["AGT-RES-01"]},
    {"category": "Governança & Resiliência", "tab": "audit", "icon": "🧾", "title": "Auditoria SHA-256, Evidence Pack Ed25519 & Readiness", "summary": "Trilha encadeada imutável (hash chain SHA-256), verificação de integridade, Evidence Pack assinado Ed25519 (RFC 8785) e scorecard honesto de prontidão para produção.", "workflow": "1) Verifique a integridade da cadeia SHA-256. 2) Gere e valide o Evidence Pack assinado offline para auditorias externas.", "agents": ["AGT-RES-01", "AGT-GRC-01"]},
    {"category": "Governança & Resiliência", "tab": "academy", "icon": "🎓", "title": "Panthera Academy (10 Cursos & Certificados)", "summary": "LMS interativo cobrindo Zero Trust, CSMA, SASE, DevSecOps, CTEM/XDR/ITDR, IA/PQC, LGPD/DORA e guias por papel com quizzes e emissão de certificados.", "workflow": "1) Escolha a trilha do seu papel. 2) Conclua aulas, faça a avaliação final e emita o certificado.", "agents": ["AGT-RES-01"]},
    {"category": "Governança & Resiliência", "tab": "reports", "icon": "📊", "title": "Central de Relatórios & Exportações", "summary": "Exportação estruturada (CSV, JSON, Markdown, HTML/PDF) de todos os domínios operacionais, inventário reconciliado, compliance e execução de agentes.", "workflow": "1) Selecione o domínio e formato desejado. 2) Exporte para comitês executivos, auditorias ou ingestão em BI.", "agents": ["AGT-GRC-01"]},
]


def render_manual_markdown() -> str:
    lines = [
        "# Panthera onca — Manual Completo de Operação & Funcionalidades",
        "",
        f"> Gerado automaticamente em `{utc_now_naive().isoformat()}Z` • Cybersecurity Mesh Operating Platform (MIT License)",
        "",
        "## 1. Módulos da Plataforma",
        "",
    ]
    for s in PLATFORM_DOCS_SECTIONS:
        lines += [
            f"### {s['icon']} {s['title']} (`{s['category']}`)",
            f"- **Objetivo:** {s['summary']}",
            f"- **Como operar:** {s['workflow']}",
            f"- **Agentes recomendados:** {', '.join(f'`{a}`' for a in s['agents'])}",
            "",
        ]
    lines += ["## 2. Casos de Uso Policy-as-Code", ""]
    for p in POLICY_CATALOG:
        lines += [
            f"### {p['icon']} {p['domain']} — {p['tool']}",
            f"- **Objetivo:** {p['objective']}",
            "```rego",
            p["rego_template"],
            "```",
            "",
        ]
    return "\n".join(lines)
