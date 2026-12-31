"""Unified secure export & printable report engine for Panthera onca."""

import csv
import html
import io
import json
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi.responses import HTMLResponse, PlainTextResponse, Response, StreamingResponse
from sqlalchemy.orm import Session

from app.core.time_utils import utc_iso, utc_now_naive
from app.core.validators import sanitize_csv_cell


def _safe_str(val: Any) -> str:
    if val is None:
        return ""
    if hasattr(val, "isoformat"):
        return val.isoformat()
    return str(val)


def to_csv_response(filename: str, columns: List[str], rows: List[Dict[str, Any]]) -> StreamingResponse:
    """UTF-8 BOM CSV with CWE-1236 formula neutralization for Excel compatibility."""
    buffer = io.StringIO()
    buffer.write("\ufeff")
    writer = csv.writer(buffer)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([sanitize_csv_cell(_safe_str(row.get(col, ""))) for col in columns])
    buffer.seek(0)
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def to_json_response(filename: str, payload: Any) -> Response:
    content = json.dumps(payload, ensure_ascii=False, indent=2, default=_safe_str)
    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def to_markdown_response(
    filename: str,
    title: str,
    subtitle: str,
    columns: List[str],
    rows: List[Dict[str, Any]],
    summary_items: Optional[List[Tuple[str, Any]]] = None,
) -> PlainTextResponse:
    lines = [
        f"# Panthera onca — {title}",
        f"{subtitle}",
        f"Gerado em: {utc_now_naive().strftime('%Y-%m-%d %H:%M UTC')}",
        "",
    ]
    if summary_items:
        lines.append("## Indicadores Principais")
        for label, val in summary_items:
            lines.append(f"- **{label}:** {_safe_str(val)}")
        lines.append("")
    if columns:
        lines.append("## Dados")
        lines.append("| " + " | ".join(columns) + " |")
        lines.append("| " + " | ".join(["---"] * len(columns)) + " |")
        for row in rows:
            vals = [_safe_str(row.get(c, "")).replace("|", "\\|").replace("\n", " ") for c in columns]
            lines.append("| " + " | ".join(vals) + " |")
    return PlainTextResponse(
        content="\n".join(lines),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def render_printable_html(
    title: str,
    subtitle: str,
    kpis: Optional[List[Tuple[str, Any]]] = None,
    sections: Optional[List[Dict[str, Any]]] = None,
    inline: bool = True,
    filename: Optional[str] = None,
) -> HTMLResponse:
    """Branded Pantanal Jaguar HTML report ready for browser Print / Save as PDF."""
    generated = utc_now_naive().strftime("%Y-%m-%d %H:%M UTC")
    kpi_html = ""
    if kpis:
        cards = "".join(
            f'<div class="kpi"><div class="kpi-label">{html.escape(_safe_str(k))}</div>'
            f'<div class="kpi-val">{html.escape(_safe_str(v))}</div></div>'
            for k, v in kpis
        )
        kpi_html = f'<div class="kpi-grid">{cards}</div>'

    sec_html_parts: List[str] = []
    for sec in sections or []:
        sec_title = html.escape(_safe_str(sec.get("title", "")))
        cols = sec.get("columns") or []
        rows = sec.get("rows") or []
        note = sec.get("note")
        note_html = f'<p class="note">{html.escape(_safe_str(note))}</p>' if note else ""
        if cols and rows:
            thead = "".join(f"<th>{html.escape(_safe_str(c))}</th>" for c in cols)
            tbody_rows = []
            for r in rows:
                cells = "".join(f"<td>{html.escape(_safe_str(r.get(c, '')))}</td>" for c in cols)
                tbody_rows.append(f"<tr>{cells}</tr>")
            table = f'<div class="table-wrap"><table><thead><tr>{thead}</tr></thead><tbody>{"".join(tbody_rows)}</tbody></table></div>'
        elif cols and not rows:
            table = '<p class="empty">Nenhum registro encontrado para os filtros aplicados.</p>'
        else:
            items = sec.get("bullets") or []
            table = "<ul>" + "".join(f"<li>{html.escape(_safe_str(i))}</li>" for i in items) + "</ul>"
        sec_html_parts.append(f"<section><h2>{sec_title}</h2>{note_html}{table}</section>")

    body = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Panthera onca — {html.escape(title)}</title>
<style>
  :root {{ color-scheme: dark light; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0B0F17; color: #E5E7EB; padding: 28px; }}
  .container {{ max-width: 1180px; margin: 0 auto; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; border-bottom: 2px solid #D97706; padding-bottom: 16px; margin-bottom: 22px; }}
  .brand {{ font-size: 13px; color: #F59E0B; font-weight: 700; letter-spacing: .06em; text-transform: uppercase; }}
  h1 {{ margin: 4px 0; font-size: 24px; color: #FFFFFF; }}
  .sub {{ font-size: 13px; color: #9CA3AF; }}
  .meta {{ text-align: right; font-size: 12px; color: #9CA3AF; }}
  .print-btn {{ margin-top: 8px; background: #F59E0B; color: #0B0F17; border: 0; border-radius: 8px; padding: 8px 14px; font-weight: 700; cursor: pointer; font-size: 12px; }}
  .print-btn:hover {{ background: #FBBF24; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 22px; }}
  .kpi {{ background: #111827; border: 1px solid #1F2937; border-left: 4px solid #F59E0B; border-radius: 12px; padding: 14px; }}
  .kpi-label {{ font-size: 11px; color: #9CA3AF; text-transform: uppercase; letter-spacing: .04em; }}
  .kpi-val {{ font-size: 22px; font-weight: 800; color: #FFFFFF; margin-top: 4px; }}
  section {{ background: #111827; border: 1px solid #1F2937; border-radius: 14px; padding: 18px; margin-bottom: 18px; page-break-inside: avoid; }}
  h2 {{ margin: 0 0 12px 0; font-size: 15px; color: #F59E0B; }}
  .note {{ font-size: 12px; color: #9CA3AF; margin: 0 0 10px 0; }}
  .empty {{ font-size: 12px; color: #9CA3AF; font-style: italic; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 11.5px; }}
  th, td {{ border-bottom: 1px solid #1F2937; padding: 8px 10px; text-align: left; vertical-align: top; word-break: break-word; }}
  th {{ background: #0B0F17; color: #F59E0B; text-transform: uppercase; font-size: 10.5px; letter-spacing: .03em; }}
  ul {{ margin: 0; padding-left: 18px; font-size: 12.5px; line-height: 1.65; }}
  footer {{ text-align: center; font-size: 11px; color: #6B7280; margin-top: 24px; padding-top: 12px; border-top: 1px solid #1F2937; }}
  @media print {{
    body {{ background: #FFFFFF !important; color: #111827 !important; padding: 12px; }}
    .print-btn {{ display: none !important; }}
    header {{ border-bottom-color: #B45309; }}
    h1, .kpi-val {{ color: #111827 !important; }}
    .brand, h2, th {{ color: #92400E !important; }}
    .kpi, section {{ background: #FFFFFF !important; border-color: #D1D5DB !important; }}
    th {{ background: #F3F4F6 !important; }}
    td, th {{ border-bottom-color: #E5E7EB !important; color: #111827 !important; }}
    .sub, .meta, .kpi-label, footer {{ color: #4B5563 !important; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <div class="brand">Panthera onca • Pantanal Edition CSMA 2027</div>
      <h1>{html.escape(title)}</h1>
      <div class="sub">{html.escape(subtitle)}</div>
    </div>
    <div class="meta">
      <div>Gerado em: <strong>{html.escape(generated)}</strong></div>
      <div>Classificação: Uso Interno / Governança</div>
      <button class="print-btn" onclick="window.print()">Imprimir / Salvar PDF</button>
    </div>
  </header>
  {kpi_html}
  {"".join(sec_html_parts)}
  <footer>Panthera onca Cybersecurity Mesh Operating Platform — Relatório gerado automaticamente com sanitização e rastreabilidade.</footer>
</div>
</body>
</html>"""
    headers = {}
    if not inline and filename:
        headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return HTMLResponse(content=body, headers=headers)


def build_report_response(
    fmt: str,
    base_name: str,
    title: str,
    subtitle: str,
    columns: List[str],
    rows: List[Dict[str, Any]],
    kpis: Optional[List[Tuple[str, Any]]] = None,
    extra_sections: Optional[List[Dict[str, Any]]] = None,
    json_meta: Optional[Dict[str, Any]] = None,
):
    fmt = (fmt or "csv").lower()
    if fmt == "json":
        payload = {
            "report": base_name,
            "title": title,
            "generated_at": utc_iso(),
            "total_records": len(rows),
            "meta": json_meta or {},
            "records": rows,
        }
        return to_json_response(f"{base_name}.json", payload)
    if fmt in ("markdown", "md"):
        return to_markdown_response(f"{base_name}.md", title, subtitle, columns, rows, summary_items=kpis)
    if fmt == "html":
        sections = list(extra_sections or [])
        if columns:
            sections.insert(0, {"title": title, "columns": columns, "rows": rows})
        return render_printable_html(
            title=title,
            subtitle=subtitle,
            kpis=kpis,
            sections=sections,
            inline=True,
            filename=f"{base_name}.html",
        )
    return to_csv_response(f"{base_name}.csv", columns, rows)


def fetch_dataset(
    db: Session,
    report_key: str,
    framework: Optional[str] = None,
    search: Optional[str] = None,
    resource_type: Optional[str] = None,
) -> Tuple[str, str, List[str], List[Dict[str, Any]], List[Tuple[str, Any]]]:
    """Return (title, subtitle, columns, rows, kpis) for any supported report_key."""
    from app.models.academy import TrainingCourse, TrainingEnrollment
    from app.models.agents import AgentExecutionLog, AutonomousSecurityAgent
    from app.models.architecture import AIAgentControl, PQCMigrationAsset, ZeroTrustPolicy
    from app.models.connectors import SecurityConnector
    from app.models.csma import IdentityFabricNode, OCSFSecurityEvent, PolicyAsCodeRule
    from app.models.defensive import DetectionRule, IdentityDevice, SecurityIncident, ThreatIntelIndicator
    from app.models.governance_ops import DispatchMessage, ITSMTicket
    from app.models.grc import GRCControl, GRCRisk
    from app.models.offensive import ExposureVulnerability, PentestFinding
    from app.models.threat_modeling import OffensiveToolScan, ThreatModel
    from app.models.platform_pillars import (
        AwarenessCampaign,
        CTEMAsset,
        DevSecOpsPipelineRun,
        IngestionRecord,
        ITDRThreatEvent,
        ResilienceTest,
        SaseEdgePolicy,
    )
    from app.models.users import AuditLog, User
    from app.services.sod_service import evaluate_sod_matrix

    if report_key == "grc_controls":
        q = db.query(GRCControl)
        if framework:
            q = q.filter(GRCControl.framework.ilike(f"%{framework}%"))
        items = q.order_by(GRCControl.framework.asc(), GRCControl.control_id.asc()).all()
        cols = ["control_id", "framework", "category", "title", "status", "compliance_score", "assigned_owner", "is_critical", "evidence_notes", "evidence_url"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        avg = round(sum(x.compliance_score for x in items) / max(1, len(items)), 1) if items else 0.0
        compliant = sum(1 for x in items if x.status == "compliant")
        return ("Controles GRC", f"Filtro: {framework or 'Todos'}", cols, rows, [("Total Controles", len(items)), ("Conformes", compliant), ("Score Médio", f"{avg}%")])

    if report_key == "grc_risks":
        items = db.query(GRCRisk).order_by(GRCRisk.residual_score.desc()).all()
        cols = ["risk_code", "title", "category", "likelihood", "impact", "inherent_score", "residual_score", "risk_tier", "treatment", "status", "owner", "mitigation_plan"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        avg_res = round(sum(x.residual_score for x in items) / max(1, len(items)), 1) if items else 0.0
        crit = sum(1 for x in items if x.risk_tier == "Critical")
        return ("Risk Register (Registro de Riscos)", "Avaliação de riscos inerentes e residuais", cols, rows, [("Total Riscos", len(items)), ("Críticos", crit), ("Residual Médio", f"{avg_res}/25")])

    if report_key == "audit_logs":
        q = db.query(AuditLog)
        if resource_type:
            q = q.filter(AuditLog.resource_type.ilike(f"%{resource_type}%"))
        if search:
            like = f"%{search}%"
            q = q.filter((AuditLog.details.ilike(like)) | (AuditLog.resource_id.ilike(like)) | (AuditLog.action.ilike(like)))
        items = q.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(2000).all()
        cols = ["id", "created_at", "actor_username", "actor_role", "action", "resource_type", "resource_id", "details", "ip_address", "status_code", "event_hash"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Trilha de Auditoria SHA-256", "Histórico imutável de operações da plataforma", cols, rows, [("Eventos Exportados", len(items)), ("Filtro Recurso", resource_type or "Todos")])

    if report_key == "incidents":
        items = db.query(SecurityIncident).order_by(SecurityIncident.created_at.desc()).all()
        cols = ["incident_number", "title", "severity", "status", "source_system", "affected_asset", "mitre_technique", "playbook_executed", "containment_action", "assigned_analyst", "created_at"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        crit = sum(1 for x in items if x.severity == "Critical")
        active = sum(1 for x in items if x.status != "Closed")
        return ("Incidentes de Segurança (SOC / SOAR)", "Fila de triagem, contenção e recuperação", cols, rows, [("Total", len(items)), ("Ativos", active), ("Críticos", crit)])

    if report_key == "devices":
        items = db.query(IdentityDevice).order_by(IdentityDevice.trust_score.desc()).all()
        cols = ["device_id", "device_name", "user_principal", "os_version", "passkey_enabled", "trust_score", "is_compliant", "conditional_access_status", "last_verified"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Dispositivos & Conditional Access", "Postura de saúde e conformidade de endpoints", cols, rows, [("Total Dispositivos", len(items)), ("Passkey Ativa", sum(1 for x in items if x.passkey_enabled))])

    if report_key == "detection_rules":
        items = db.query(DetectionRule).order_by(DetectionRule.rule_id.asc()).all()
        cols = ["rule_id", "name", "category", "mitre_mapping", "severity", "tuning_status", "false_positive_rate", "query_syntax"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Regras de Detecção (Sigma / XDR)", "Biblioteca de correlação mapeada para MITRE ATT&CK", cols, rows, [("Total Regras", len(items))])

    if report_key == "threat_intel":
        items = db.query(ThreatIntelIndicator).order_by(ThreatIntelIndicator.id.desc()).all()
        cols = ["ioc_type", "value", "threat_actor", "confidence_score", "source_feed", "tags", "is_blocked"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Indicadores de Comprometimento (Threat Intel IoCs)", "Feeds de inteligência e blocklist de borda", cols, rows, [("Total IoCs", len(items)), ("Bloqueados", sum(1 for x in items if x.is_blocked))])

    if report_key == "vulnerabilities":
        items = db.query(ExposureVulnerability).order_by(ExposureVulnerability.epss_score.desc()).all()
        cols = ["cve_id", "vulnerability_name", "affected_asset", "cvss_score", "epss_score", "is_in_cisa_kev", "asset_discovery_source", "fix_verification_status", "remediation_sla_deadline"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        kev = sum(1 for x in items if x.is_in_cisa_kev)
        return ("Vulnerabilidades (CISA KEV / EPSS)", "Priorização baseada em probabilidade de exploração", cols, rows, [("Total CVEs", len(items)), ("CISA KEV", kev)])

    if report_key == "pentest_findings":
        items = db.query(PentestFinding).order_by(PentestFinding.id.desc()).all()
        cols = ["finding_code", "title", "test_type", "severity", "target_asset", "retesting_status", "tester_alias", "risk_impact", "fix_guidance"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Achados de Pentest & Reteste", "Evidências ofensivas e status de correção", cols, rows, [("Total Achados", len(items))])

    if report_key == "offensive_scans":
        items = db.query(OffensiveToolScan).order_by(OffensiveToolScan.executed_at.desc()).all()
        cols = ["scan_id", "tool_name", "category", "target", "status", "findings_count", "telemetry_pushed_to_soc", "raw_output_summary", "executed_at"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Histórico de Scans Ofensivos", "Orquestração de ferramentas Red Team / CTEM", cols, rows, [("Total Scans", len(items))])

    if report_key == "threat_models":
        items = db.query(ThreatModel).order_by(ThreatModel.id.desc()).all()
        cols = ["model_code", "title", "system_target", "framework", "residual_risk_level", "mitigation_controls", "author"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Modelagem de Ameaças (STRIDE)", "Análise arquitetural e controles mitigatórios", cols, rows, [("Total Modelos", len(items))])

    if report_key == "csma_identities":
        items = db.query(IdentityFabricNode).order_by(IdentityFabricNode.risk_signal_score.desc()).all()
        cols = ["node_id", "principal_name", "principal_type", "source_idp", "assigned_roles", "excessive_privilege_flag", "risk_signal_score", "caep_session_status"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("CSMA Camada 1 — Identity Fabric & CAEP", "Identidades humanas, máquinas e agentes IA", cols, rows, [("Total Identidades", len(items)), ("Revogadas CAEP", sum(1 for x in items if x.caep_session_status == "Token Revoked"))])

    if report_key == "csma_ocsf":
        items = db.query(OCSFSecurityEvent).order_by(OCSFSecurityEvent.id.desc()).limit(500).all()
        cols = ["event_id", "category_name", "class_name", "raw_source_tool", "severity_id", "cross_domain_correlated", "actor_principal", "target_resource", "created_at"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("CSMA Camada 2 — Eventos OCSF v1.2", "Telemetria normalizada multi-fornecedor", cols, rows, [("Eventos", len(items))])

    if report_key == "csma_policies":
        items = db.query(PolicyAsCodeRule).order_by(PolicyAsCodeRule.policy_code.asc()).all()
        cols = ["policy_code", "name", "policy_language", "enforcement_mode", "compliance_mappings", "drift_detected", "compiled_native_targets"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("CSMA Camada 3 — Policy-as-Code (Rego/OPA)", "Políticas declarativas e detecção de drift", cols, rows, [("Total Políticas", len(items))])

    if report_key == "zero_trust":
        items = db.query(ZeroTrustPolicy).order_by(ZeroTrustPolicy.policy_id.asc()).all()
        cols = ["policy_id", "name", "resource_target", "identity_context_required", "continuous_verification_interval_sec", "microsegmentation_zone", "enforcement_status", "violations_24h"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Políticas Zero Trust", "Verificação contínua e microsegmentação", cols, rows, [("Total Políticas", len(items))])

    if report_key == "ai_agents":
        items = db.query(AIAgentControl).order_by(AIAgentControl.agent_id.asc()).all()
        cols = ["agent_id", "agent_name", "llm_model", "guardrails_enforced", "prompt_injection_shield", "tool_execution_sandboxed", "max_action_budget", "risk_level", "total_blocked_prompts"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("AI Agent Guardrails", "Controles de segurança para agentes e LLMs", cols, rows, [("Total Agentes LLM", len(items)), ("Prompts Bloqueados", sum(x.total_blocked_prompts or 0 for x in items))])

    if report_key == "pqc_assets":
        items = db.query(PQCMigrationAsset).order_by(PQCMigrationAsset.quantum_vulnerability_score.desc()).all()
        cols = ["asset_identifier", "system_name", "current_algorithm", "target_pqc_algorithm", "quantum_vulnerability_score", "migration_stage", "crypto_agility_supported", "target_migration_year"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Inventário de Migração PQC (FIPS 203/204)", "Prontidão pós-quântica e cripto-agilidade", cols, rows, [("Total Ativos", len(items))])

    if report_key == "sase_policies":
        items = db.query(SaseEdgePolicy).order_by(SaseEdgePolicy.component.asc()).all()
        cols = ["policy_code", "component", "name", "region_or_pop", "enforcement_mode", "shadow_it_apps_detected", "blocked_threats_24h", "encrypted_inspection_pct", "avg_latency_ms", "status"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Políticas SASE / SSE", "SD-WAN, FWaaS, SWG, CASB e ZTNA na borda", cols, rows, [("Total Políticas", len(items))])

    if report_key == "devsecops_runs":
        items = db.query(DevSecOpsPipelineRun).order_by(DevSecOpsPipelineRun.executed_at.desc()).all()
        cols = ["run_id", "repository", "branch", "pipeline_stage", "tool_name", "findings_critical", "findings_high", "findings_medium", "findings_low", "sbom_components_count", "gate_status", "executed_at"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Execuções DevSecOps (Shift-Left)", "SAST, SCA/SBOM, Containers, IaC e Secrets", cols, rows, [("Total Runs", len(items))])

    if report_key == "ctem_assets":
        items = db.query(CTEMAsset).order_by(CTEMAsset.risk_score.desc()).all()
        cols = ["asset_code", "name", "asset_type", "environment", "exposure_surface", "ctem_stage", "risk_score", "open_exposures_count", "owner", "source_tool"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Ativos do Ciclo CTEM (5 Etapas)", "Scoping, Discovery, Prioritization, Validation e Mobilization", cols, rows, [("Total Ativos", len(items))])

    if report_key == "itdr_events":
        items = db.query(ITDRThreatEvent).order_by(ITDRThreatEvent.detected_at.desc()).all()
        cols = ["event_code", "identity_principal", "identity_type", "threat_type", "severity", "source_idp", "source_ip", "risk_score", "response_status", "mitre_technique", "detected_at"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Eventos ITDR (Identidades Humanas e de Máquina)", "Detecção e resposta a ameaças de credenciais", cols, rows, [("Total Eventos", len(items))])

    if report_key == "awareness":
        items = db.query(AwarenessCampaign).order_by(AwarenessCampaign.id.desc()).all()
        cols = ["campaign_code", "title", "campaign_type", "target_department", "participants_count", "completed_count", "click_rate_pct", "report_rate_pct", "status"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Campanhas de Conscientização & Phishing", "Cultura de segurança e fator humano", cols, rows, [("Total Campanhas", len(items))])

    if report_key == "resilience":
        items = db.query(ResilienceTest).order_by(ResilienceTest.id.desc()).all()
        cols = ["test_code", "title", "test_type", "target_system", "backup_immutable", "air_gapped", "rto_target_minutes", "rto_actual_minutes", "rpo_target_minutes", "rpo_actual_minutes", "result", "tested_at"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Testes de Resiliência, DR & Backups Imutáveis", "Validação de RTO/RPO e proteção anti-ransomware", cols, rows, [("Total Testes", len(items))])

    if report_key == "organizations":
        from app.models.organizations import Organization
        items = db.query(Organization).order_by(Organization.posture_score.desc(), Organization.name.asc()).all()
        cols = ["org_code", "name", "entity_category", "sector_key", "parent_group", "country", "environment_tier", "endpoints_count", "users_count", "posture_score", "compliance_score", "active_incidents_count", "open_critical_cves", "risk_level", "adoption_status", "specialization_applied_count", "dpo_contact", "security_lead"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        avg_p = round(sum(x.posture_score for x in items) / len(items), 1) if items else 0.0
        return ("Portfólio Multi-Empresa & Setores", "Empresas, governo, ONGs, universidades e escolas em ambiente unificado", cols, rows, [("Total Entidades", len(items)), ("Postura Média", f"{avg_p}%")])

    if report_key == "itsm_tickets":
        items = db.query(ITSMTicket).order_by(ITSMTicket.synced_at.desc()).all()
        cols = ["ticket_key", "external_id", "provider", "title", "priority", "status", "ticket_type", "assigned_team", "sla_target", "linked_resource_type", "linked_resource_id", "synced_at"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Tickets ITSM Sincronizados", "ServiceNow, Jira SM e GLPI", cols, rows, [("Total Tickets", len(items))])

    if report_key == "dispatch_history":
        items = db.query(DispatchMessage).order_by(DispatchMessage.sent_at.desc()).all()
        cols = ["dispatch_code", "template_key", "target_audience", "severity", "subject", "channels_sent", "status", "sent_by", "sent_at"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Histórico de Disparos para Pares", "Comunicações enviadas para áreas de negócio e TI", cols, rows, [("Total Disparos", len(items))])

    if report_key == "iam_users":
        items = db.query(User).order_by(User.id.asc()).all()
        cols = ["id", "username", "full_name", "email", "role", "department", "preferred_language", "timezone", "is_active", "mfa_enabled", "passkey_registered", "last_login"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Usuários IAM & Papéis RBAC", "Inventário de acessos sem exposição de credenciais", cols, rows, [("Total Usuários", len(items)), ("Ativos", sum(1 for x in items if x.is_active))])

    if report_key == "sod_matrix":
        m = evaluate_sod_matrix(db)
        cols = ["role_key", "display_name", "department_scope", "active_users_count", "sod_compliant", "permissions", "incompatible_roles"]
        rows = [
            {
                "role_key": r["role_key"],
                "display_name": r["display_name"],
                "department_scope": r.get("department_scope", ""),
                "active_users_count": r.get("active_users_count", 0),
                "sod_compliant": r.get("sod_compliant", True),
                "permissions": ", ".join(r.get("permissions") or []),
                "incompatible_roles": ", ".join(r.get("incompatible_roles") or []),
            }
            for r in m.get("roles_audit", [])
        ]
        return ("Matriz de Segregação de Funções (SoD)", "Auditoria de papéis e conflitos RBAC", cols, rows, [("SoD Conforme", "Sim" if m.get("sod_enforced") else "Não"), ("Conflitos", m.get("total_role_conflicts", 0))])

    if report_key == "autonomous_agents":
        agents = db.query(AutonomousSecurityAgent).order_by(AutonomousSecurityAgent.id.asc()).all()
        cols = ["agent_code", "name", "security_function", "bound_role", "mode", "status", "total_runs", "total_findings", "total_actions_executed", "last_summary", "last_run_at"]
        rows = [{c: getattr(x, c) for c in cols} for x in agents]
        logs_count = db.query(AgentExecutionLog).count()
        return ("Agentes Autônomos de Segurança, ITSM & Dev", "Status, ciclos e ações dos 18 agentes especializados", cols, rows, [("Agentes", len(agents)), ("Execuções Totais", logs_count)])

    if report_key == "academy_progress":
        courses_map = {c.course_code: c for c in db.query(TrainingCourse).all()}
        enrs = db.query(TrainingEnrollment).order_by(TrainingEnrollment.username.asc(), TrainingEnrollment.course_code.asc()).all()
        cols = ["username", "course_code", "course_title", "category", "status", "progress_pct", "quiz_score_pct", "quiz_attempts", "certificate_code", "completed_at"]
        rows = []
        for e in enrs:
            c = courses_map.get(e.course_code)
            rows.append({
                "username": e.username,
                "course_code": e.course_code,
                "course_title": c.title if c else e.course_code,
                "category": c.category if c else "",
                "status": e.status,
                "progress_pct": e.progress_pct,
                "quiz_score_pct": e.quiz_score_pct,
                "quiz_attempts": e.quiz_attempts,
                "certificate_code": e.certificate_code,
                "completed_at": e.completed_at,
            })
        certs = sum(1 for e in enrs if e.certificate_code)
        return ("Progresso & Certificados — Panthera Academy", "Treinamentos de cibersegurança e capacitação por papel", cols, rows, [("Matrículas", len(enrs)), ("Certificados Emitidos", certs)])

    if report_key == "connectors":
        items = db.query(SecurityConnector).order_by(SecurityConnector.pillar.asc(), SecurityConnector.name.asc()).all()
        cols = ["connector_key", "name", "pillar", "category", "tool_type", "endpoint_url", "protocol", "auth_type", "status", "latency_ms", "records_synced_count", "last_sync_time"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Inventário de Conectores CSMA", "Integrações Open-Source, Enterprise e Federal Feeds", cols, rows, [("Conectores", len(items))])

    if report_key == "ingest_history":
        items = db.query(IngestionRecord).order_by(IngestionRecord.ingested_at.desc()).all()
        cols = ["batch_id", "source_type", "source_vendor", "records_received", "records_persisted", "correlated_incidents_created", "status", "summary", "ingested_by", "ingested_at"]
        rows = [{c: getattr(x, c) for c in cols} for x in items]
        return ("Histórico de Ingestão Universal", "Lotes JSON, SARIF, SBOM, STIX e CSV processados", cols, rows, [("Total Lotes", len(items))])

    raise KeyError(f"Unknown report key: {report_key}")


REPORT_CATALOG: List[Dict[str, Any]] = [
    {"key": "executive", "group": "Executivo", "title": "Relatório Executivo CISO", "formats": ["html", "markdown", "json", "csv"], "permission": None},
    {"key": "grc_controls", "group": "GRC & Conformidade", "title": "Controles GRC (NIST/ISO/DORA/LGPD)", "formats": ["csv", "json", "html", "markdown"], "permission": None},
    {"key": "grc_risks", "group": "GRC & Conformidade", "title": "Risk Register (Registro de Riscos)", "formats": ["csv", "json", "html", "markdown"], "permission": None},
    {"key": "audit_logs", "group": "Governança & IAM", "title": "Trilha de Auditoria SHA-256", "formats": ["csv", "json", "html", "markdown"], "permission": "audit:read"},
    {"key": "iam_users", "group": "Governança & IAM", "title": "Usuários & Papéis RBAC", "formats": ["csv", "json", "html", "markdown"], "permission": "users:read"},
    {"key": "sod_matrix", "group": "Governança & IAM", "title": "Matriz de Segregação de Funções (SoD)", "formats": ["csv", "json", "html", "markdown"], "permission": "users:read"},
    {"key": "incidents", "group": "Defesa & Operações", "title": "Incidentes & Resposta SOAR", "formats": ["csv", "json", "html", "markdown"], "permission": None},
    {"key": "devices", "group": "Defesa & Operações", "title": "Dispositivos & Conditional Access", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "detection_rules", "group": "Defesa & Operações", "title": "Regras Sigma / XDR", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "threat_intel", "group": "Defesa & Operações", "title": "Threat Intel IoCs", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "vulnerabilities", "group": "Ofensivo & CTEM", "title": "CVEs (CISA KEV / EPSS)", "formats": ["csv", "json", "html", "markdown"], "permission": None},
    {"key": "pentest_findings", "group": "Ofensivo & CTEM", "title": "Achados de Pentest & Reteste", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "offensive_scans", "group": "Ofensivo & CTEM", "title": "Histórico de Scans Ofensivos", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "threat_models", "group": "Ofensivo & CTEM", "title": "Modelos de Ameaças (STRIDE)", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "ctem_assets", "group": "Ofensivo & CTEM", "title": "Ativos do Ciclo CTEM (5 Etapas)", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "csma_identities", "group": "Malha CSMA & Arq.", "title": "Identity Fabric & CAEP", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "csma_ocsf", "group": "Malha CSMA & Arq.", "title": "Telemetria OCSF v1.2", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "csma_policies", "group": "Malha CSMA & Arq.", "title": "Políticas Rego / OPA", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "zero_trust", "group": "Malha CSMA & Arq.", "title": "Políticas Zero Trust", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "ai_agents", "group": "Malha CSMA & Arq.", "title": "AI Agent Guardrails", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "pqc_assets", "group": "Malha CSMA & Arq.", "title": "Migração PQC (FIPS 203/204)", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "sase_policies", "group": "SASE & DevSecOps", "title": "Políticas SASE / SSE", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "devsecops_runs", "group": "SASE & DevSecOps", "title": "Pipelines DevSecOps (Shift-Left)", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "itdr_events", "group": "Malha CSMA & Arq.", "title": "Eventos ITDR", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "autonomous_agents", "group": "Automação & Dados", "title": "Agentes Autônomos de Segurança", "formats": ["csv", "json", "html", "markdown"], "permission": None},
    {"key": "connectors", "group": "Automação & Dados", "title": "Inventário de Conectores", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "ingest_history", "group": "Automação & Dados", "title": "Histórico de Ingestão", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "itsm_tickets", "group": "ITSM & Cultura", "title": "Tickets ITSM", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "dispatch_history", "group": "ITSM & Cultura", "title": "Histórico de Disparos para Pares", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "academy_progress", "group": "ITSM & Cultura", "title": "Panthera Academy (Progresso & Certificados)", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "awareness", "group": "ITSM & Cultura", "title": "Conscientização & Phishing", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "resilience", "group": "ITSM & Cultura", "title": "Testes de DR & Backups Imutáveis", "formats": ["csv", "json", "html"], "permission": None},
    {"key": "organizations", "group": "Executivo & GRC", "title": "Portfólio Multi-Empresa & Setores", "formats": ["csv", "json", "html"], "permission": None},
]


CSV_INGEST_TEMPLATES: Dict[str, Tuple[List[str], List[Dict[str, str]]]] = {
    "grc_controls": (
        ["control_id", "framework", "category", "title", "status", "compliance_score", "assigned_owner", "description"],
        [{"control_id": "PR.AA-09", "framework": "NIST CSF 2.0", "category": "Protect (PR)", "title": "MFA Phishing-Resistant", "status": "compliant", "compliance_score": "95", "assigned_owner": "IAM Team", "description": "FIDO2 enforced for privileged accounts"}],
    ),
    "stix_ioc": (
        ["ioc_type", "value", "threat_actor", "confidence_score", "source_feed", "is_blocked"],
        [{"ioc_type": "IP", "value": "198.51.100.25", "threat_actor": "APT-Sample", "confidence_score": "90", "source_feed": "OpenCTI", "is_blocked": "true"}],
    ),
    "ctem": (
        ["asset_code", "name", "asset_type", "environment", "ctem_stage", "risk_score", "owner"],
        [{"asset_code": "AST-API-99", "name": "Payments Edge API", "asset_type": "API", "environment": "Production", "ctem_stage": "Discovery", "risk_score": "78", "owner": "Platform Team"}],
    ),
    "itdr": (
        ["identity_principal", "identity_type", "threat_type", "severity", "source_idp", "risk_score", "mitre_technique"],
        [{"identity_principal": "svc-billing@corp.local", "identity_type": "Machine / API", "threat_type": "Impossible Travel", "severity": "High", "source_idp": "Entra ID", "risk_score": "82", "mitre_technique": "T1078"}],
    ),
    "sase": (
        ["policy_code", "component", "name", "region_or_pop", "enforcement_mode", "avg_latency_ms"],
        [{"policy_code": "SASE-SWG-99", "component": "SWG", "name": "Block Newly Registered Domains", "region_or_pop": "GRU-SP", "enforcement_mode": "Enforced", "avg_latency_ms": "14"}],
    ),
    "awareness": (
        ["campaign_code", "title", "campaign_type", "target_department", "participants_count", "completed_count", "click_rate_pct", "report_rate_pct"],
        [{"campaign_code": "AWR-2027-Q1", "title": "Simulação Phishing Q1", "campaign_type": "Phishing Simulation", "target_department": "All", "participants_count": "200", "completed_count": "185", "click_rate_pct": "4.5", "report_rate_pct": "62.0"}],
    ),
    "resilience": (
        ["test_code", "title", "test_type", "target_system", "backup_immutable", "air_gapped", "rto_target_minutes", "rto_actual_minutes", "rpo_target_minutes", "rpo_actual_minutes", "result"],
        [{"test_code": "DR-2027-99", "title": "Restore Cofre Imutável", "test_type": "Immutable Backup Restore", "target_system": "Core DB", "backup_immutable": "true", "air_gapped": "true", "rto_target_minutes": "30", "rto_actual_minutes": "22", "rpo_target_minutes": "15", "rpo_actual_minutes": "10", "result": "Passed"}],
    ),
}
