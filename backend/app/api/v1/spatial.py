"""Spatial Command Wall (XR / Hybrid SOC) — Forensic Timeline Scrubbing, Multidimensional Cross-Filters & Explainable Pre-Risk."""

import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.core.time_utils import utc_now_naive
from app.models.agents import AgentExecutionLog
from app.models.connectors import SecurityConnector
from app.models.csma import OCSFSecurityEvent
from app.models.defensive import SecurityIncident
from app.models.grc import GRCRisk
from app.models.offensive import ExposureVulnerability
from app.models.platform_pillars import ITDRThreatEvent
from app.models.resilience_btg import EncryptedBackupRecord
from app.models.users import AuditLog
from app.services.sod_service import evaluate_sod_matrix

router = APIRouter(prefix="/spatial", tags=["Spatial Command Wall & Forensic Timeline"])


def _iso(dt: Optional[datetime.datetime]) -> str:
    if not dt:
        return utc_now_naive().isoformat() + "Z"
    s = dt.isoformat()
    return s if s.endswith("Z") or "+" in s[10:] else s + "Z"


def _window_cutoff(window: str) -> Optional[datetime.datetime]:
    now = utc_now_naive()
    mapping = {
        "1h": datetime.timedelta(hours=1),
        "24h": datetime.timedelta(hours=24),
        "7d": datetime.timedelta(days=7),
        "30d": datetime.timedelta(days=30),
    }
    delta = mapping.get((window or "all").lower())
    return now - delta if delta else None


def _build_explainable_predictions(db: Session) -> List[Dict[str, Any]]:
    """Ethical, transparent, telemetry-driven Pre-Risk signals (NOT black-box crime prediction)."""
    predictions: List[Dict[str, Any]] = []

    kev_cves = [
        v for v in db.query(ExposureVulnerability).all()
        if getattr(v, "is_in_cisa_kev", False)
        and (getattr(v, "fix_verification_status", "") or "").lower() != "fix verified"
    ]
    for v in kev_cves[:4]:
        epss = float(getattr(v, "epss_score", 0.5) or 0.5)
        cvss = float(getattr(v, "cvss_score", 7.0) or 7.0)
        conf = round(min(96.0, max(52.0, epss * 65.0 + cvss * 3.0)), 1)
        predictions.append({
            "pred_id": f"PRISK-{v.cve_id}",
            "title": f"Risco de exploração ativa: {v.cve_id}",
            "asset_ref": getattr(v, "affected_asset", "Core Infra") or "Core Infra",
            "profile": "CTEM / Red Team",
            "severity": "Critical" if cvss >= 9.0 else "High",
            "confidence_pct": conf,
            "explainability_factors": [
                "Presente no catálogo CISA KEV",
                f"EPSS={round(epss * 100, 1)}% (probabilidade de exploração em 30d)",
                f"CVSS={cvss}",
                f"Status={getattr(v, 'fix_verification_status', 'Pending Fix')}",
            ],
            "recommended_action": "Priorizar patch/mitigação WAF e validar via reteste CTEM.",
            "bias_guardrail_status": "Technical-Only (Verified)",
            "human_review_required": True,
            "source_tab": "red",
            "timestamp": _iso(getattr(v, "remediation_sla_deadline", None) or getattr(v, "created_at", None)),
        })

    open_itdr = db.query(ITDRThreatEvent).filter(ITDRThreatEvent.response_status == "Detected").all()
    for e in open_itdr[:3]:
        risk = float(e.risk_score or 70.0)
        conf = round(min(94.0, max(55.0, risk * 0.92)), 1)
        predictions.append({
            "pred_id": f"PRISK-ITDR-{e.id}",
            "title": f"Possível escalonamento via identidade: {e.threat_type}",
            "asset_ref": e.identity_principal or "identity-unknown",
            "profile": e.identity_type or "Identity",
            "severity": e.severity or "High",
            "confidence_pct": conf,
            "explainability_factors": [
                f"Evento ITDR em aberto ({e.source_idp})",
                f"Score técnico de anomalia={risk}",
                f"Técnica MITRE={e.mitre_technique or 'T1078'}",
            ],
            "recommended_action": "Revogar sessão via CAEP/SSF e exigir re-atestação FIDO2 após revisão do analista.",
            "bias_guardrail_status": "Technical-Only (Verified)",
            "human_review_required": True,
            "source_tab": "csma",
            "timestamp": _iso(getattr(e, "detected_at", None) or getattr(e, "created_at", None)),
        })

    unverified_bkp = db.query(EncryptedBackupRecord).filter(
        EncryptedBackupRecord.last_verified_status != "Verified"
    ).count()
    if unverified_bkp > 0:
        predictions.append({
            "pred_id": "PRISK-DR-01",
            "title": f"{unverified_bkp} backup(s) criptografado(s) aguardando verificação de integridade",
            "asset_ref": "Security Vault",
            "profile": "Resilience / DR",
            "severity": "Medium",
            "confidence_pct": 88.0,
            "explainability_factors": [
                "Snapshot ainda não passou por PRAGMA integrity_check pós-selagem",
                "Risco operacional de RTO estendido em cenário de ransomware",
            ],
            "recommended_action": "Executar verificação de integridade de 1 bit na aba Resiliência & Cofre.",
            "bias_guardrail_status": "Technical-Only (Verified)",
            "human_review_required": True,
            "source_tab": "resilience",
            "timestamp": _iso(utc_now_naive()),
        })

    sod = evaluate_sod_matrix(db)
    if sod.get("total_role_conflicts", 0) > 0:
        predictions.append({
            "pred_id": "PRISK-SOD-01",
            "title": f"{sod['total_role_conflicts']} conflito(s) de Segregação de Funções (SoD)",
            "asset_ref": "IAM / RBAC Matrix",
            "profile": "Auditor / GRC",
            "severity": "High",
            "confidence_pct": 95.0,
            "explainability_factors": [
                "Conflito determinístico entre papéis incompatíveis na matriz RBAC",
            ],
            "recommended_action": "Revisar atribuições de papéis na aba Usuários & SoD.",
            "bias_guardrail_status": "Deterministic Rule",
            "human_review_required": True,
            "source_tab": "iam",
            "timestamp": _iso(utc_now_naive()),
        })

    predictions.sort(key=lambda x: x["confidence_pct"], reverse=True)
    return predictions


@router.get("/timeline")
def get_spatial_timeline(
    severity: Optional[str] = Query(default=None),
    profile: Optional[str] = Query(default=None),
    asset_query: Optional[str] = Query(default=None),
    window: str = Query(default="all", pattern="^(all|1h|24h|7d|30d)$"),
    predictive_only: bool = Query(default=False),
    min_confidence: float = Query(default=0.0, ge=0.0, le=100.0),
    limit: int = Query(default=60, ge=5, le=200),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    """Unified forensic memory frames for tactile timeline scrubbing & multidimensional filtering."""
    frames: List[Dict[str, Any]] = []

    if not predictive_only:
        for log in db.query(AuditLog).order_by(AuditLog.id.desc()).limit(45).all():
            sev = "High" if any(k in (log.action or "") for k in ("BREAK_GLASS", "LOCKDOWN", "DELETE", "FAIL")) else (
                "Medium" if any(k in (log.action or "") for k in ("UPDATE", "APPLY", "CREATE")) else "Low"
            )
            frames.append({
                "frame_id": f"AUD-{log.id}",
                "source": "Audit SHA-256",
                "source_tab": "audit",
                "timestamp": _iso(log.created_at),
                "_dt": log.created_at or utc_now_naive(),
                "title": f"{log.action} ({log.resource_type})",
                "detail": (log.details or "")[:180],
                "profile": f"{log.actor_username} ({log.actor_role})",
                "asset_ref": log.resource_id or log.resource_type,
                "severity": sev,
                "confidence_pct": 100.0,
                "is_predictive": False,
                "hash_snippet": (log.event_hash or "")[:16],
            })

        for inc in db.query(SecurityIncident).order_by(SecurityIncident.created_at.desc()).limit(25).all():
            frames.append({
                "frame_id": f"INC-{inc.incident_number}",
                "source": "SOC / XDR",
                "source_tab": "blue",
                "timestamp": _iso(inc.created_at),
                "_dt": inc.created_at or utc_now_naive(),
                "title": inc.title,
                "detail": f"Status: {inc.status} • Playbook: {inc.playbook_executed or 'N/A'} • MITRE: {inc.mitre_technique or 'N/A'}",
                "profile": inc.assigned_analyst or "blue_team_soc",
                "asset_ref": inc.affected_asset or inc.incident_number,
                "severity": inc.severity or "Medium",
                "confidence_pct": 94.0,
                "is_predictive": False,
                "hash_snippet": inc.incident_number,
            })

        for ev in db.query(OCSFSecurityEvent).order_by(OCSFSecurityEvent.id.desc()).limit(20).all():
            sev_map = {1: "Low", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}
            sev = sev_map.get(int(ev.severity_id or 3), "Medium")
            frames.append({
                "frame_id": f"OCSF-{ev.event_id}",
                "source": "OCSF v1.2",
                "source_tab": "csma",
                "timestamp": _iso(ev.created_at),
                "_dt": ev.created_at or utc_now_naive(),
                "title": f"{ev.category_name}: {ev.class_name}",
                "detail": f"Origem: {ev.raw_source_tool} • Ator: {ev.actor_principal}",
                "profile": ev.actor_principal or ev.raw_source_tool or "telemetry",
                "asset_ref": ev.target_resource or ev.raw_source_tool or "mesh",
                "severity": sev,
                "confidence_pct": 92.0 if ev.cross_domain_correlated else 85.0,
                "is_predictive": False,
                "hash_snippet": ev.event_id,
            })

        for ag in db.query(AgentExecutionLog).order_by(AgentExecutionLog.id.desc()).limit(15).all():
            frames.append({
                "frame_id": f"AGT-{ag.id}",
                "source": "AI Agent",
                "source_tab": "agents",
                "timestamp": _iso(ag.executed_at or ag.created_at),
                "_dt": ag.executed_at or ag.created_at or utc_now_naive(),
                "title": f"Agente {ag.agent_code}: {ag.outcome}",
                "detail": (ag.summary or "")[:180],
                "profile": ag.agent_code,
                "asset_ref": ag.agent_code,
                "severity": "Medium" if (ag.findings_count or 0) > 0 else "Low",
                "confidence_pct": 88.0,
                "is_predictive": False,
                "hash_snippet": ag.execution_id,
            })

    # Always merge ethical Pre-Risk predictions
    for p in _build_explainable_predictions(db):
        try:
            dt = datetime.datetime.fromisoformat(p["timestamp"].replace("Z", ""))
        except Exception:
            dt = utc_now_naive()
        frames.append({
            "frame_id": p["pred_id"],
            "source": "Pre-Risk (Ético)",
            "source_tab": p["source_tab"],
            "timestamp": p["timestamp"],
            "_dt": dt,
            "title": p["title"],
            "detail": " | ".join(p["explainability_factors"][:3]),
            "profile": p["profile"],
            "asset_ref": p["asset_ref"],
            "severity": p["severity"],
            "confidence_pct": p["confidence_pct"],
            "is_predictive": True,
            "hash_snippet": p["bias_guardrail_status"],
            "human_review_required": True,
            "recommended_action": p["recommended_action"],
        })

    # Facets before filtering
    available_profiles = sorted({f["profile"] for f in frames if f.get("profile")})[:24]
    available_sources = sorted({f["source"] for f in frames})

    cutoff = _window_cutoff(window)
    filtered = []
    aq = (asset_query or "").strip().lower()
    pf = (profile or "").strip().lower()
    sf = (severity or "").strip().lower()

    for f in frames:
        if predictive_only and not f["is_predictive"]:
            continue
        if sf and (f["severity"] or "").lower() != sf:
            continue
        if pf and pf not in (f["profile"] or "").lower():
            continue
        if aq and not (
            aq in (f["asset_ref"] or "").lower()
            or aq in (f["title"] or "").lower()
            or aq in (f["detail"] or "").lower()
            or aq in (f["frame_id"] or "").lower()
        ):
            continue
        if float(f.get("confidence_pct", 0.0)) < min_confidence:
            continue
        if cutoff and f["_dt"] < cutoff:
            continue
        clean = {k: v for k, v in f.items() if k != "_dt"}
        filtered.append(clean)

    # Sort chronologically oldest -> newest for natural left-to-right timeline scrubbing
    filtered.sort(key=lambda x: x["timestamp"])
    filtered = filtered[-limit:]

    return {
        "total_frames": len(filtered),
        "predictive_count": sum(1 for f in filtered if f["is_predictive"]),
        "confirmed_count": sum(1 for f in filtered if not f["is_predictive"]),
        "filters_applied": {
            "severity": severity,
            "profile": profile,
            "asset_query": asset_query,
            "window": window,
            "predictive_only": predictive_only,
            "min_confidence": min_confidence,
        },
        "facets": {
            "profiles": available_profiles,
            "sources": available_sources,
            "severities": ["Critical", "High", "Medium", "Low"],
        },
        "frames": filtered,
    }


@router.get("/correlation")
def get_spatial_correlation(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    """Explainable Pre-Risk forecasts & multidimensional ethical guardrails."""
    preds = _build_explainable_predictions(db)
    return {
        "engine_mode": "Explainable Technical Pre-Risk (Human-in-the-Loop)",
        "privacy_notice": (
            "Os sinais preditivos ('pre-cogs') desta plataforma analisam exclusivamente "
            "telemetria técnica (CVEs, ITDR, backups, SoD) com explicabilidade explícita. "
            "Não realizam perfilamento comportamental nem substituem decisão humana."
        ),
        "bias_guardrail_active": True,
        "human_review_required": True,
        "total_predictions": len(preds),
        "predictions": preds,
    }


@router.get("/board")
def get_spatial_board_cards(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    """Live data payloads for the 6 draggable/stackable spatial command wall windows."""
    incidents = db.query(SecurityIncident).order_by(SecurityIncident.created_at.desc()).limit(4).all()
    cves = db.query(ExposureVulnerability).order_by(ExposureVulnerability.cvss_score.desc()).limit(4).all()
    itdr = db.query(ITDRThreatEvent).order_by(ITDRThreatEvent.id.desc()).limit(4).all()
    conns = db.query(SecurityConnector).order_by(SecurityConnector.id.asc()).limit(6).all()
    risks = db.query(GRCRisk).order_by(GRCRisk.residual_score.desc()).limit(4).all()
    preds = _build_explainable_predictions(db)[:4]

    return {
        "cards": [
            {
                "card_id": "win-incidents",
                "theme": "incidents",
                "title": "Incidentes & SOAR",
                "icon": "siren",
                "accent": "red",
                "tab": "blue",
                "badge": f"{len(incidents)} recentes",
                "items": [
                    {
                        "ref_id": i.incident_number,
                        "theme": "incidents",
                        "source_tab": "blue",
                        "label": f"{i.incident_number} • {i.title[:40]}",
                        "title_full": i.title,
                        "meta": f"{i.severity} | {i.status}",
                        "severity": i.severity,
                        "status": i.status,
                        "asset": i.affected_asset or i.incident_number,
                        "profile": i.assigned_analyst or "blue_team",
                    }
                    for i in incidents
                ],
            },
            {
                "card_id": "win-cves",
                "theme": "cves",
                "title": "CVEs & CTEM (KEV/EPSS)",
                "icon": "bug",
                "accent": "amber",
                "tab": "red",
                "badge": f"{len(cves)} críticas",
                "items": [
                    {
                        "ref_id": v.cve_id,
                        "theme": "cves",
                        "source_tab": "red",
                        "label": f"{v.cve_id} (CVSS {v.cvss_score})",
                        "title_full": f"{v.cve_id} — {getattr(v, 'vulnerability_name', v.cve_id)}",
                        "meta": f"EPSS {round((v.epss_score or 0)*100, 1)}% | {v.fix_verification_status}",
                        "severity": "Critical" if (v.cvss_score or 0) >= 9 else "High",
                        "status": v.fix_verification_status,
                        "asset": getattr(v, "affected_asset", v.cve_id) or v.cve_id,
                        "profile": "red_team",
                    }
                    for v in cves
                ],
            },
            {
                "card_id": "win-itdr",
                "theme": "itdr",
                "title": "Identidades & ITDR",
                "icon": "fingerprint",
                "accent": "emerald",
                "tab": "csma",
                "badge": f"{len(itdr)} eventos",
                "items": [
                    {
                        "ref_id": e.event_code,
                        "theme": "itdr",
                        "source_tab": "csma",
                        "label": f"{e.identity_principal}",
                        "title_full": f"{e.identity_principal} — {e.threat_type}",
                        "meta": f"{e.threat_type} | {e.response_status}",
                        "severity": e.severity,
                        "status": e.response_status,
                        "asset": e.identity_principal,
                        "profile": e.identity_type or "Identity",
                    }
                    for e in itdr
                ],
            },
            {
                "card_id": "win-mesh",
                "theme": "mesh",
                "title": "Malha CSMA / Conectores",
                "icon": "network",
                "accent": "blue",
                "tab": "mesh",
                "badge": f"{db.query(SecurityConnector).filter(SecurityConnector.status == 'Connected').count()} online",
                "items": [
                    {
                        "ref_id": str(c.id),
                        "theme": "mesh",
                        "source_tab": "connectors",
                        "label": c.name,
                        "title_full": f"{c.name} ({c.category})",
                        "meta": f"{c.category} | {c.status}",
                        "severity": "Low" if c.status == "Connected" else "High",
                        "status": c.status,
                        "asset": c.name,
                        "profile": c.category,
                    }
                    for c in conns
                ],
            },
            {
                "card_id": "win-risks",
                "theme": "risks",
                "title": "Riscos GRC & Conformidade",
                "icon": "clipboard-check",
                "accent": "purple",
                "tab": "grc",
                "badge": f"{len(risks)} prioritários",
                "items": [
                    {
                        "ref_id": r.risk_code,
                        "theme": "risks",
                        "source_tab": "grc",
                        "label": f"{r.risk_code} • {r.title[:38]}",
                        "title_full": f"{r.risk_code} — {r.title}",
                        "meta": f"Residual {r.residual_score} | {r.status}",
                        "severity": r.risk_tier,
                        "status": r.status,
                        "asset": r.risk_code,
                        "profile": r.owner or "CISO",
                    }
                    for r in risks
                ],
            },
            {
                "card_id": "win-prerisk",
                "theme": "prerisk",
                "title": "Pre-Risk Preditivo (Ético)",
                "icon": "sparkles",
                "accent": "cyan",
                "tab": "spatial",
                "badge": f"{len(preds)} sinais",
                "predictive": True,
                "items": [
                    {
                        "ref_id": p["pred_id"],
                        "theme": "prerisk",
                        "source_tab": p["source_tab"],
                        "label": p["title"][:44],
                        "title_full": p["title"],
                        "meta": f"Conf. {p['confidence_pct']}% | Revisão humana",
                        "severity": p["severity"],
                        "status": p["bias_guardrail_status"],
                        "asset": p["asset_ref"],
                        "profile": p["profile"],
                        "predictive": True,
                        "recommended_action": p["recommended_action"],
                    }
                    for p in preds
                ],
            },
        ]
    }
