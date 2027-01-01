"""Mass-Attack Containment, Circuit-Breaker & Multi-Channel Owner Alerting Service (v2027.39).

Provides 5 coordinated war-room playbooks with dry-run blast-radius preview, honest offline vs live
delivery receipts (SSRF-guarded outbound webhooks), clean post-incident restore, and SHA-256 auditing.
"""

import hashlib
import json
import uuid
from typing import Any, Dict, List, Optional
from urllib import request as urlrequest

from sqlalchemy.orm import Session

from app.core.time_utils import utc_now_naive
from app.core.validators import validate_http_url
from app.models.ai_providers import AIProviderConfig
from app.models.asset_inventory import ReconciledAsset
from app.models.csma import IdentityFabricNode
from app.models.defensive import ThreatIntelIndicator
from app.models.governance_ops import DispatchMessage, NotificationChannel
from app.services.approval_service import create_approval_request
from app.services.sod_service import append_chained_audit_log

ALL_ACTIONS = (
    "block_pending_iocs",
    "freeze_high_risk_identities",
    "lockdown_external_ai_egress",
    "queue_exposed_kev_isolation",
    "broadcast_owner_war_room",
)


def _attempt_ssrf_safe_webhook(endpoint: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Attempt real outbound HTTPS POST only if URL passes SSRF guard and is non-example."""
    low = (endpoint or "").lower()
    if not low.startswith(("http://", "https://")) or any(x in low for x in (".example", ".internal", "localhost", "127.0.0.1")):
        return {"delivery_mode": "queued_airgap_local", "http_status": None, "detail": "Endpoint local/referência ou offline — alerta registrado localmente na trilha SHA-256."}
    try:
        safe_url = validate_http_url(endpoint, block_private=True)
    except Exception as exc:
        return {"delivery_mode": "blocked_ssrf_guard", "http_status": None, "detail": f"SSRF guard bloqueou URL: {exc}"}
    try:
        body = json.dumps(payload).encode("utf-8")
        req = urlrequest.Request(safe_url, data=body, headers={"Content-Type": "application/json", "User-Agent": "Panthera-Onca-WarRoom/2027.39"}, method="POST")  # noqa: S310
        # SSRF-validated HTTPS URL via validate_http_url above
        with urlrequest.urlopen(req, timeout=4) as resp:  # noqa: S310  # nosec B310
            return {"delivery_mode": "delivered_live", "http_status": resp.status, "detail": f"HTTP {resp.status}"}
    except Exception as exc:
        return {"delivery_mode": "queued_network_unreachable", "http_status": None, "detail": f"Sem saída externa neste ambiente ({str(exc)[:80]})."}


def get_war_room_status(db: Session) -> Dict[str, Any]:
    pending_iocs = db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.is_blocked == False).count()  # noqa: E712
    total_iocs = db.query(ThreatIntelIndicator).count()
    risky_ids = db.query(IdentityFabricNode).filter(
        (IdentityFabricNode.risk_signal_score >= 75) | (IdentityFabricNode.excessive_privilege_flag == True)  # noqa: E712
    ).all()
    revoked_ids = sum(1 for n in risky_ids if "Revoked" in (n.caep_session_status or ""))
    ext_ai = db.query(AIProviderConfig).filter(AIProviderConfig.is_air_gapped == False).all()  # noqa: E712
    ext_ai_enabled = sum(1 for p in ext_ai if p.is_enabled)
    exposed_kev = db.query(ReconciledAsset).filter(
        ReconciledAsset.exposure_surface == "Internet-Facing",
        ReconciledAsset.open_cves_count >= 1,
    ).all()
    channels = db.query(NotificationChannel).filter(NotificationChannel.is_active == True).all()  # noqa: E712
    owners = sorted({a.owner for a in db.query(ReconciledAsset).all() if a.owner and a.owner != "Unassigned"})
    recent_alerts = db.query(DispatchMessage).order_by(DispatchMessage.id.desc()).limit(6).all()

    return {
        "ai_lockdown_active": (len(ext_ai) > 0 and ext_ai_enabled == 0),
        "external_ai_enabled": ext_ai_enabled,
        "external_ai_total": len(ext_ai),
        "pending_iocs_to_block": pending_iocs,
        "total_iocs": total_iocs,
        "high_risk_identities": len(risky_ids),
        "caep_revoked_identities": revoked_ids,
        "exposed_kev_assets": len(exposed_kev),
        "exposed_kev_uids": [a.asset_uid for a in exposed_kev[:10]],
        "active_notification_channels": len(channels),
        "channels": [
            {
                "channel_key": c.channel_key,
                "name": c.name,
                "channel_type": c.channel_type,
                "target_audience": c.target_audience,
                "min_severity": c.min_severity,
                "total_dispatched": c.total_dispatched,
            }
            for c in channels
        ],
        "resolved_asset_owners_count": len(owners),
        "resolved_asset_owners": owners[:12],
        "recent_dispatches": [
            {
                "dispatch_code": m.dispatch_code,
                "subject": m.subject,
                "severity": m.severity,
                "channels_sent": m.channels_sent,
                "status": m.status,
                "sent_by": m.sent_by,
                "sent_at": m.sent_at.isoformat() if m.sent_at else None,
            }
            for m in recent_alerts
        ],
    }


def dispatch_owner_alert(
    db: Session,
    subject: str,
    body: str,
    severity: str = "Critical",
    asset_uids: Optional[List[str]] = None,
    hub_code: Optional[str] = None,
    actor: str = "war_room",
    role: str = "ciso_grc",
) -> Dict[str, Any]:
    from app.services.asset_reconciliation_service import resolve_map_hub

    assets = db.query(ReconciledAsset).all()
    if asset_uids:
        target_set = set(asset_uids)
        selected = [a for a in assets if a.asset_uid in target_set]
    elif hub_code:
        selected = [a for a in assets if resolve_map_hub(a.region, a.provider, a.asset_category) == hub_code]
    else:
        selected = [a for a in assets if a.security_status in ("Critical", "Exposed")]

    owners = sorted({a.owner for a in selected if a.owner and a.owner != "Unassigned"}) or ["Security Operations Center"]
    channels = db.query(NotificationChannel).filter(NotificationChannel.is_active == True).all()  # noqa: E712

    payload = {
        "source": "Panthera onca War Room",
        "severity": severity,
        "subject": subject,
        "body": body,
        "affected_assets": [a.asset_uid for a in selected[:20]],
        "owners": owners,
        "timestamp": utc_now_naive().isoformat() + "Z",
    }
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    receipts = []
    sent_names = []
    for ch in channels:
        r = _attempt_ssrf_safe_webhook(ch.endpoint_or_address, payload)
        ch.total_dispatched = int(ch.total_dispatched or 0) + 1
        sent_names.append(f"{ch.name} ({r['delivery_mode']})")
        receipts.append({
            "channel_key": ch.channel_key,
            "channel_type": ch.channel_type,
            "name": ch.name,
            **r,
        })

    code = f"WAR-{utc_now_naive().strftime('%Y%m%d')}-{uuid.uuid4().hex[:5].upper()}"
    dm = DispatchMessage(
        dispatch_code=code,
        template_key="war_room_owner_alert",
        subject=subject[:255],
        body=f"{body}\n\nOwners: {', '.join(owners)}\nAtivos: {', '.join(a.asset_uid for a in selected[:12])}",
        severity=severity,
        target_audience="Asset Owners / War Room",
        channels_sent=", ".join(c.name for c in channels) or "Local Audit Log",
        linked_resource_type="ASSET_INVENTORY",
        linked_resource_id=hub_code or (asset_uids[0] if asset_uids else "GLOBAL"),
        status="Delivered" if any(r["delivery_mode"] == "delivered_live" for r in receipts) else "Queued",
        sent_by=actor,
    )
    db.add(dm)
    db.commit()

    append_chained_audit_log(
        db=db,
        actor_username=actor,
        actor_role=role,
        action="WAR_ROOM_ALERT_DISPATCHED",
        resource_type="MESSAGING_HUB",
        resource_id=code,
        details=f"[{severity}] {subject} -> {len(channels)} canal(is), {len(owners)} owner(s), sha256={digest[:16]}",
    )
    return {
        "dispatch_code": code,
        "severity": severity,
        "owners_notified": owners,
        "affected_assets_count": len(selected),
        "channels_count": len(channels),
        "payload_sha256": digest,
        "receipts": receipts,
        "status": dm.status,
    }


def execute_mass_containment(
    db: Session,
    actions: Optional[List[str]] = None,
    dry_run: bool = True,
    reason: str = "Contenção preventiva de ataque em massa",
    actor: str = "ciso_lead",
    role: str = "ciso_grc",
) -> Dict[str, Any]:
    chosen = [a for a in (actions or list(ALL_ACTIONS)) if a in ALL_ACTIONS]
    if not chosen:
        chosen = list(ALL_ACTIONS)

    report: List[Dict[str, Any]] = []

    if "block_pending_iocs" in chosen:
        iocs = db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.is_blocked == False).all()  # noqa: E712
        # Only auto-block high-confidence IoCs (avoid blocking Tor reference falsely!)
        eligible = [i for i in iocs if float(i.confidence_score or 0) >= 85.0]
        if not dry_run:
            for i in eligible:
                i.is_blocked = True
        report.append({
            "action": "block_pending_iocs",
            "title": "Bloqueio de IoCs de Alta Confiança (>= 85%)",
            "targeted": len(eligible),
            "executed": 0 if dry_run else len(eligible),
            "detail": f"{len(eligible)} IoC(s) elegível(is) para bloqueio na borda WAF/SASE." + ("" if eligible else " (Todos de alta confiança já estão bloqueados!)"),
        })

    if "freeze_high_risk_identities" in chosen:
        ids = db.query(IdentityFabricNode).filter(
            (IdentityFabricNode.risk_signal_score >= 75) | (IdentityFabricNode.excessive_privilege_flag == True)  # noqa: E712
        ).all()
        pending = [n for n in ids if "Revoked" not in (n.caep_session_status or "")]
        if not dry_run:
            for n in pending:
                n.caep_session_status = "Revoked (CAEP Lockdown)"
        report.append({
            "action": "freeze_high_risk_identities",
            "title": "Revogação Global CAEP de Identidades de Alto Risco",
            "targeted": len(pending),
            "executed": 0 if dry_run else len(pending),
            "detail": f"{len(pending)} identidade(s) privilegiada(s)/alto risco marcada(s) para revogação CAEP.",
        })

    if "lockdown_external_ai_egress" in chosen:
        ext_ai = db.query(AIProviderConfig).filter(
            AIProviderConfig.is_air_gapped == False,  # noqa: E712
            AIProviderConfig.is_enabled == True,  # noqa: E712
        ).all()
        if not dry_run:
            for p in ext_ai:
                p.is_enabled = False
        report.append({
            "action": "lockdown_external_ai_egress",
            "title": "Lockdown Soberano de IA Externa (Manter apenas AI-LOCAL)",
            "targeted": len(ext_ai),
            "executed": 0 if dry_run else len(ext_ai),
            "detail": f"{len(ext_ai)} provedor(es) de IA externo(s) serão desabilitados; inferência permanece local/soberana.",
        })

    if "queue_exposed_kev_isolation" in chosen:
        exposed = db.query(ReconciledAsset).filter(
            ReconciledAsset.exposure_surface == "Internet-Facing",
            ReconciledAsset.open_cves_count >= 1,
        ).all()
        queued = 0
        if not dry_run:
            for a in exposed[:10]:
                create_approval_request(
                    db=db,
                    action_type="isolate_tier0_host",
                    title=f"[WAR-ROOM] Isolar ativo exposto c/ CVE: {a.asset_uid}",
                    target_resource=a.asset_uid,
                    justification=f"Contenção em massa ({reason}) — {a.open_cves_count} CVE(s) aberta(s), risco {a.risk_score}.",
                    requested_by=actor,
                    requested_role=role,
                    risk_tier="Critical",
                )
                queued += 1
        report.append({
            "action": "queue_exposed_kev_isolation",
            "title": "Isolamento de Ativos Expostos com CVE (via 4-Olhos)",
            "targeted": len(exposed),
            "executed": queued,
            "detail": f"{len(exposed)} ativo(s) Internet-Facing com CVE aberta roteado(s) para aprovação rápida 4-Olhos (anti-outage acidental).",
        })

    if "broadcast_owner_war_room" in chosen:
        if dry_run:
            ch_cnt = db.query(NotificationChannel).filter(NotificationChannel.is_active == True).count()  # noqa: E712
            owners = {a.owner for a in db.query(ReconciledAsset).filter(ReconciledAsset.security_status.in_(["Critical", "Exposed"])).all() if a.owner and a.owner != "Unassigned"}
            report.append({
                "action": "broadcast_owner_war_room",
                "title": "Alerta War-Room para Operadores & Owners",
                "targeted": len(owners),
                "executed": 0,
                "detail": f"Simulação: notificaria {len(owners)} owner(s) via {ch_cnt} canal(is) ativo(s) (Slack/Teams/PagerDuty/Email/Webhook).",
            })
        else:
            res = dispatch_owner_alert(
                db=db,
                subject="[WAR-ROOM CRÍTICO] Protocolo de Contenção em Massa Ativado",
                body=reason,
                severity="Critical",
                actor=actor,
                role=role,
            )
            report.append({
                "action": "broadcast_owner_war_room",
                "title": "Alerta War-Room para Operadores & Owners",
                "targeted": len(res["owners_notified"]),
                "executed": res["channels_count"],
                "detail": f"Dispatch {res['dispatch_code']} ({res['status']}) — {res['channels_count']} canal(is), {len(res['owners_notified'])} owner(s).",
            })

    if not dry_run:
        db.commit()
        append_chained_audit_log(
            db=db,
            actor_username=actor,
            actor_role=role,
            action="MASS_CONTAINMENT_EXECUTED",
            resource_type="WAR_ROOM",
            resource_id="GLOBAL",
            details=f"Executed {len(chosen)} actions: {', '.join(chosen)} | Reason={reason}",
        )

    return {
        "dry_run": dry_run,
        "reason": reason,
        "actions_evaluated": len(report),
        "total_targeted": sum(r["targeted"] for r in report),
        "total_executed": sum(r["executed"] for r in report),
        "results": report,
        "timestamp": utc_now_naive().isoformat() + "Z",
    }


def restore_from_lockdown(db: Session, actor: str = "ciso_lead", role: str = "ciso_grc") -> Dict[str, Any]:
    restored_ai = 0
    for p in db.query(AIProviderConfig).filter(AIProviderConfig.is_air_gapped == False, AIProviderConfig.is_enabled == False).all():  # noqa: E712
        p.is_enabled = True
        restored_ai += 1
    restored_caep = 0
    for n in db.query(IdentityFabricNode).filter(IdentityFabricNode.caep_session_status == "Revoked (CAEP Lockdown)").all():
        n.caep_session_status = "Healthy"
        restored_caep += 1
    db.commit()
    append_chained_audit_log(
        db=db,
        actor_username=actor,
        actor_role=role,
        action="MASS_CONTAINMENT_RESTORED",
        resource_type="WAR_ROOM",
        resource_id="GLOBAL",
        details=f"Restored {restored_ai} external AI provider(s) and {restored_caep} CAEP session(s).",
    )
    return {"restored_ai_providers": restored_ai, "restored_caep_sessions": restored_caep}
