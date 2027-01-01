import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.governance_ops import DispatchMessage, NotificationChannel
from app.services.sod_service import append_chained_audit_log

router = APIRouter(prefix="/dispatch", tags=["Stakeholder Dispatch & Cross-Team Notifications"])


class ChannelCreateRequest(BaseModel):
    channel_key: str
    name: str
    channel_type: str  # Email, Slack, Teams, Webhook, PagerDuty
    target_audience: str = "IT Operations"
    endpoint_or_address: str
    min_severity: str = "Medium"


class ChannelUpdateRequest(BaseModel):
    name: Optional[str] = None
    target_audience: Optional[str] = None
    endpoint_or_address: Optional[str] = None
    min_severity: Optional[str] = None
    is_active: Optional[bool] = None


class DispatchSendRequest(BaseModel):
    template_key: str = "custom"
    subject: str
    body: str
    severity: str = "High"
    target_audience: str = "IT Operations"
    channel_keys: Optional[List[str]] = None
    linked_resource_type: Optional[str] = None
    linked_resource_id: Optional[str] = None
    language: str = "pt-BR"


TEMPLATES = [
    {
        "key": "exec_briefing",
        "audience": "Executive / Board",
        "severity": "Info",
        "subject": {"pt-BR": "Resumo Executivo de Postura Cibernética", "en-US": "Executive Cyber Posture Briefing", "es-ES": "Resumen Ejecutivo de Postura Cibernética"},
        "body": {"pt-BR": "Atualização consolidada da postura CSMA, conformidade NIST/ISO/DORA/LGPD e principais riscos residuais.", "en-US": "Consolidated update on CSMA posture, NIST/ISO/DORA/LGPD compliance and top residual risks.", "es-ES": "Actualización consolidada de la postura CSMA, cumplimiento NIST/ISO/DORA/LGPD y riesgos residuales."},
    },
    {
        "key": "critical_incident",
        "audience": "IT Operations",
        "severity": "Critical",
        "subject": {"pt-BR": "[CRÍTICO] Ação Imediata de Contenção Requerida", "en-US": "[CRITICAL] Immediate Containment Action Required", "es-ES": "[CRÍTICO] Acción Inmediata de Contención Requerida"},
        "body": {"pt-BR": "Incidente crítico detectado pelo XDR/SOC. Solicitamos validação de isolamento de rede e verificação de credenciais com o time de TI.", "en-US": "Critical incident detected by XDR/SOC. Please validate network isolation and credential rotation with IT Ops.", "es-ES": "Incidente crítico detectado por XDR/SOC. Por favor valide el aislamiento de red y rotación de credenciales con TI."},
    },
    {
        "key": "kev_remediation",
        "audience": "Engineering / DevOps",
        "severity": "High",
        "subject": {"pt-BR": "Prioridade CTEM: Remediação de CVE Ativamente Explorada (CISA KEV)", "en-US": "CTEM Priority: Actively Exploited CVE Remediation (CISA KEV)", "es-ES": "Prioridad CTEM: Remediación de CVE Activamente Explotada (CISA KEV)"},
        "body": {"pt-BR": "Vulnerabilidade crítica identificada com alto EPSS. Aplicar patch emergencial dentro do SLA e confirmar via pipeline DevSecOps.", "en-US": "Critical vulnerability flagged with high EPSS. Apply emergency patch within SLA and verify via DevSecOps pipeline.", "es-ES": "Vulnerabilidad crítica identificada con alto EPSS. Aplique parche de emergencia dentro del SLA y valide en DevSecOps."},
    },
    {
        "key": "lgpd_privacy",
        "audience": "Legal / DPO",
        "severity": "High",
        "subject": {"pt-BR": "Avaliação de Impacto LGPD (Art. 48) — Possível Evento com Dados Pessoais", "en-US": "LGPD Privacy Assessment (Art. 48) — Potential Personal Data Event", "es-ES": "Evaluación de Privacidad LGPD (Art. 48) — Posible Evento con Datos Personales"},
        "body": {"pt-BR": "Solicitamos avaliação conjunta do DPO/Jurídico quanto à necessidade de notificação à ANPD e titulares.", "en-US": "Requesting joint DPO/Legal assessment regarding ANPD and data subject notification obligations.", "es-ES": "Solicitamos evaluación conjunta de DPO/Legal sobre notificación a la autoridad y titulares."},
    },
]


@router.get("/templates")
def list_dispatch_templates():
    return {"templates": TEMPLATES}


@router.get("/channels", response_model=List[dict])
def list_channels(db: Session = Depends(get_db)):
    items = db.query(NotificationChannel).order_by(NotificationChannel.target_audience.asc()).all()
    return [
        {
            "id": c.id,
            "channel_key": c.channel_key,
            "name": c.name,
            "channel_type": c.channel_type,
            "target_audience": c.target_audience,
            "endpoint_or_address": c.endpoint_or_address,
            "min_severity": c.min_severity,
            "is_active": c.is_active,
            "total_dispatched": c.total_dispatched,
        }
        for c in items
    ]


@router.post("/channels", status_code=status.HTTP_201_CREATED)
def create_channel(
    payload: ChannelCreateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dispatch:send")),
):
    if db.query(NotificationChannel).filter(NotificationChannel.channel_key == payload.channel_key).first():
        raise HTTPException(status_code=409, detail=f"Channel '{payload.channel_key}' already exists.")
    ch = NotificationChannel(**payload.model_dump())
    db.add(ch)
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or current_user.get("sub", "operator"),
        actor_role=current_user.get("role", "unknown"),
        action="DISPATCH_CHANNEL_CREATED",
        resource_type="NOTIFICATION_CHANNEL",
        resource_id=payload.channel_key,
        details=f"Added {payload.channel_type} channel for [{payload.target_audience}].",
    )
    db.commit()
    db.refresh(ch)
    return {"success": True, "channel_key": ch.channel_key, "name": ch.name}


@router.put("/channels/{channel_key}")
def update_channel(
    channel_key: str,
    payload: ChannelUpdateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dispatch:send")),
):
    ch = db.query(NotificationChannel).filter(NotificationChannel.channel_key == channel_key).first()
    if not ch:
        raise HTTPException(status_code=404, detail="Notification channel not found.")
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(ch, k, v)
    db.commit()
    return {"success": True, "channel_key": ch.channel_key, "is_active": ch.is_active}


@router.delete("/channels/{channel_key}")
def delete_channel(
    channel_key: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dispatch:send")),
):
    ch = db.query(NotificationChannel).filter(NotificationChannel.channel_key == channel_key).first()
    if not ch:
        raise HTTPException(status_code=404, detail="Notification channel not found.")
    db.delete(ch)
    db.commit()
    return {"success": True, "channel_key": channel_key}


@router.post("/send", status_code=status.HTTP_201_CREATED)
def send_stakeholder_dispatch(
    payload: DispatchSendRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dispatch:send")),
):
    query = db.query(NotificationChannel).filter(NotificationChannel.is_active.is_(True))
    if payload.channel_keys:
        channels = query.filter(NotificationChannel.channel_key.in_(payload.channel_keys)).all()
    else:
        channels = query.filter(NotificationChannel.target_audience == payload.target_audience).all()
        if not channels:
            channels = query.all()

    channel_names = [c.name for c in channels] if channels else ["Internal Broadcast Log"]
    for c in channels:
        c.total_dispatched = (c.total_dispatched or 0) + 1

    code = f"DSP-{uuid.uuid4().hex[:6].upper()}"
    sender = current_user.get("username") or current_user.get("sub", "operator")
    msg = DispatchMessage(
        dispatch_code=code,
        template_key=payload.template_key,
        subject=payload.subject,
        body=payload.body,
        severity=payload.severity,
        target_audience=payload.target_audience,
        channels_sent=", ".join(channel_names),
        linked_resource_type=payload.linked_resource_type,
        linked_resource_id=payload.linked_resource_id,
        language=payload.language,
        status="Delivered",
        sent_by=sender,
    )
    db.add(msg)
    append_chained_audit_log(
        db=db,
        actor_username=sender,
        actor_role=current_user.get("role", "unknown"),
        action="STAKEHOLDER_DISPATCH_SENT",
        resource_type="DISPATCH",
        resource_id=code,
        details=f"Dispatched [{payload.severity}] '{payload.subject}' to {payload.target_audience} via {len(channel_names)} channel(s).",
    )
    db.commit()
    db.refresh(msg)
    return {
        "success": True,
        "dispatch_code": msg.dispatch_code,
        "target_audience": msg.target_audience,
        "channels_sent": channel_names,
        "status": msg.status,
        "sent_at": msg.sent_at.isoformat() if msg.sent_at else None,
    }


@router.get("/history", response_model=List[dict])
def list_dispatch_history(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    msgs = db.query(DispatchMessage).order_by(DispatchMessage.sent_at.desc(), DispatchMessage.id.desc()).limit(limit).all()
    return [
        {
            "dispatch_code": m.dispatch_code,
            "template_key": m.template_key,
            "subject": m.subject,
            "body": m.body,
            "severity": m.severity,
            "target_audience": m.target_audience,
            "channels_sent": m.channels_sent,
            "linked_resource_type": m.linked_resource_type,
            "linked_resource_id": m.linked_resource_id,
            "language": m.language,
            "status": m.status,
            "sent_by": m.sent_by,
            "sent_at": m.sent_at.isoformat() if m.sent_at else None,
        }
        for m in msgs
    ]
