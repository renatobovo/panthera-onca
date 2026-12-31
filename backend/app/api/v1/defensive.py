import datetime
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.rbac import require_permission
from app.core.time_utils import utc_now_naive
from app.models.defensive import IdentityDevice, SecurityIncident, DetectionRule, ThreatIntelIndicator
from app.models.users import AuditLog
from app.schemas.defensive import (
    DeviceCreate,
    DeviceResponse,
    DeviceTrustUpdate,
    IncidentResponse,
    IncidentCreate,
    IncidentActionRequest,
    DetectionRuleCreate,
    DetectionRuleUpdate,
    DetectionRuleResponse,
    ThreatIntelCreate,
    ThreatIntelResponse
)
from app.services.ir_playbook_service import IncidentResponsePlaybookService

router = APIRouter(prefix="/defensive", tags=["Defensive Security (Blue Team)"])


# --- 1. Identity Security & Conditional Access ---
@router.get("/devices", response_model=List[DeviceResponse])
def list_identity_devices(db: Session = Depends(get_db)):
    return db.query(IdentityDevice).order_by(IdentityDevice.trust_score.desc()).all()


@router.post("/devices", response_model=DeviceResponse, status_code=status.HTTP_201_CREATED)
def register_identity_device(
    payload: DeviceCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:write"))
):
    if db.query(IdentityDevice).filter(IdentityDevice.device_id == payload.device_id).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Device {payload.device_id} already registered."
        )
    device = IdentityDevice(**payload.model_dump())
    db.add(device)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "blue_team"),
        action="DEVICE_REGISTERED",
        resource_type="DEVICE",
        resource_id=payload.device_id,
        details=f"Registered device [{payload.device_name}] for [{payload.user_principal}]."
    ))
    db.commit()
    db.refresh(device)
    return device


@router.put("/devices/{device_id}/trust", response_model=DeviceResponse)
def update_device_conditional_access(
    device_id: str,
    payload: DeviceTrustUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:write"))
):
    device = db.query(IdentityDevice).filter(IdentityDevice.device_id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found.")

    device.is_compliant = payload.is_compliant
    device.conditional_access_status = payload.conditional_access_status
    if payload.trust_score is not None:
        device.trust_score = payload.trust_score
    device.last_verified = utc_now_naive()

    audit = AuditLog(
        actor_username=current_user.get("sub", "blue_team"),
        action="CONDITIONAL_ACCESS_UPDATE",
        resource_type="DEVICE",
        resource_id=device_id,
        details=f"Device trust set to compliant={payload.is_compliant}, access={payload.conditional_access_status}, score={device.trust_score}"
    )
    db.add(audit)
    db.commit()
    db.refresh(device)
    return device


# --- 2. Incident Response (Triage, Containment, Recovery) ---
@router.get("/playbooks")
def list_soar_playbooks():
    return IncidentResponsePlaybookService.AVAILABLE_PLAYBOOKS


@router.get("/incidents", response_model=List[IncidentResponse])
def list_security_incidents(
    status_filter: Optional[str] = Query(None, description="Triage, Containment, Recovery, Closed"),
    severity_filter: Optional[str] = Query(None, description="Critical, High, Medium, Low"),
    db: Session = Depends(get_db)
):
    query = db.query(SecurityIncident)
    if status_filter:
        query = query.filter(SecurityIncident.status == status_filter)
    if severity_filter:
        query = query.filter(SecurityIncident.severity == severity_filter)
    return query.order_by(SecurityIncident.created_at.desc()).all()


@router.post("/incidents", response_model=IncidentResponse)
def create_incident(
    payload: IncidentCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:write"))
):
    if db.query(SecurityIncident).filter(SecurityIncident.incident_number == payload.incident_number).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Incident {payload.incident_number} already exists."
        )
    incident = SecurityIncident(
        incident_number=payload.incident_number,
        title=payload.title,
        severity=payload.severity,
        status="Triage",
        source_system=payload.source_system,
        affected_asset=payload.affected_asset,
        mitre_technique=payload.mitre_technique,
        description=payload.description,
        assigned_analyst=current_user.get("sub", "SOC Analyst")
    )
    db.add(incident)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "blue_team"),
        action="INCIDENT_CREATED",
        resource_type="INCIDENT",
        resource_id=payload.incident_number,
        details=f"Created [{payload.severity}] incident on [{payload.affected_asset}]."
    ))
    db.commit()
    db.refresh(incident)
    return incident


@router.post("/incidents/{incident_number}/action", response_model=IncidentResponse)
def perform_incident_action(
    incident_number: str,
    payload: IncidentActionRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:contain"))
):
    incident = db.query(SecurityIncident).filter(SecurityIncident.incident_number == incident_number).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")

    incident.status = payload.status
    if payload.containment_action:
        incident.containment_action = payload.containment_action
    if payload.recovery_notes:
        incident.recovery_notes = payload.recovery_notes
    if payload.playbook_executed:
        incident.playbook_executed = payload.playbook_executed

    audit = AuditLog(
        actor_username=current_user.get("sub", "blue_team"),
        action=f"INCIDENT_ACTION_{payload.status.upper()}",
        resource_type="INCIDENT",
        resource_id=incident_number,
        details=f"Updated status to [{payload.status}] with action [{payload.containment_action or 'N/A'}]"
    )
    db.add(audit)
    db.commit()
    db.refresh(incident)
    return incident


@router.post("/incidents/{incident_number}/execute-playbook/{playbook_id}")
def execute_ir_playbook(
    incident_number: str,
    playbook_id: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:contain"))
):
    incident = db.query(SecurityIncident).filter(SecurityIncident.incident_number == incident_number).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")

    result = IncidentResponsePlaybookService.execute_playbook(
        playbook_id=playbook_id,
        incident_number=incident.incident_number,
        target_asset=incident.affected_asset
    )

    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))

    incident.status = result.get("stage", "Containment")
    incident.containment_action = f"Auto-contained via [{result['playbook_name']}]"
    incident.playbook_executed = result["playbook_name"]

    audit = AuditLog(
        actor_username=current_user.get("sub", "blue_team"),
        action="SOAR_PLAYBOOK_EXECUTED",
        resource_type="INCIDENT",
        resource_id=incident_number,
        details=result["action_log"]
    )
    db.add(audit)
    db.commit()
    db.refresh(incident)

    return {
        "execution": result,
        "incident": incident
    }


# --- 3. Security Monitoring & Threat Intel ---
@router.get("/detection-rules", response_model=List[DetectionRuleResponse])
def list_detection_rules(
    severity: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    query = db.query(DetectionRule)
    if severity:
        query = query.filter(DetectionRule.severity == severity)
    return query.order_by(DetectionRule.rule_id.asc()).all()


@router.post("/detection-rules", response_model=DetectionRuleResponse, status_code=status.HTTP_201_CREATED)
def create_detection_rule(
    payload: DetectionRuleCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:write"))
):
    if db.query(DetectionRule).filter(DetectionRule.rule_id == payload.rule_id).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Detection rule {payload.rule_id} already exists."
        )
    rule = DetectionRule(**payload.model_dump())
    db.add(rule)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "blue_team"),
        action="DETECTION_RULE_CREATED",
        resource_type="DETECTION_RULE",
        resource_id=payload.rule_id,
        details=f"Added Sigma/XDR rule [{payload.name}] mapped to [{payload.mitre_mapping}]."
    ))
    db.commit()
    db.refresh(rule)
    return rule


@router.put("/detection-rules/{rule_id}", response_model=DetectionRuleResponse)
def update_detection_rule(
    rule_id: str,
    payload: DetectionRuleUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:write"))
):
    rule = db.query(DetectionRule).filter(DetectionRule.rule_id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(rule, key, value)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "blue_team"),
        action="DETECTION_RULE_UPDATED",
        resource_type="DETECTION_RULE",
        resource_id=rule_id,
        details=f"Updated rule status=[{rule.tuning_status}] fp_rate=[{rule.false_positive_rate}%]."
    ))
    db.commit()
    db.refresh(rule)
    return rule


@router.get("/threat-intel", response_model=List[ThreatIntelResponse])
def list_threat_intel_iocs(
    ioc_type: Optional[str] = Query(None),
    blocked_only: bool = Query(False),
    db: Session = Depends(get_db)
):
    query = db.query(ThreatIntelIndicator)
    if ioc_type:
        query = query.filter(ThreatIntelIndicator.ioc_type == ioc_type)
    if blocked_only:
        query = query.filter(ThreatIntelIndicator.is_blocked == True)
    return query.order_by(ThreatIntelIndicator.confidence_score.desc()).all()


@router.post("/threat-intel", response_model=ThreatIntelResponse, status_code=status.HTTP_201_CREATED)
def add_threat_intel_ioc(
    payload: ThreatIntelCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:write"))
):
    if db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.value == payload.value).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"IoC '{payload.value}' already exists."
        )
    ioc = ThreatIntelIndicator(**payload.model_dump())
    db.add(ioc)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "blue_team"),
        action="IOC_ADDED",
        resource_type="THREAT_INTEL",
        resource_id=payload.value[:100],
        details=f"Added {payload.ioc_type} IoC from [{payload.source_feed}], blocked={payload.is_blocked}."
    ))
    db.commit()
    db.refresh(ioc)
    return ioc


@router.put("/threat-intel/{ioc_id}/toggle-block", response_model=ThreatIntelResponse)
def toggle_threat_intel_block(
    ioc_id: int,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("defensive:contain"))
):
    ioc = db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.id == ioc_id).first()
    if not ioc:
        raise HTTPException(status_code=404, detail="Threat intel indicator not found.")
    ioc.is_blocked = not ioc.is_blocked
    db.add(AuditLog(
        actor_username=current_user.get("sub", "blue_team"),
        action="IOC_BLOCK_TOGGLED",
        resource_type="THREAT_INTEL",
        resource_id=ioc.value[:100],
        details=f"Edge perimeter block set to is_blocked={ioc.is_blocked}."
    ))
    db.commit()
    db.refresh(ioc)
    return ioc
