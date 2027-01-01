from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.core.time_utils import utc_now_naive
from app.models.offensive import AdversaryEmulationRun, ExposureVulnerability, PentestFinding
from app.models.threat_modeling import OffensiveToolScan, ThreatModel
from app.models.users import AuditLog
from app.schemas.offensive import (
    AdversaryEmulationCreate,
    AdversaryEmulationResponse,
    ExposureStatusUpdate,
    ExposureVulnerabilityCreate,
    ExposureVulnerabilityResponse,
    PentestFindingCreate,
    PentestFindingResponse,
    PentestRetestRequest,
    ThreatModelCreate,
)
from app.services.cisa_epss_service import CisaEpssService
from app.services.mitre_service import MitreAttackService
from app.services.offensive_tools_service import OffensiveToolsService


class ToolScanRequest(BaseModel):
    tool_name: str
    target: str


router = APIRouter(prefix="/offensive", tags=["Offensive Security (Red Team)"])


# --- 1. Penetration Testing & Retesting Workflow ---
@router.get("/pentest-findings", response_model=List[PentestFindingResponse])
def list_pentest_findings(
    test_type: Optional[str] = Query(None, description="Web & API, Cloud & AI, Infrastructure"),
    status_filter: Optional[str] = Query(None, description="Open, Pending Retest, Retested & Verified"),
    db: Session = Depends(get_db)
):
    query = db.query(PentestFinding)
    if test_type:
        query = query.filter(PentestFinding.test_type.ilike(f"%{test_type}%"))
    if status_filter:
        query = query.filter(PentestFinding.retesting_status == status_filter)
    return query.order_by(PentestFinding.id.desc()).all()


@router.post("/pentest-findings", response_model=PentestFindingResponse)
def create_pentest_finding(
    payload: PentestFindingCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:write"))
):
    if db.query(PentestFinding).filter(PentestFinding.finding_code == payload.finding_code).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Finding {payload.finding_code} already exists."
        )
    finding = PentestFinding(
        finding_code=payload.finding_code,
        title=payload.title,
        test_type=payload.test_type,
        severity=payload.severity,
        target_asset=payload.target_asset,
        evidence_data=payload.evidence_data,
        risk_impact=payload.risk_impact,
        fix_guidance=payload.fix_guidance,
        retesting_status="Pending Retest",
        tester_alias=current_user.get("sub", "Red Team Lead")
    )
    db.add(finding)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "red_team"),
        action="PENTEST_FINDING_CREATED",
        resource_type="PENTEST_FINDING",
        resource_id=payload.finding_code,
        details=f"Logged [{payload.severity}] finding on [{payload.target_asset}]."
    ))
    db.commit()
    db.refresh(finding)
    return finding


@router.post("/pentest-findings/{finding_code}/retest", response_model=PentestFindingResponse)
def retest_pentest_finding(
    finding_code: str,
    payload: PentestRetestRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:write"))
):
    finding = db.query(PentestFinding).filter(PentestFinding.finding_code == finding_code).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")

    finding.retesting_status = payload.retesting_status
    finding.retested_at = utc_now_naive()

    audit = AuditLog(
        actor_username=current_user.get("sub", "red_team"),
        action="PENTEST_RETEST_VERIFICATION",
        resource_type="PENTEST_FINDING",
        resource_id=finding_code,
        details=f"Retest executed: status changed to [{payload.retesting_status}]. Notes: {payload.fix_notes or 'Verified'}"
    )
    db.add(audit)
    db.commit()
    db.refresh(finding)
    return finding


# --- 2. Adversary Emulation & MITRE ATT&CK v16.1 ---
@router.get("/adversary-emulation", response_model=List[AdversaryEmulationResponse])
def list_adversary_emulations(db: Session = Depends(get_db)):
    return db.query(AdversaryEmulationRun).order_by(AdversaryEmulationRun.id.desc()).all()


@router.post("/adversary-emulation", response_model=AdversaryEmulationResponse, status_code=status.HTTP_201_CREATED)
def create_adversary_emulation(
    payload: AdversaryEmulationCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:emulate"))
):
    if db.query(AdversaryEmulationRun).filter(AdversaryEmulationRun.emulation_id == payload.emulation_id).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Emulation {payload.emulation_id} already exists."
        )
    run = AdversaryEmulationRun(**payload.model_dump())
    db.add(run)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "red_team"),
        action="ADVERSARY_EMULATION_LOGGED",
        resource_type="EMULATION",
        resource_id=payload.emulation_id,
        details=f"Emulated {payload.technique_id} ({payload.tactic}) via {payload.engine_used}."
    ))
    db.commit()
    db.refresh(run)
    return run


@router.get("/mitre-matrix-summary")
def get_mitre_matrix_summary(db: Session = Depends(get_db)):
    emulations = db.query(AdversaryEmulationRun).all()
    return MitreAttackService.get_matrix_coverage_summary(emulations)


# --- 3. Exposure Management (Assets, CISA KEV + EPSS) ---
@router.get("/exposure-vulnerabilities", response_model=List[ExposureVulnerabilityResponse])
def list_exposure_vulnerabilities(
    kev_only: bool = Query(False, description="Filter only CISA KEV vulnerabilities"),
    db: Session = Depends(get_db)
):
    query = db.query(ExposureVulnerability)
    if kev_only:
        query = query.filter(ExposureVulnerability.is_in_cisa_kev.is_(True))
    return query.order_by(ExposureVulnerability.epss_score.desc()).all()


@router.post("/exposure-vulnerabilities", response_model=dict, status_code=status.HTTP_201_CREATED)
def create_exposure_vulnerability(
    payload: ExposureVulnerabilityCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:write"))
):
    if db.query(ExposureVulnerability).filter(ExposureVulnerability.cve_id == payload.cve_id).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"CVE {payload.cve_id} already exists."
        )
    priority = CisaEpssService.calculate_risk_priority(
        cvss=payload.cvss_score,
        epss=payload.epss_score,
        in_cisa_kev=payload.is_in_cisa_kev,
    )
    vuln = ExposureVulnerability(
        cve_id=payload.cve_id,
        vulnerability_name=payload.vulnerability_name,
        affected_asset=payload.affected_asset,
        cvss_score=payload.cvss_score,
        epss_score=payload.epss_score,
        is_in_cisa_kev=payload.is_in_cisa_kev,
        asset_discovery_source=payload.asset_discovery_source,
        fix_verification_status=payload.fix_verification_status,
        remediation_sla_deadline=priority["sla_deadline"],
    )
    db.add(vuln)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "red_team"),
        action="EXPOSURE_CVE_ADDED",
        resource_type="VULNERABILITY",
        resource_id=payload.cve_id,
        details=f"Added {payload.cve_id} tier=[{priority['tier']}] SLA=[{priority['sla_days']}d]."
    ))
    db.commit()
    db.refresh(vuln)
    return {
        "vulnerability": {
            "id": vuln.id,
            "cve_id": vuln.cve_id,
            "vulnerability_name": vuln.vulnerability_name,
            "affected_asset": vuln.affected_asset,
            "cvss_score": vuln.cvss_score,
            "epss_score": vuln.epss_score,
            "is_in_cisa_kev": vuln.is_in_cisa_kev,
            "fix_verification_status": vuln.fix_verification_status,
            "remediation_sla_deadline": vuln.remediation_sla_deadline.isoformat(),
        },
        "risk_priority": {
            "composite_score": priority["composite_score"],
            "tier": priority["tier"],
            "sla_days": priority["sla_days"],
        },
    }


@router.put("/exposure-vulnerabilities/{cve_id}/status", response_model=ExposureVulnerabilityResponse)
def update_exposure_status(
    cve_id: str,
    payload: ExposureStatusUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:write"))
):
    vuln = db.query(ExposureVulnerability).filter(ExposureVulnerability.cve_id == cve_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    vuln.fix_verification_status = payload.fix_verification_status
    db.add(AuditLog(
        actor_username=current_user.get("sub", "red_team"),
        action="EXPOSURE_STATUS_UPDATED",
        resource_type="VULNERABILITY",
        resource_id=cve_id,
        details=f"Remediation status updated to [{payload.fix_verification_status}]."
    ))
    db.commit()
    db.refresh(vuln)
    return vuln


@router.post("/exposure/sync-cisa-epss-feed")
def sync_cisa_epss_feeds(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:write")),
):
    result = CisaEpssService.recalculate_and_sync_kev_epss(db)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "red_team"),
        action="CISA_EPSS_RECALCULATED",
        resource_type="EXPOSURE_FEED",
        resource_id="CISA-KEV-EPSS",
        details=(
            f"Evaluated {result['total_vulnerabilities_evaluated']} CVEs "
            f"({result['total_cisa_kev_tracked']} KEV, {result['critical_active_count']} critical, "
            f"{result['vulnerabilities_updated']} updated)."
        ),
    ))
    db.commit()
    return result


# --- 4. Threat Modeling (STRIDE / OWASP Threat Dragon / Threagile) ---
@router.get("/threat-models")
def list_threat_models(db: Session = Depends(get_db)):
    return db.query(ThreatModel).order_by(ThreatModel.id.desc()).all()


@router.post("/threat-models", status_code=status.HTTP_201_CREATED)
def create_threat_model(
    payload: ThreatModelCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:write"))
):
    if db.query(ThreatModel).filter(ThreatModel.model_code == payload.model_code).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Threat model {payload.model_code} already exists."
        )
    model = ThreatModel(**payload.model_dump())
    db.add(model)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "architect"),
        action="THREAT_MODEL_CREATED",
        resource_type="THREAT_MODEL",
        resource_id=payload.model_code,
        details=f"Created STRIDE threat model [{payload.title}]."
    ))
    db.commit()
    db.refresh(model)
    return model


@router.delete("/threat-models/{model_code}")
def delete_threat_model(
    model_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:write"))
):
    model = db.query(ThreatModel).filter(ThreatModel.model_code == model_code).first()
    if not model:
        raise HTTPException(status_code=404, detail="Threat model not found.")
    db.delete(model)
    db.commit()
    return {"success": True, "message": f"Threat model {model_code} deleted."}


# --- 5. Open-Source Offensive Tool Runners (Nmap, OpenVAS, ZAP, Nuclei, Nikto, Wireshark, Metasploit) ---
@router.get("/tools/supported")
def get_supported_offensive_tools():
    return OffensiveToolsService.SUPPORTED_TOOLS


@router.get("/tools/scans-history")
def list_offensive_tool_scans(db: Session = Depends(get_db)):
    return db.query(OffensiveToolScan).order_by(OffensiveToolScan.executed_at.desc()).all()


@router.post("/tools/execute-scan")
def execute_offensive_tool_scan(
    payload: ToolScanRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("offensive:emulate"))
):
    scan_result = OffensiveToolsService.execute_tool_simulation(payload.tool_name, payload.target)

    scan_record = OffensiveToolScan(
        scan_id=scan_result["scan_id"],
        tool_name=scan_result["tool"],
        category=scan_result["category"],
        target=payload.target,
        status=scan_result["status"],
        findings_count=scan_result.get("findings_count", 0),
        raw_output_summary=scan_result["summary"],
        telemetry_pushed_to_soc=True
    )
    db.add(scan_record)

    audit = AuditLog(
        actor_username=current_user.get("sub", "red_team"),
        action=f"OFFENSIVE_SCAN_{payload.tool_name.upper().replace(' ', '_')[:30]}",
        resource_type="OFFENSIVE_TOOL",
        resource_id=scan_result["scan_id"],
        details=f"Executed {scan_result['tool']} against {payload.target}."
    )
    db.add(audit)
    db.commit()
    db.refresh(scan_record)

    return {
        "success": True,
        "scan": scan_result,
        "record_id": scan_record.id
    }
