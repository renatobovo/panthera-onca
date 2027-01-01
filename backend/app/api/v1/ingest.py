from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.core.classification import (
    can_role_access_classification,
    classification_policy,
    list_classification_policies,
    normalize_classification,
)
from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.platform_pillars import IngestionRecord
from app.schemas.pillars import ArtifactVerifyRequest, UniversalIngestRequest
from app.services.artifact_signature_service import verify_artifact_signature
from app.services.ingestion_service import UniversalIngestionService
from app.services.sod_service import append_chained_audit_log

router = APIRouter(prefix="/ingest", tags=["Universal Security Telemetry Ingestion Hub"])


@router.get("/classifications")
def list_data_classifications():
    return {"classifications": list_classification_policies()}


@router.post("/verify-artifact")
def verify_artifact_endpoint(
    request: ArtifactVerifyRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    classification = normalize_classification(request.data_classification, strict=True) if request.data_classification else "Internal"
    verification = verify_artifact_signature(payload=request.payload, signature_bundle=request.signature_bundle)
    verification["data_classification"] = classification
    verification["classification_policy"] = classification_policy(classification)
    append_chained_audit_log(
        db=db,
        actor_username=current_user.get("username") or current_user.get("sub", "verifier"),
        actor_role=current_user.get("role", "analyst"),
        action="ARTIFACT_SIGNATURE_VERIFY",
        resource_type="SBOM_ARTIFACT",
        resource_id=(verification.get("artifact_sha256") or "unknown")[:32],
        details=f"[{classification}] status={verification['status']} algo={verification.get('algorithm')} verified={verification['verified']}",
    )
    db.commit()
    return verification


@router.get("/formats")
def list_supported_ingestion_formats():
    return {
        "formats": UniversalIngestionService.SUPPORTED_FORMATS,
        "samples": {
            "xdr": {
                "source_type": "xdr",
                "source_vendor": "CrowdStrike + Wazuh",
                "auto_correlate": True,
                "payload": [
                    {
                        "source_tool": "CrowdStrike EDR",
                        "domain": "Endpoint",
                        "actor_principal": "svc_billing@internal",
                        "target_resource": "APP-PROD-01",
                        "severity_id": 4,
                        "mitre_technique": "T1059"
                    },
                    {
                        "source_tool": "Cloudflare WAF",
                        "domain": "Network",
                        "actor_principal": "svc_billing@internal",
                        "target_resource": "APP-PROD-01",
                        "severity_id": 4,
                        "mitre_technique": "T1071"
                    }
                ]
            },
            "sarif": {
                "source_type": "sarif",
                "source_vendor": "Semgrep CI",
                "payload": {
                    "repository": "panthera/payments-service",
                    "branch": "main",
                    "pipeline_stage": "SAST",
                    "runs": [
                        {
                            "tool": {"driver": {"name": "Semgrep"}},
                            "results": [
                                {"level": "error", "message": {"text": "Potential SQL injection"}, "properties": {"security-severity": "9.1"}},
                                {"level": "warning", "message": {"text": "Weak hash algorithm"}}
                            ]
                        }
                    ]
                }
            },
            "sbom": {
                "source_type": "sbom",
                "source_vendor": "Syft / CycloneDX",
                "payload": {
                    "bomFormat": "CycloneDX",
                    "metadata": {"component": {"name": "panthera/checkout-api"}},
                    "components": [{"name": "openssl", "version": "3.0.12"}, {"name": "fastapi", "version": "0.115.0"}],
                    "vulnerabilities": [
                        {"id": "CVE-2026-8801", "description": "Critical parser overflow", "ratings": [{"severity": "critical", "score": 9.8}]}
                    ]
                }
            },
            "itdr": {
                "source_type": "itdr",
                "source_vendor": "Microsoft Entra ID",
                "auto_correlate": True,
                "payload": {
                    "identity_principal": "api-bot-sync-01",
                    "identity_type": "API Key",
                    "threat_type": "Token Hijacking",
                    "severity": "Critical",
                    "source_ip": "198.51.100.77",
                    "mitre_technique": "T1528",
                    "details": "OAuth token replayed from anomalous ASN."
                }
            },
            "sase": {
                "source_type": "sase",
                "source_vendor": "Cloudflare / Zscaler SSE",
                "payload": {
                    "policy_code": "SSE-SWG-BRANCH-02",
                    "component": "SWG",
                    "name": "TLS 1.3 Inspection for Remote Devs",
                    "enforcement_mode": "Enforced",
                    "blocked_threats_24h": 58,
                    "shadow_it_apps_detected": 2,
                    "encrypted_inspection_pct": 99.0
                }
            },
            "resilience": {
                "source_type": "resilience",
                "source_vendor": "Veeam / AWS Backup",
                "payload": {
                    "test_code": "RES-BKP-LIVE-01",
                    "title": "Object-Lock Backup Restore Drill",
                    "test_type": "Immutable Backup Restore",
                    "target_system": "Core Ledger DB",
                    "backup_immutable": True,
                    "air_gapped": True,
                    "rto_target_minutes": 60,
                    "rto_actual_minutes": 34,
                    "rpo_target_minutes": 15,
                    "rpo_actual_minutes": 6
                }
            }
        }
    }


@router.post("/telemetry", status_code=status.HTTP_201_CREATED)
def ingest_telemetry(
    request: UniversalIngestRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("csma:write"))
):
    actor = current_user.get("username") or current_user.get("sub", "ingestion_api")
    try:
        return UniversalIngestionService.ingest(
            db=db,
            source_type=request.source_type,
            source_vendor=request.source_vendor,
            payload=request.payload,
            actor=actor,
            auto_correlate=request.auto_correlate,
            data_classification=request.data_classification,
            signature_bundle=request.signature_bundle,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/csv", status_code=status.HTTP_201_CREATED)
async def ingest_csv_upload(
    source_type: str = Form(..., description="grc_controls, stix_ioc, ctem, itdr, sase, awareness, resilience"),
    source_vendor: str = Form("CSV Upload"),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("csma:write"))
):
    raw_bytes = await file.read()
    if len(raw_bytes) > 5 * 1024 * 1024:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="CSV file exceeds 5 MB limit.")
    try:
        csv_text = raw_bytes.decode("utf-8-sig")
        actor = current_user.get("username") or current_user.get("sub", "csv_upload")
        return UniversalIngestionService.ingest_csv(
            db=db,
            source_type=source_type,
            csv_text=csv_text,
            source_vendor=source_vendor,
            actor=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/history", response_model=List[dict])
def list_ingestion_history(
    limit: int = Query(50, ge=1, le=200),
    data_classification: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    q = db.query(IngestionRecord)
    if data_classification:
        q = q.filter(IngestionRecord.data_classification == normalize_classification(data_classification, strict=True))
    records = q.order_by(IngestionRecord.ingested_at.desc(), IngestionRecord.id.desc()).limit(limit).all()
    role = current_user.get("role", "")
    perms = current_user.get("permissions", [])
    out = []
    for r in records:
        cls_lvl = r.data_classification or "Internal"
        allowed = can_role_access_classification(role, perms, cls_lvl)
        out.append({
            "batch_id": r.batch_id,
            "source_type": r.source_type,
            "source_vendor": r.source_vendor,
            "data_classification": cls_lvl,
            "artifact_sha256": r.artifact_sha256,
            "signature_status": r.signature_status or "not_applicable",
            "signature_algorithm": r.signature_algorithm,
            "signer_fingerprint": r.signer_fingerprint,
            "signature_details": r.signature_details if allowed else f"REDACTED [{cls_lvl}]",
            "records_received": r.records_received,
            "records_persisted": r.records_persisted,
            "correlated_incidents_created": r.correlated_incidents_created,
            "status": r.status,
            "summary": r.summary if allowed else f"REDACTED [{cls_lvl}] — autorização necessária para visualizar conteúdo.",
            "ingested_by": r.ingested_by,
            "ingested_at": r.ingested_at.isoformat() if r.ingested_at else None,
        })
    return out
