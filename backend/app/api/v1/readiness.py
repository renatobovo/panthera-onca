"""Production Readiness Scorecard & Auditor Evidence Pack API (v2027.35)."""

from fastapi import APIRouter, Body, Depends, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.services.evidence_signing_service import (
    get_public_key_info,
    sign_evidence_payload,
    verify_signed_evidence,
)
from app.services.export_service import render_printable_html, to_csv_response
from app.services.production_readiness_service import build_evidence_pack, compute_production_scorecard

router = APIRouter(prefix="/readiness", tags=["Production Readiness & Assurance"])


@router.get("/scorecard")
def get_readiness_scorecard(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    return compute_production_scorecard(db)


@router.get("/evidence-pack")
def export_evidence_pack(
    format: str = Query(default="json", pattern="^(json|csv|html)$"),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    pack = build_evidence_pack(db)
    sc = pack["readiness_scorecard"]

    if format == "csv":
        rows = [
            {
                "section": "Readiness",
                "id": c["id"],
                "title": c["title"],
                "status": c["status"],
                "detail": c["detail"],
                "remediation": c["remediation"],
            }
            for c in sc["checks"]
        ]
        for ctl in pack["grc_controls"]:
            rows.append({
                "section": f"GRC ({ctl['framework']})",
                "id": ctl["control_id"],
                "title": ctl["title"],
                "status": ctl["status"],
                "detail": f"Score {ctl['compliance_score']}% | Owner: {ctl['assigned_owner']}",
                "remediation": ctl["evidence_url"] or "",
            })
        return to_csv_response(
            "panthera-assurance-evidence-pack.csv",
            ["section", "id", "title", "status", "detail", "remediation"],
            rows,
        )

    if format == "html":
        kpis = [
            ("Prontidão Produção", f"{sc['readiness_score_pct']}%"),
            ("Checks Pass / Warn / Ação", f"{sc['summary']['pass']} / {sc['summary']['warn']} / {sc['summary']['action_required']}"),
            ("Controles GRC", str(pack["grc_controls_total"])),
            ("Integridade Auditoria", "VALID" if pack["audit_chain_integrity"].get("valid") else "INVALID"),
        ]
        sections = [
            {
                "title": "Scorecard Honesto de Go-Live (Itens 1–3)",
                "columns": ["ID", "Verificação", "Status", "Detalhe", "Ação Recomendada"],
                "rows": [
                    {
                        "ID": c["id"],
                        "Verificação": c["title"],
                        "Status": c["status"].upper(),
                        "Detalhe": c["detail"],
                        "Ação Recomendada": c["remediation"],
                    }
                    for c in sc["checks"]
                ],
            },
            {
                "title": "Controles GRC & Evidências (Multi-Framework)",
                "columns": ["Framework", "ID", "Controle", "Status", "Score"],
                "rows": [
                    {
                        "Framework": ctl["framework"],
                        "ID": ctl["control_id"],
                        "Controle": ctl["title"],
                        "Status": ctl["status"],
                        "Score": f"{ctl['compliance_score']}%",
                    }
                    for ctl in pack["grc_controls"]
                ],
            },
            {
                "title": "Aviso Legal de Auditoria",
                "bullets": [pack["disclaimer"], sc["honesty_statement"]],
            },
        ]
        return render_printable_html(
            title="Assurance & Certification Evidence Pack",
            subtitle=f"Versão {pack['pack_version']} • Gerado em {pack['generated_at']}",
            kpis=kpis,
            sections=sections,
            inline=True,
            filename="panthera-assurance-evidence-pack.html",
        )

    return pack


@router.get("/evidence-pack/public-key")
def get_evidence_signing_public_key(
    current_user: dict = Depends(require_permission("audit:read")),
):
    pub_pem, fp = get_public_key_info()
    return {"algorithm": "Ed25519", "key_fingerprint": fp, "public_key_pem": pub_pem}


@router.get("/evidence-pack/signed")
def export_signed_evidence_pack(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    """Return cryptographically signed Ed25519 evidence pack verifiable offline."""
    pack = build_evidence_pack(db)
    return sign_evidence_payload(pack)


@router.post("/evidence-pack/verify")
def verify_evidence_pack(
    envelope: dict = Body(...),
    current_user: dict = Depends(require_permission("audit:read")),
):
    """Mathematically verify SHA-256 canonical digest and Ed25519 signature of any evidence pack."""
    return verify_signed_evidence(envelope)
