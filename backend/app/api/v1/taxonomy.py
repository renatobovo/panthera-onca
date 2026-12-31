"""Global Sector & Industry Taxonomy API (UN ISIC Rev. 4 A-U, Section C 10-33, GICS & Spreadsheet CSV)."""

import csv
import io
from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse

from app.core.rbac import require_permission
from app.core.validators import sanitize_csv_cell
from app.services.isic_gics_taxonomy_service import (
    GLOBAL_EQUIVALENCES,
    ISIC_SECTIONS,
    MANUFACTURING_DIVISIONS_C,
    filter_isic_sections,
    filter_manufacturing_divisions,
)

router = APIRouter(prefix="/taxonomy", tags=["Global Industry Taxonomy (UN ISIC Rev. 4 / GICS)"])


@router.get("/isic-gics")
def list_isic_gics_matrix(
    q: Optional[str] = Query(default=None),
    tier: Optional[str] = Query(default=None),
    gics: Optional[str] = Query(default=None),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    rows = filter_isic_sections(q=q, tier=tier, gics=gics)
    return {
        "standard": "UN ISIC Rev. 4 + GICS (MSCI / S&P)",
        "total_sections": len(ISIC_SECTIONS),
        "filtered_count": len(rows),
        "sections": rows,
    }


@router.get("/manufacturing-c")
def list_section_c_manufacturing(
    q: Optional[str] = Query(default=None),
    tier: Optional[str] = Query(default=None),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    rows = filter_manufacturing_divisions(q=q, tier=tier)
    return {
        "section": "C",
        "standard": "ISIC Rev. 4 Divisions 10–33",
        "total_divisions": len(MANUFACTURING_DIVISIONS_C),
        "filtered_count": len(rows),
        "divisions": rows,
    }


@router.get("/equivalences")
def list_global_equivalences(current_user: dict = Depends(require_permission("dashboard:read"))):
    return {
        "total": len(GLOBAL_EQUIVALENCES),
        "equivalences": GLOBAL_EQUIVALENCES,
    }


@router.get("/export/csv")
def export_taxonomy_csv(
    scope: str = Query(default="sections", pattern="^(sections|manufacturing|all)$"),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    """Spreadsheet-ready UTF-8 BOM CSV (Google Sheets / Excel) with CWE-1236 formula neutralization."""
    buf = io.StringIO()
    buf.write("\ufeff")
    w = csv.writer(buf)

    if scope in ("sections", "all"):
        w.writerow([
            "Cód. ISIC",
            "Seção Econômica Global (ONU)",
            "Setor Financeiro Global (GICS)",
            "Principais Indústrias e Cadeias Globais",
            "Nível Segregado Panthera",
            "Setor Panthera",
            "Frameworks Principais",
            "Riscos Cibernéticos Chave",
        ])
        for r in ISIC_SECTIONS:
            w.writerow([
                sanitize_csv_cell(r["isic_code"]),
                sanitize_csv_cell(r["section_name"]),
                sanitize_csv_cell(r["gics_sector"]),
                sanitize_csv_cell(r["global_industries"]),
                sanitize_csv_cell(r["operational_tier"]),
                sanitize_csv_cell(r["panthera_sector_key"]),
                sanitize_csv_cell(" | ".join(r["primary_frameworks"])),
                sanitize_csv_cell(r["key_cyber_risks"]),
            ])

    if scope == "all":
        w.writerow([])
        w.writerow(["DETALHAMENTO SEÇÃO C — INDÚSTRIAS DE TRANSFORMAÇÃO (ISIC 10–33)"])

    if scope in ("manufacturing", "all"):
        w.writerow(["Divisão ISIC", "Grupo Industrial", "Descrição", "Nível Segregado", "Perfil Segurança/OT"])
        for d in MANUFACTURING_DIVISIONS_C:
            w.writerow([
                sanitize_csv_cell(d["division"]),
                sanitize_csv_cell(d["group"]),
                sanitize_csv_cell(d["name"]),
                sanitize_csv_cell(d["tier"]),
                sanitize_csv_cell(d["profile"]),
            ])

    if scope == "all":
        w.writerow([])
        w.writerow(["EQUIVALÊNCIA ENTRE PADRÕES MUNDIAIS (ISIC / CNAE / NAICS / NACE / GICS / ICB)"])
        w.writerow(["Padrão", "Abrangência", "Estrutura", "Uso Principal"])
        for eq in GLOBAL_EQUIVALENCES:
            w.writerow([
                sanitize_csv_cell(eq["standard"]),
                sanitize_csv_cell(eq["scope"]),
                sanitize_csv_cell(eq["structure"]),
                sanitize_csv_cell(eq["usage"]),
            ])

    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="panthera-matriz-isic-gics-{scope}.csv"'},
    )
