"""Policy-as-Code Enforcement Hub & Live Operations Documentation API (v2027.54)."""

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from app.core.rbac import require_permission
from app.services.policy_use_cases_service import (
    PLATFORM_DOCS_SECTIONS,
    POLICY_CATALOG,
    evaluate_policy_input,
    render_manual_markdown,
)

router = APIRouter(prefix="/policy-hub", tags=["Policy-as-Code Hub & Operations Documentation"])


class PolicyEvalRequest(BaseModel):
    domain_key: str = Field(..., pattern="^(kubernetes|iac|microservices|ai_agents)$")
    payload: Dict[str, Any]


@router.get("/catalog")
def get_policy_catalog(current_user: dict = Depends(require_permission("dashboard:read"))):
    return {"policies": POLICY_CATALOG, "total": len(POLICY_CATALOG)}


@router.post("/evaluate")
def evaluate_policy(
    req: PolicyEvalRequest,
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    try:
        return evaluate_policy_input(req.domain_key, req.payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/docs")
def get_platform_docs():
    categories = []
    for s in PLATFORM_DOCS_SECTIONS:
        if s["category"] not in categories:
            categories.append(s["category"])
    return {
        "total_modules": len(PLATFORM_DOCS_SECTIONS),
        "categories": categories,
        "sections": PLATFORM_DOCS_SECTIONS,
        "policy_use_cases_count": len(POLICY_CATALOG),
    }


@router.get("/docs/manual.md", response_class=PlainTextResponse)
def download_operations_manual():
    return PlainTextResponse(
        content=render_manual_markdown(),
        headers={"Content-Disposition": 'attachment; filename="panthera-onca-manual-operacao.md"'},
    )
