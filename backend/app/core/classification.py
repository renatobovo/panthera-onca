"""Data Classification Labeling & ABAC Policy Helpers (Public / Internal / CUI / Restricted)."""

import json
from typing import Any, Dict, List, Optional

CLASSIFICATION_LEVELS: List[str] = ["Public", "Internal", "CUI", "Restricted"]

CLASSIFICATION_TIER: Dict[str, int] = {
    "Public": 0,
    "Internal": 1,
    "CUI": 2,
    "Restricted": 3,
}

_ALIASES: Dict[str, str] = {
    "public": "Public",
    "publico": "Public",
    "público": "Public",
    "unclassified": "Public",
    "internal": "Internal",
    "interno": "Internal",
    "confidential": "CUI",
    "cui": "CUI",
    "controlled": "CUI",
    "controlled unclassified information": "CUI",
    "personal/lgpd": "CUI",
    "restricted": "Restricted",
    "restrito": "Restricted",
    "itar": "Restricted",
    "ear": "Restricted",
    "itar/ear": "Restricted",
    "export-controlled": "Restricted",
    "sensitive/children-art.14": "Restricted",
    "secret": "Restricted",
}

CLASSIFICATION_POLICIES: Dict[str, Dict[str, Any]] = {
    "Public": {
        "level": "Public",
        "tier": 0,
        "banner": "PUBLIC — Release Authorized",
        "badge_color": "emerald",
        "encryption_required": False,
        "external_sharing_allowed": True,
        "export_requires_audit": False,
        "min_roles": ["*"],
        "description": "Informações públicas ou de divulgação irrestrita.",
    },
    "Internal": {
        "level": "Internal",
        "tier": 1,
        "banner": "INTERNAL — Corporate / Institutional Use",
        "badge_color": "sky",
        "encryption_required": True,
        "external_sharing_allowed": False,
        "export_requires_audit": False,
        "min_roles": ["*"],
        "description": "Dados operacionais internos protegidos por autenticação padrão.",
    },
    "CUI": {
        "level": "CUI",
        "tier": 2,
        "banner": "CUI // CONTROLLED UNCLASSIFIED INFORMATION — Authorized Personnel Only",
        "badge_color": "amber",
        "encryption_required": True,
        "external_sharing_allowed": False,
        "export_requires_audit": True,
        "min_roles": [
            "admin", "ciso_grc", "grc_auditor", "security_architect",
            "blue_team_soc", "red_team_offensive",
            "ciso", "auditor", "grc_lead", "soc_lead", "soc_analyst", "blue_team", "red_team",
        ],
        "description": "Informação Não Classificada Controlada (NIST SP 800-171 / CMMC 2.0 / dados pessoais LGPD).",
    },
    "Restricted": {
        "level": "Restricted",
        "tier": 3,
        "banner": "RESTRICTED // EXPORT-CONTROLLED (ITAR/EAR) — Need-to-Know Only",
        "badge_color": "red",
        "encryption_required": True,
        "external_sharing_allowed": False,
        "export_requires_audit": True,
        "min_roles": ["admin", "ciso_grc", "grc_auditor", "security_architect", "ciso", "auditor", "grc_lead"],
        "description": "Dados altamente sensíveis ou sob controle de exportação (ITAR/EAR, aeronavegabilidade DO-326A, LGPD Art. 11/14).",
    },
}

_RESTRICTED_KEYWORDS = (
    "itar", "ear99", "usml", "munitions", "deemed export", "do-326", "do-356",
    "ed-202a", "avionics", "aviônico", "classified", "top secret", "noforn",
)
_CUI_KEYWORDS = (
    "cui", "dfars", "cmmc", "800-171", "fouo", "controlled unclassified",
    "export control", "defense", "defesa", "aerospace", "aeroespacial",
)


def normalize_classification(value: Optional[str], strict: bool = False) -> str:
    if not value or not str(value).strip():
        return "Internal"
    raw = str(value).strip()
    if raw in CLASSIFICATION_POLICIES:
        return raw
    mapped = _ALIASES.get(raw.lower())
    if mapped:
        return mapped
    if strict:
        raise ValueError(
            f"Invalid data_classification '{value}'. Allowed: {', '.join(CLASSIFICATION_LEVELS)}."
        )
    return "Internal"


def classification_policy(level: Optional[str]) -> Dict[str, Any]:
    norm = normalize_classification(level)
    return CLASSIFICATION_POLICIES[norm]


def auto_classify_payload(source_type: str, summary: str = "", payload: Any = None) -> str:
    """Heuristically elevates classification when export-controlled or CUI markers are detected."""
    sample = f"{source_type} {summary}".lower()
    if payload is not None:
        try:
            blob = json.dumps(payload, ensure_ascii=False)[:8000].lower()
            sample += " " + blob
        except Exception:  # noqa: S110
            pass
    if any(kw in sample for kw in _RESTRICTED_KEYWORDS):
        return "Restricted"
    if any(kw in sample for kw in _CUI_KEYWORDS):
        return "CUI"
    return "Internal"


def can_role_access_classification(
    role: Optional[str],
    permissions: Optional[List[str]],
    level: Optional[str],
) -> bool:
    norm = normalize_classification(level)
    policy = CLASSIFICATION_POLICIES[norm]
    perms = set(permissions or [])
    if "*" in perms:
        return True
    if norm == "CUI" and ("classification:cui" in perms or "classification:restricted" in perms):
        return True
    if norm == "Restricted" and "classification:restricted" in perms:
        return True
    min_roles = policy["min_roles"]
    if "*" in min_roles:
        return True
    return (role or "").lower() in set(min_roles)


def list_classification_policies() -> List[Dict[str, Any]]:
    return [CLASSIFICATION_POLICIES[lvl] for lvl in CLASSIFICATION_LEVELS]
