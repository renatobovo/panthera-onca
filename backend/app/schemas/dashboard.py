from typing import Any, Dict, List, Optional

from pydantic import BaseModel


class PillarScore(BaseModel):
    pillar: str
    score: float # 0 to 100
    status: str
    active_items_count: int
    critical_alerts_count: int

class ExecutiveCockpitSummary(BaseModel):
    project_name: str
    overall_security_posture_score: float
    ciso_risk_index: str # Low, Moderate, Elevated, High, Critical
    pillars: List[PillarScore]
    framework_compliance: Dict[str, float]
    top_critical_epss_kev: List[Dict[str, Any]]
    active_incidents_triage: List[Dict[str, Any]]
    mitre_attack_coverage: float
    zero_trust_readiness: float
    pqc_migration_progress: float
    connected_tools_count: int
    open_source_tools_count: Optional[int] = 0
    enterprise_tools_count: Optional[int] = 0
    federal_feeds_count: Optional[int] = 0
    events_per_second: Optional[float] = 1250.0
    total_ocsf_events_synced: Optional[int] = 148200
    csma_layers: Optional[Dict[str, Any]] = None
