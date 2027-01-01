from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text

from app.core.time_utils import utc_now_naive
from app.models.base import BaseModel


class AutonomousSecurityAgent(BaseModel):
    """Specialized autonomous AI agent bound to a specific security department function."""
    __tablename__ = "autonomous_security_agents"

    agent_code = Column(String(40), unique=True, index=True, nullable=False)  # e.g. AGT-BLUE-01
    name = Column(String(120), nullable=False)
    security_function = Column(String(80), index=True, nullable=False)  # GRC, Blue Team/XDR, ITDR, Red Team/CTEM, Zero Trust/SASE, DevSecOps, AI/PQC, Resilience/Audit
    bound_role = Column(String(50), nullable=False)  # Matches RBAC/SoD role
    description = Column(Text, nullable=False)
    mode = Column(String(20), default="autonomous")  # autonomous, co_pilot, paused
    status = Column(String(20), default="idle")  # idle, running, attention, error
    max_actions_per_cycle = Column(Integer, default=5)
    requires_human_approval = Column(Boolean, default=False)
    schedule_interval_minutes = Column(Integer, default=15)
    capabilities_csv = Column(Text, default="")
    total_runs = Column(Integer, default=0)
    total_findings = Column(Integer, default=0)
    total_actions_executed = Column(Integer, default=0)
    last_summary = Column(Text, nullable=True)
    last_run_at = Column(DateTime, nullable=True)


class AgentExecutionLog(BaseModel):
    """Immutable audit log of every autonomous/co-pilot agent cycle."""
    __tablename__ = "agent_execution_logs"

    execution_id = Column(String(50), unique=True, index=True, nullable=False)
    agent_code = Column(String(40), index=True, nullable=False)
    agent_name = Column(String(120), nullable=False)
    mode_at_run = Column(String(20), nullable=False)
    triggered_by = Column(String(100), default="orchestrator")
    findings_count = Column(Integer, default=0)
    actions_executed = Column(Integer, default=0)
    recommendations_count = Column(Integer, default=0)
    outcome = Column(String(30), default="completed")  # completed, skipped_paused, attention
    summary = Column(Text, nullable=False)
    details_json = Column(Text, default="[]")
    executed_at = Column(DateTime, default=utc_now_naive)
