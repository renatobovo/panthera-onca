"""Dual-Control / 4-Eyes Human-in-the-Loop Approval Queue Model (v2027.36)."""

from sqlalchemy import Column, DateTime, Integer, String, Text

from app.models.base import BaseModel


class ApprovalRequest(BaseModel):
    """Maker-checker approval gate for high-impact autonomous/operator security actions."""

    __tablename__ = "approval_requests"

    request_code = Column(String(40), unique=True, index=True, nullable=False)
    action_type = Column(String(60), index=True, nullable=False)
    # e.g., isolate_tier0_host | revoke_admin_token | publish_tlp_amber_ioc | break_glass_emergency | rotate_vault_key | apply_choke_patch
    title = Column(String(220), nullable=False)
    target_resource = Column(String(200), nullable=False)
    risk_tier = Column(String(20), default="High")  # Medium | High | Critical
    justification = Column(Text, nullable=False)
    requested_by = Column(String(100), nullable=False)
    requested_role = Column(String(60), default="blue_team_soc")
    required_approvers = Column(Integer, default=1)
    status = Column(String(20), index=True, default="pending")  # pending | approved | rejected | executed | cancelled
    approved_by = Column(String(100), nullable=True)
    approved_role = Column(String(60), nullable=True)
    decision_notes = Column(Text, nullable=True)
    execution_result = Column(Text, nullable=True)
    decided_at = Column(DateTime, nullable=True)
    executed_at = Column(DateTime, nullable=True)
