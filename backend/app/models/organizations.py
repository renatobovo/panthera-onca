from sqlalchemy import Boolean, Column, Float, Integer, String, Text

from app.models.base import BaseModel


class Organization(BaseModel):
    """Multi-company / multi-entity tenant profile with industry specialization."""
    __tablename__ = "organizations"

    org_code = Column(String(40), unique=True, index=True, nullable=False)
    name = Column(String(200), nullable=False)
    entity_category = Column(String(30), index=True, nullable=False, default="corporate")
    # corporate | government | nonprofit | university | school
    sector_key = Column(String(40), index=True, nullable=False, default="technology")
    parent_group = Column(String(120), default="Portfólio Principal")
    country = Column(String(60), default="Brasil")
    environment_tier = Column(String(30), default="Production")
    dpo_contact = Column(String(160), nullable=True)
    security_lead = Column(String(160), nullable=True)
    endpoints_count = Column(Integer, default=250)
    users_count = Column(Integer, default=500)
    posture_score = Column(Float, default=75.0)
    compliance_score = Column(Float, default=72.0)
    active_incidents_count = Column(Integer, default=0)
    open_critical_cves = Column(Integer, default=0)
    risk_level = Column(String(20), default="Medium")  # Low | Medium | High | Critical
    adoption_status = Column(String(30), default="Onboarding")  # Pilot | Onboarding | Operational | Mature
    primary_frameworks_json = Column(Text, default="[]")
    specialization_applied_count = Column(Integer, default=0)
    notes = Column(Text, nullable=True)
    is_active = Column(Boolean, default=True)
