"""Global Regulatory Baselines, Evolution Feed & Segregated Operation Profiles."""

import datetime
from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String, Text
from app.models.base import BaseModel


class RegulatoryBaseline(BaseModel):
    """Global security/privacy regulatory baseline tracked by region, sector & operational tier."""
    __tablename__ = "regulatory_baselines"

    baseline_code = Column(String(60), unique=True, index=True, nullable=False)
    name = Column(String(220), nullable=False)
    authority = Column(String(160), nullable=False)
    region = Column(String(30), index=True, nullable=False)  # BR, US, EU, UK, APAC, GLOBAL
    countries_csv = Column(String(200), default="Global")
    sectors_csv = Column(String(300), nullable=False)  # comma-separated sector keys or "all"
    operational_tier = Column(String(30), index=True, nullable=False, default="regulated_critical")
    # standard | regulated_critical | sovereign_defense
    baseline_version = Column(String(40), nullable=False)
    previous_version = Column(String(40), nullable=True)
    effective_date = Column(String(30), nullable=True)
    incident_sla = Column(String(100), default="72h")
    privacy_scope = Column(String(200), nullable=True)
    crypto_residency_mandate = Column(String(240), nullable=True)
    delta_summary = Column(Text, nullable=True)
    mandatory_controls_json = Column(Text, default="[]")
    evolution_history_json = Column(Text, default="[]")
    status = Column(String(30), default="Active")  # Active | Updated | Upcoming | Deprecated
    impact_level = Column(String(20), default="High")  # Low | Medium | High | Critical
    source_reference = Column(String(300), nullable=True)
    signature_status = Column(String(30), default="curated")  # curated | verified | invalid | unsigned | unverified_missing_key
    last_synced_at = Column(DateTime, default=datetime.datetime.utcnow)


class RegulatorySyncRun(BaseModel):
    """Audit log of periodic regulatory baseline feed updates & custom pack ingestions."""
    __tablename__ = "regulatory_sync_runs"

    sync_id = Column(String(60), unique=True, index=True, nullable=False)
    sync_mode = Column(String(40), nullable=False)  # offline_curated | custom_pack | periodic_refresh
    source_label = Column(String(160), nullable=False)
    baselines_checked = Column(Integer, default=0)
    baselines_added = Column(Integer, default=0)
    baselines_updated = Column(Integer, default=0)
    signature_status = Column(String(30), default="not_applicable")
    summary = Column(Text, nullable=True)
    triggered_by = Column(String(100), default="system")
    synced_at = Column(DateTime, default=datetime.datetime.utcnow)


class OperationProfile(BaseModel):
    """CISO / Operator tailored operational blueprint segregated by tier, region, sector & regulations."""
    __tablename__ = "operation_profiles"

    profile_code = Column(String(60), unique=True, index=True, nullable=False)
    operation_name = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    operational_tier = Column(String(30), index=True, nullable=False)  # standard | regulated_critical | sovereign_defense
    regions_json = Column(Text, default="[]")
    sector_key = Column(String(40), index=True, nullable=False, default="technology")
    data_types_json = Column(Text, default="[]")
    exposure = Column(String(40), default="Internet-Facing")
    data_classification_floor = Column(String(20), default="Internal")  # Public | Internal | CUI | Restricted
    autonomy_ceiling = Column(String(20), default="co_pilot")  # manual | co_pilot | autonomous
    matched_baselines_json = Column(Text, default="[]")
    notification_slas_json = Column(Text, default="[]")
    privacy_requirements_json = Column(Text, default="[]")
    recommended_modules_json = Column(Text, default="[]")
    recommended_operators_json = Column(Text, default="[]")
    readiness_score = Column(Float, default=75.0)
    applied_controls_count = Column(Integer, default=0)
    is_active = Column(Boolean, default=True)
    created_by = Column(String(100), default="ciso")


class RegulatoryWatchlistSource(BaseModel):
    """Official or custom regulatory source monitored for new rules & baseline deltas."""
    __tablename__ = "regulatory_watchlist_sources"

    source_code = Column(String(50), unique=True, index=True, nullable=False)
    name = Column(String(200), nullable=False)
    authority = Column(String(160), nullable=False)
    region = Column(String(30), index=True, default="GLOBAL")
    sectors_csv = Column(String(240), default="all")
    source_type = Column(String(30), default="official_rss")  # official_rss | official_api | json_feed | airgap_drop
    feed_url = Column(String(400), nullable=True)
    poll_interval_hours = Column(Integer, default=24)
    status = Column(String(30), default="active")  # active | paused | offline
    items_detected_total = Column(Integer, default=0)
    last_status_note = Column(Text, nullable=True)
    last_checked_at = Column(DateTime, nullable=True)


class RegulatoryAlert(BaseModel):
    """Alert generated whenever monitoring or feed ingestion detects a new/updated regulation."""
    __tablename__ = "regulatory_alerts"

    alert_code = Column(String(60), unique=True, index=True, nullable=False)
    source_code = Column(String(60), index=True, default="custom_pack")
    baseline_code = Column(String(60), index=True, nullable=True)
    title = Column(String(260), nullable=False)
    authority = Column(String(160), default="Regulator")
    region = Column(String(30), index=True, default="GLOBAL")
    sectors_csv = Column(String(240), default="all")
    operational_tier = Column(String(30), default="regulated_critical")
    detected_version = Column(String(40), nullable=True)
    detected_sla = Column(String(120), nullable=True)
    impact_level = Column(String(20), default="High")  # Low | Medium | High | Critical
    alert_type = Column(String(30), default="new_regulation")  # new_regulation | version_update | rss_bulletin
    reference_url = Column(String(400), nullable=True)
    summary = Column(Text, nullable=True)
    status = Column(String(20), index=True, default="new")  # new | reviewed | adopted | dismissed
    detected_at = Column(DateTime, default=datetime.datetime.utcnow)

