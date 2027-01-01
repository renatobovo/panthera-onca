"""Unified Reconciled Asset Inventory & Universal Asset Test Run Models (v2027.37)."""

from sqlalchemy import Column, DateTime, Float, Integer, String, Text

from app.models.base import BaseModel


class ReconciledAsset(BaseModel):
    """Normalized single-source-of-truth inventory across cloud, hybrid, on-prem & OT assets."""

    __tablename__ = "reconciled_assets"

    asset_uid = Column(String(80), unique=True, index=True, nullable=False)
    name = Column(String(220), nullable=False)
    hostname_or_uri = Column(String(255), nullable=True)
    provider = Column(String(40), index=True, default="hybrid")  # aws|azure|gcp|oci|ibm_cloud|alibaba|kubernetes|on_prem|edge_network|ot_ics|saas|hybrid
    environment = Column(String(40), index=True, default="Production")
    asset_category = Column(String(40), index=True, default="Compute")  # Compute|Database|Storage|Container|Network|Identity|Endpoint|Security|API|OT/ICS
    region = Column(String(80), default="sa-east-1")
    owner = Column(String(120), default="Unassigned")
    business_unit = Column(String(120), default="Core Platform")
    data_classification = Column(String(20), default="Internal")  # Public|Internal|CUI|Restricted
    criticality = Column(String(20), index=True, default="Tier-2")  # Tier-0|Tier-1|Tier-2|Tier-3
    exposure_surface = Column(String(40), default="Internal")  # Internet-Facing|Internal|Partner|Air-Gapped
    sources_json = Column(Text, default="[]")
    discovered_services_json = Column(Text, default="[]")
    risk_score = Column(Float, default=50.0)
    hardening_score = Column(Float, default=65.0)
    security_status = Column(String(30), index=True, default="Needs Hardening")  # Protected|Needs Hardening|Exposed|Critical|Untested
    reconciliation_status = Column(String(30), index=True, default="reconciled")  # reconciled|needs_review|refined|verified
    open_cves_count = Column(Integer, default=0)
    open_incidents_count = Column(Integer, default=0)
    open_findings_count = Column(Integer, default=0)
    tags_csv = Column(String(300), default="")
    notes = Column(Text, default="")
    last_reconciled_at = Column(DateTime, nullable=True)
    last_tested_at = Column(DateTime, nullable=True)


class AssetTestRun(BaseModel):
    """Comprehensive non-destructive test execution performed by AGT-ASSET-TEST-01 on any asset."""

    __tablename__ = "asset_test_runs"

    run_code = Column(String(60), unique=True, index=True, nullable=False)
    asset_uid = Column(String(80), index=True, nullable=False)
    provider = Column(String(40), default="hybrid")
    agent_code = Column(String(40), default="AGT-ASSET-TEST-01")
    passed_count = Column(Integer, default=0)
    warn_count = Column(Integer, default=0)
    fail_count = Column(Integer, default=0)
    score_before = Column(Float, default=0.0)
    score_after = Column(Float, default=0.0)
    checks_json = Column(Text, default="[]")
    hardening_guide_json = Column(Text, default="[]")
    summary = Column(Text, default="")
    executed_by = Column(String(100), default="AGT-ASSET-TEST-01")
    executed_at = Column(DateTime, nullable=True)
