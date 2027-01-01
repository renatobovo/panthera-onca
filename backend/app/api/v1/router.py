from fastapi import APIRouter

from app.api.v1.academy import router as academy_router
from app.api.v1.active_defense import router as active_defense_router
from app.api.v1.admin import router as admin_router
from app.api.v1.agents import router as agents_router
from app.api.v1.ai_providers import router as ai_providers_router
from app.api.v1.approvals import router as approvals_router
from app.api.v1.arch_lab import router as arch_lab_router
from app.api.v1.architecture import router as architecture_router
from app.api.v1.asset_command import router as asset_command_router
from app.api.v1.attack_paths import router as attack_paths_router
from app.api.v1.audit import router as audit_router
from app.api.v1.auth import router as auth_router
from app.api.v1.chatbot import router as chatbot_router
from app.api.v1.connectors import router as connectors_router
from app.api.v1.csma import router as csma_router
from app.api.v1.dashboard import router as dashboard_router
from app.api.v1.defensive import router as defensive_router
from app.api.v1.discovery import router as discovery_router
from app.api.v1.dispatch import router as dispatch_router
from app.api.v1.grc import router as grc_router
from app.api.v1.guided_lifecycle import router as guided_lifecycle_router
from app.api.v1.hybrid_ocsf import router as hybrid_ocsf_router
from app.api.v1.iam_lifecycle import router as iam_lifecycle_router
from app.api.v1.identity_itdr import router as identity_itdr_router
from app.api.v1.ingest import router as ingest_router
from app.api.v1.itsm import router as itsm_router
from app.api.v1.mass_containment import router as war_room_router
from app.api.v1.mesh_flows import router as mesh_flows_router
from app.api.v1.offensive import router as offensive_router
from app.api.v1.organizations import router as organizations_router
from app.api.v1.pillars import router as pillars_router
from app.api.v1.policy_hub import router as policy_hub_router
from app.api.v1.prod_ops import router as prod_ops_router
from app.api.v1.readiness import router as readiness_router
from app.api.v1.regulatory import router as regulatory_router
from app.api.v1.reports import router as reports_router
from app.api.v1.resource_ops import router as resource_ops_router
from app.api.v1.security_vault import router as vault_router
from app.api.v1.spatial import router as spatial_router
from app.api.v1.system_health import router as system_health_router
from app.api.v1.taxonomy import router as taxonomy_router
from app.api.v1.threat_intel_hub import router as threat_intel_hub_router

api_v1_router = APIRouter(prefix="/v1")

api_v1_router.include_router(auth_router)
api_v1_router.include_router(dashboard_router)
api_v1_router.include_router(grc_router)
api_v1_router.include_router(defensive_router)
api_v1_router.include_router(offensive_router)
api_v1_router.include_router(architecture_router)
api_v1_router.include_router(connectors_router)
api_v1_router.include_router(csma_router)
api_v1_router.include_router(audit_router)
api_v1_router.include_router(ingest_router)
api_v1_router.include_router(pillars_router)
api_v1_router.include_router(admin_router)
api_v1_router.include_router(dispatch_router)
api_v1_router.include_router(itsm_router)
api_v1_router.include_router(agents_router)
api_v1_router.include_router(chatbot_router)
api_v1_router.include_router(academy_router)
api_v1_router.include_router(reports_router)
api_v1_router.include_router(discovery_router)
api_v1_router.include_router(vault_router)
api_v1_router.include_router(organizations_router)
api_v1_router.include_router(spatial_router)
api_v1_router.include_router(system_health_router)
api_v1_router.include_router(arch_lab_router)
api_v1_router.include_router(active_defense_router)
api_v1_router.include_router(regulatory_router)
api_v1_router.include_router(ai_providers_router)
api_v1_router.include_router(threat_intel_hub_router)
api_v1_router.include_router(guided_lifecycle_router)
api_v1_router.include_router(taxonomy_router)
api_v1_router.include_router(readiness_router)
api_v1_router.include_router(attack_paths_router)
api_v1_router.include_router(approvals_router)
api_v1_router.include_router(asset_command_router)
api_v1_router.include_router(war_room_router)
api_v1_router.include_router(resource_ops_router)
api_v1_router.include_router(iam_lifecycle_router)
api_v1_router.include_router(hybrid_ocsf_router)
api_v1_router.include_router(policy_hub_router)
api_v1_router.include_router(identity_itdr_router)
api_v1_router.include_router(prod_ops_router)
api_v1_router.include_router(mesh_flows_router)
