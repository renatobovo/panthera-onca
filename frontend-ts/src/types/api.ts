export type Locale = 'pt-BR' | 'en-US' | 'es-ES';

export type TabId =
  | 'cockpit'
  | 'orgs'
  | 'mesh'
  | 'spatial'
  | 'csma'
  | 'blue'
  | 'red'
  | 'sase'
  | 'agents'
  | 'arch'
  | 'archlab'
  | 'ingest'
  | 'connectors'
  | 'regulatory'
  | 'grc'
  | 'resilience'
  | 'academy'
  | 'itsm'
  | 'iam'
  | 'audit'
  | 'reports';

export interface HealthResponse {
  status: 'healthy' | 'degraded';
  database: string;
  system: string;
  version: string;
  mode: string;
  demo_mode: boolean;
}

export interface DashboardSummary {
  overall_security_posture_score: number;
  ciso_risk_index: string;
  connected_tools_count: number;
  events_per_second: number;
  total_ocsf_events_synced: number;
  mitre_attack_coverage: number;
  zero_trust_readiness: number;
  pqc_migration_progress: number;
  framework_compliance: Record<string, number>;
}

export interface Organization {
  id: number;
  org_code: string;
  name: string;
  entity_category: 'corporate' | 'government' | 'nonprofit' | 'university' | 'school' | 'defense_aerospace';
  entity_category_label: string;
  sector_key: string;
  sector_name: string;
  sector_icon: string;
  parent_group: string;
  dpo_contact: string | null;
  security_lead: string | null;
  endpoints_count: number;
  users_count: number;
  posture_score: number;
  compliance_score: number;
  active_incidents_count: number;
  open_critical_cves: number;
  risk_level: string;
  adoption_status: string;
  primary_frameworks: string[];
  specialization_applied_count: number;
}

export interface PortfolioSummary {
  total_organizations: number;
  categories_covered: number;
  sectors_covered: number;
  avg_posture_score: number;
  avg_compliance_score: number;
  total_endpoints: number;
  total_users: number;
  total_active_incidents: number;
  total_open_critical_cves: number;
  organizations: Organization[];
}

export interface OperationsDomain {
  key: string;
  name: string;
  color: string;
  tab: TabId;
  agent: string;
  score: number;
  status: 'Healthy' | 'Attention' | 'Critical';
  metric_primary: string;
  metric_secondary: string;
}

export interface OperationsCenter {
  active_organization: Organization | null;
  overall_operations_score: number;
  audit_chain_valid: boolean;
  audit_records_checked: number;
  connectors_online: number;
  connectors_total: number;
  ocsf_events_count: number;
  sod_conflicts: number;
  domains: OperationsDomain[];
}

export interface AgentRecord {
  id: number;
  agent_code: string;
  name: string;
  group: 'security' | 'itsm' | 'dev' | 'ops';
  security_function: string;
  bound_role: string;
  mode: string;
  status: string;
  total_runs: number;
  total_findings: number;
  total_actions_executed: number;
  last_summary: string | null;
}

export interface OperationalTier {
  key: 'standard' | 'regulated_critical' | 'sovereign_defense';
  label: string;
  icon: string;
  badge_color: string;
  audience: string;
  autonomy_ceiling: string;
  classification_floor: string;
  air_gap_required: boolean;
  signed_sbom_required: boolean;
  dual_approval_btg: boolean;
  focus: string;
}

export interface RegulatoryBaseline {
  baseline_code: string;
  name: string;
  authority: string;
  region: string;
  operational_tier: 'standard' | 'regulated_critical' | 'sovereign_defense';
  baseline_version: string;
  previous_version: string | null;
  effective_date: string | null;
  incident_sla: string;
  delta_summary: string | null;
  status: string;
  impact_level: string;
}

export interface OperationProfile {
  profile_code: string;
  operation_name: string;
  operational_tier: string;
  tier_label: string;
  tier_icon: string;
  regions: string[];
  sector_key: string;
  data_classification_floor: string;
  autonomy_ceiling: string;
  matched_baselines: string[];
  notification_slas: Array<{ baseline: string; region: string; sla: string }>;
  privacy_requirements: string[];
  recommended_operators: string[];
  applied_controls_count: number;
}

export interface AIProviderConfig {
  provider_code: string;
  name: string;
  provider_type: string;
  default_model: string;
  credentials_ready: boolean;
  data_classification_ceiling: 'Public' | 'Internal' | 'CUI' | 'Restricted';
  redact_pii: boolean;
  is_air_gapped: boolean;
  is_default: boolean;
  last_status: string;
}

export interface AIInvokeResult {
  agent_code: string;
  requested_provider: string;
  used_provider: string;
  model: string;
  data_classification: string;
  classification_blocked: boolean;
  fallback_used: boolean;
  fallback_reason: string | null;
  pii_redacted_count: number;
  blocked_by_guardrail: boolean;
  latency_ms: number;
  output: string;
}

export interface ThreatIntelHubSummary {
  total_iocs: number;
  blocked_iocs: number;
  pending_discoveries_count: number;
  sharing_targets_connected: number;
  tlp_levels: string[];
}

export interface SpatialItem {
  ref_id: string;
  theme: string;
  source_tab: TabId;
  label: string;
  title_full: string;
  meta: string;
  severity: string;
  status: string;
  asset: string;
  profile: string;
  predictive?: boolean;
}

export interface SpatialCard {
  card_id: string;
  theme: string;
  title: string;
  accent: string;
  tab: TabId;
  badge: string;
  predictive?: boolean;
  items: SpatialItem[];
}

export interface SpatialTimelineFrame {
  frame_id: string;
  source: string;
  source_tab: TabId;
  timestamp: string;
  title: string;
  detail: string;
  profile: string;
  asset_ref: string;
  severity: string;
  confidence_pct: number;
  is_predictive: boolean;
}

export interface ArchBlueprint {
  key: string;
  icon: string;
  solution_name: string;
  description: string;
  architecture_type: string;
  hyperscalers: string[];
  data_classification: string;
  exposure: string;
  controls_enabled: string[];
}

export interface ArchAnalysisResult {
  solution_name: string;
  security_by_design_score: number;
  privacy_by_design_score: number;
  overall_design_grade: string;
  mitigated_count: number;
  total_threats: number;
  lgpd_applicability: string[];
  recommended_operators: string[];
  iac_guardrail_snippet: string;
  stride_threats: Array<{
    category: string;
    title: string;
    severity: string;
    mitigated: boolean;
    mitigation: string;
    owasp_ref: string;
  }>;
  privacy_by_design_principles: Array<{
    principle: string;
    status: 'ok' | 'gap';
    guidance: string;
  }>;
}

export interface ArchitecturePosture {
  database_engine: string;
  readiness_score_pct: number;
  index_counts: Record<string, number>;
  row_counts: Record<string, number>;
  security_controls: Array<{ name: string; status: 'ok' | 'warn'; detail: string }>;
  scaling_tiers: Array<{ tier: string; target_eps: string; stack: string; status: string }>;
}

export interface ReportCatalogItem {
  key: string;
  group: string;
  title: string;
  formats: string[];
}

export interface AcademyCourse {
  course_code: string;
  title: string;
  category: string;
  summary: string;
  difficulty: string;
  duration_minutes: number;
  lessons_count: number;
  quiz_count: number;
  progress_pct: number;
  status: string;
  certificate_code: string | null;
}
