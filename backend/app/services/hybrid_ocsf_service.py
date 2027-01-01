"""Hybrid OCSF Data Plane Service (v2027.53).

Combines:
- Hot Centralized Ingestion (real-time SQL/SIEM detection on `ocsf_security_events`)
- Federated Zero-Copy Query Tier (S3/Parquet, ADLS, BigQuery, Snowflake, Apache Iceberg)
  with OCSF v1.3 aligned pushdown SQL query generation and honest connector status.
- Automatic Event Routing Policy (Hot Real-Time vs Federated Cold/Hunting)
- Transparent Cost & Storage Simulator comparing Centralized vs Federated vs Hybrid.
"""

import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.time_utils import utc_now_naive
from app.models.csma import OCSFSecurityEvent
from app.models.platform_pillars import IngestionRecord

# In-memory registry of federated zero-copy origins (extensible via POST /hybrid-ocsf/sources)
FEDERATED_SOURCES: List[Dict[str, Any]] = [
    {
        "source_id": "FED-AWS-S3-CLOUDTRAIL",
        "name": "AWS S3 Data Lake (CloudTrail Parquet)",
        "vendor": "AWS S3 + Athena",
        "engine": "athena_trino",
        "location": "s3://panthera-security-lake/ocsf/v1_3/api_activity/",
        "ocsf_class": "API Activity (6003)",
        "daily_gb": 420.0,
        "retention_days": 365,
        "mode": "federated_zero_copy",
        "avg_query_latency_ms": 1850,
        "air_gapped": False,
        "status": "blueprint_ready",
    },
    {
        "source_id": "FED-AZ-ADLS-FLOWLOGS",
        "name": "Azure ADLS Gen2 (NSG Flow Logs)",
        "vendor": "Azure ADLS + Sentinel Lake",
        "engine": "kql_adx",
        "location": "abfss://sec-lake@panthera.dfs.core.windows.net/ocsf/network/",
        "ocsf_class": "Network Activity (4001)",
        "daily_gb": 680.0,
        "retention_days": 180,
        "mode": "federated_zero_copy",
        "avg_query_latency_ms": 2100,
        "air_gapped": False,
        "status": "blueprint_ready",
    },
    {
        "source_id": "FED-GCP-BQ-DNS",
        "name": "GCP BigQuery (Cloud DNS & Audit)",
        "vendor": "Google BigQuery",
        "engine": "bigquery_sql",
        "location": "bq://panthera-sec-prod.ocsf_lake.dns_activity",
        "ocsf_class": "DNS Activity (4003)",
        "daily_gb": 310.0,
        "retention_days": 365,
        "mode": "federated_zero_copy",
        "avg_query_latency_ms": 1420,
        "air_gapped": False,
        "status": "blueprint_ready",
    },
    {
        "source_id": "FED-SNOWFLAKE-SAAS",
        "name": "Snowflake Security Lake (Okta, M365, GitHub)",
        "vendor": "Snowflake SQL",
        "engine": "snowflake_sql",
        "location": "sf://PANTHERA_SEC.OCSF_V13.AUTHENTICATION",
        "ocsf_class": "Authentication (3002)",
        "daily_gb": 145.0,
        "retention_days": 365,
        "mode": "federated_zero_copy",
        "avg_query_latency_ms": 1650,
        "air_gapped": False,
        "status": "blueprint_ready",
    },
    {
        "source_id": "FED-ONPREM-ICEBERG",
        "name": "On-Prem Apache Iceberg (Zeek / OT Flows)",
        "vendor": "Trino / DuckDB + MinIO",
        "engine": "iceberg_sql",
        "location": "iceberg://minio-local/warehouse/ocsf/ot_network",
        "ocsf_class": "Network Activity (4001)",
        "daily_gb": 540.0,
        "retention_days": 90,
        "mode": "federated_zero_copy",
        "avg_query_latency_ms": 980,
        "air_gapped": True,
        "status": "blueprint_ready",
    },
]

HYBRID_ROUTING_POLICY: List[Dict[str, Any]] = [
    {
        "rule_id": "RT-HOT-01",
        "condition": "Severidade Critical / High, CISA KEV ou Security Finding",
        "tier": "hot_centralized",
        "ocsf_classes": ["Security Finding (2001)", "Detection Finding (2004)"],
        "sla": "< 2s (tempo real)",
        "rationale": "Exige correlação imediata SOAR, War-Room e disparo para donos.",
    },
    {
        "rule_id": "RT-HOT-02",
        "condition": "Identidade / ITDR, Privilege Escalation & Auditoria 4-Olhos",
        "tier": "hot_centralized",
        "ocsf_classes": ["Authentication (3002)", "Account Change (3001)"],
        "sla": "< 5s (tempo real)",
        "rationale": "Principal vetor de ataque (roubo de credenciais / Kerberoasting).",
    },
    {
        "rule_id": "RT-FED-01",
        "condition": "Network Flow, VPC/NSG Logs & DNS de alto volume (Low/Info)",
        "tier": "federated_zero_copy",
        "ocsf_classes": ["Network Activity (4001)", "DNS Activity (4003)"],
        "sla": "1–5s (sob demanda)",
        "rationale": "Permanece em S3/ADLS/Iceberg; evita 70–85% do custo de ingestão SIEM.",
    },
    {
        "rule_id": "RT-FED-02",
        "condition": "CloudTrail / Audit Logs históricos (>30d) & Threat Hunting",
        "tier": "federated_zero_copy",
        "ocsf_classes": ["API Activity (6003)", "Process Activity (1007)"],
        "sla": "1–10s (agendado / hunting)",
        "rationale": "Consulta pushdown OCSF sob demanda para forense e compliance.",
    },
]

ARCHITECTURE_MATRIX: List[Dict[str, str]] = [
    {
        "aspect": "Localização dos dados",
        "centralized": "Copiados e indexados dentro do SIEM.",
        "federated": "Permanecem na origem (S3, Data Lake, SaaS).",
        "hybrid": "Dados críticos ingeridos (Hot SQL/Timescale); volume massivo federado na origem.",
    },
    {
        "aspect": "Driver de custo",
        "centralized": "Volume de dados ingeridos e armazenados.",
        "federated": "Processamento e leitura no momento da consulta.",
        "hybrid": "Equilíbrio: ~15% Hot tempo real + ~85% federado sob demanda (economia típica 60–75%).",
    },
    {
        "aspect": "Velocidade de detecção",
        "centralized": "Tempo real (<2s).",
        "federated": "Sob demanda ou agendada (maior latência).",
        "hybrid": "Tempo real para alertas críticos/ITDR; federada para hunting, forense e contexto.",
    },
    {
        "aspect": "Padronização",
        "centralized": "Esquemas proprietários (CIM, UDM, ASIM).",
        "federated": "Esquema aberto e agnóstico (OCSF v1.3).",
        "hybrid": "Pipelines de ingestão e queries pushdown 100% alinhados ao OCSF v1.3.",
    },
]


def classify_event_route(ocsf_class: str, severity: str, is_kev: bool = False) -> Dict[str, Any]:
    """Deterministically decide Hot Centralized vs Federated Zero-Copy tier."""
    sev = (severity or "Low").strip().lower()
    cls_l = (ocsf_class or "").lower()
    if is_kev or sev in ("critical", "high"):
        return {"tier": "hot_centralized", "rule_id": "RT-HOT-01", "reason": "Alerta crítico/alto ou KEV exige correlação imediata em tempo real."}
    if any(k in cls_l for k in ("auth", "identity", "account", "3001", "3002", "2001", "2004", "finding")):
        return {"tier": "hot_centralized", "rule_id": "RT-HOT-02", "reason": "Telemetria de identidade/ITDR e findings permanecem no Hot Tier."}
    if any(k in cls_l for k in ("dns", "network", "flow", "4001", "4003")):
        return {"tier": "federated_zero_copy", "rule_id": "RT-FED-01", "reason": "Alto volume de rede/DNS permanece na origem (S3/ADLS/Iceberg) sem duplicação."}
    return {"tier": "federated_zero_copy", "rule_id": "RT-FED-02", "reason": "Logs informacionais/históricos ficam federados para hunting e auditoria sob demanda."}


def simulate_hybrid_cost(daily_gb: float = 2095.0, hot_pct: float = 15.0) -> Dict[str, Any]:
    """Illustrative FinOps benchmark comparing Centralized vs Federated vs Hybrid (USD/month)."""
    daily_gb = max(10.0, float(daily_gb))
    hot_pct = max(5.0, min(100.0, float(hot_pct)))
    monthly_gb = daily_gb * 30.0
    hot_gb = monthly_gb * (hot_pct / 100.0)
    fed_gb = monthly_gb - hot_gb

    # Illustrative industry unit assumptions (clearly labeled as benchmark estimates)
    siem_ingest_per_gb = 2.50     # Typical enterprise SIEM ingest + 90d index
    lake_storage_per_gb = 0.023   # Object storage (S3/ADLS/GCS)
    federated_scan_per_gb = 0.05  # On-demand Athena/BigQuery/Trino scan (~12% scanned monthly for hunting)
    scanned_ratio = 0.12

    centralized_usd = round(monthly_gb * siem_ingest_per_gb, 2)
    federated_usd = round((monthly_gb * lake_storage_per_gb) + (monthly_gb * scanned_ratio * federated_scan_per_gb), 2)
    hybrid_usd = round(
        (hot_gb * siem_ingest_per_gb)
        + (fed_gb * lake_storage_per_gb)
        + (fed_gb * scanned_ratio * federated_scan_per_gb),
        2,
    )
    savings_usd = round(max(0.0, centralized_usd - hybrid_usd), 2)
    savings_pct = round((savings_usd / max(1.0, centralized_usd)) * 100, 1)

    return {
        "benchmark_disclaimer": "Estimativa ilustrativa (preços de referência públicos; ajuste conforme contrato cloud/SIEM).",
        "daily_gb": round(daily_gb, 1),
        "monthly_tb": round(monthly_gb / 1024.0, 2),
        "hot_pct": round(hot_pct, 1),
        "hot_gb_month": round(hot_gb, 1),
        "federated_gb_month": round(fed_gb, 1),
        "centralized_monthly_usd": centralized_usd,
        "federated_monthly_usd": federated_usd,
        "hybrid_monthly_usd": hybrid_usd,
        "savings_vs_centralized_usd": savings_usd,
        "savings_vs_centralized_pct": savings_pct,
        "unit_assumptions": {
            "siem_ingest_usd_per_gb": siem_ingest_per_gb,
            "lake_storage_usd_per_gb": lake_storage_per_gb,
            "scan_usd_per_gb_at_12pct_monthly": federated_scan_per_gb,
        },
    }


def _build_pushdown_query(src: Dict[str, Any], q: str, ocsf_class: str, severity_min: int) -> str:
    safe_q = (q or "").replace("'", "").replace(";", "").strip()[:60]
    safe_cls = (ocsf_class or "").replace("'", "").replace(";", "").strip()[:40]
    like_clause = f" AND (LOWER(message) LIKE '%{safe_q.lower()}%' OR LOWER(actor_user) LIKE '%{safe_q.lower()}%')" if safe_q else ""
    cls_clause = f" AND class_name = '{safe_cls}'" if safe_cls else ""
    if src["engine"] == "kql_adx":
        k_q = f" | where message contains '{safe_q}'" if safe_q else ""
        return f"OCSFNetworkActivity | where severity_id >= {severity_min}{k_q} | take 50"
    table = src["location"].split("/")[-1] or "ocsf_events"
    return (
        f"SELECT time, class_name, severity_id, actor_user, src_endpoint_ip, message\n"
        f"FROM {src['engine']}.{table}\n"
        f"WHERE severity_id >= {severity_min}{cls_clause}{like_clause}\n"
        f"ORDER BY time DESC LIMIT 50;"
    )


def get_hybrid_overview(db: Session) -> Dict[str, Any]:
    hot_events = db.query(OCSFSecurityEvent).count()
    hot_batches = db.query(IngestionRecord).count()
    total_fed_daily_gb = sum(s["daily_gb"] for s in FEDERATED_SOURCES)
    return {
        "architecture_mode": "hybrid_ocsf_v1_3",
        "hot_tier": {
            "engine": "SQL / Timescale-Ready (ocsf_security_events)",
            "events_indexed": hot_events,
            "ingestion_batches": hot_batches,
            "detection_sla": "< 2s tempo real",
            "status": "live_db",
        },
        "federated_tier": {
            "sources_count": len(FEDERATED_SOURCES),
            "daily_gb_in_origin": round(total_fed_daily_gb, 1),
            "air_gapped_sources": sum(1 for s in FEDERATED_SOURCES if s["air_gapped"]),
            "detection_sla": "1–10s sob demanda (pushdown SQL/KQL)",
            "status": "pushdown_blueprint_ready",
        },
        "matrix": ARCHITECTURE_MATRIX,
        "routing_policy": HYBRID_ROUTING_POLICY,
        "federated_sources": FEDERATED_SOURCES,
        "cost_simulation": simulate_hybrid_cost(daily_gb=total_fed_daily_gb, hot_pct=15.0),
        "generated_at": utc_now_naive().isoformat() + "Z",
    }


def run_hybrid_ocsf_query(
    db: Session,
    q: str = "",
    ocsf_class: str = "",
    severity_min: int = 1,
    mode: str = "hybrid",
) -> Dict[str, Any]:
    hot_results: List[Dict[str, Any]] = []
    federated_plans: List[Dict[str, Any]] = []

    if mode in ("hybrid", "hot_only"):
        rows = db.query(OCSFSecurityEvent).order_by(OCSFSecurityEvent.id.desc()).limit(50).all()
        ql = (q or "").lower().strip()
        for r in rows:
            sev = int(getattr(r, "severity_id", 1) or 1)
            if sev < severity_min:
                continue
            blob = f"{getattr(r, 'class_name', '')} {getattr(r, 'actor_principal', '')} {getattr(r, 'normalized_json', '')}".lower()
            if ql and ql not in blob:
                continue
            hot_results.append({
                "tier": "hot_centralized",
                "execution": "live_sql",
                "event_uid": getattr(r, "event_uid", f"OCSF-{r.id}"),
                "class_name": getattr(r, "class_name", "OCSF Event"),
                "severity_id": sev,
                "actor": getattr(r, "actor_principal", "system"),
                "source_vendor": getattr(r, "source_vendor", "Panthera Mesh"),
                "preview": str(getattr(r, "normalized_json", ""))[:180],
            })

    if mode in ("hybrid", "federated_only"):
        for src in FEDERATED_SOURCES:
            if ocsf_class and ocsf_class.lower() not in src["ocsf_class"].lower():
                continue
            federated_plans.append({
                "source_id": src["source_id"],
                "name": src["name"],
                "vendor": src["vendor"],
                "engine": src["engine"],
                "ocsf_class": src["ocsf_class"],
                "daily_gb": src["daily_gb"],
                "execution_mode": "pushdown_plan_demo_no_external_creds",
                "estimated_latency_ms": src["avg_query_latency_ms"],
                "air_gapped": src["air_gapped"],
                "pushdown_query": _build_pushdown_query(src, q, ocsf_class, severity_min),
            })

    return {
        "mode": mode,
        "query": q,
        "ocsf_class": ocsf_class or "all",
        "severity_min": severity_min,
        "hot_matches_count": len(hot_results),
        "hot_results": hot_results[:20],
        "federated_sources_queried": len(federated_plans),
        "federated_plans": federated_plans,
        "executed_at": utc_now_naive().isoformat() + "Z",
    }


def register_federated_source(payload: Dict[str, Any]) -> Dict[str, Any]:
    src = {
        "source_id": payload["source_id"].upper(),
        "name": payload["name"],
        "vendor": payload.get("vendor", "Custom Data Lake"),
        "engine": payload.get("engine", "athena_trino"),
        "location": payload["location"],
        "ocsf_class": payload.get("ocsf_class", "API Activity (6003)"),
        "daily_gb": float(payload.get("daily_gb", 100.0)),
        "retention_days": int(payload.get("retention_days", 180)),
        "mode": "federated_zero_copy",
        "avg_query_latency_ms": 1500,
        "air_gapped": bool(payload.get("air_gapped", False)),
        "status": "blueprint_ready",
    }
    FEDERATED_SOURCES.append(src)
    return src
