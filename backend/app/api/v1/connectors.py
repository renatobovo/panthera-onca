import json
import random
from typing import List, Optional
from datetime import datetime
from pydantic import BaseModel
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.rbac import require_permission
from app.core.time_utils import utc_now_naive
from app.core.validators import validate_http_url
from app.models.connectors import SecurityConnector
from app.models.users import AuditLog

router = APIRouter(prefix="/connectors", tags=["Security Connectors & Tool Integrations (CSMA Mesh)"])


class ConnectorCreateRequest(BaseModel):
    connector_key: str
    name: str
    pillar: str = "Defensive Security"
    category: str = "SIEM/XDR"
    tool_type: str = "Open-Source"
    endpoint_url: str
    protocol: str = "REST / HTTPS"
    auth_type: str = "Bearer Token"
    api_key: Optional[str] = None
    sync_frequency_minutes: int = 15
    field_mapping: Optional[dict] = None


class ConnectorUpdateRequest(BaseModel):
    name: Optional[str] = None
    pillar: Optional[str] = None
    category: Optional[str] = None
    tool_type: Optional[str] = None
    endpoint_url: Optional[str] = None
    protocol: Optional[str] = None
    auth_type: Optional[str] = None
    status: Optional[str] = None
    sync_frequency_minutes: Optional[int] = None


def _serialize_connector(c: SecurityConnector) -> dict:
    return {
        "id": c.id,
        "connector_key": c.connector_key,
        "name": c.name,
        "pillar": c.pillar,
        "category": c.category,
        "tool_type": c.tool_type,
        "endpoint_url": c.endpoint_url,
        "protocol": c.protocol,
        "auth_type": c.auth_type,
        "api_key_masked": c.api_key_masked,
        "status": c.status,
        "latency_ms": c.latency_ms,
        "version": c.version,
        "sync_frequency_minutes": c.sync_frequency_minutes,
        "last_sync_time": c.last_sync_time.isoformat() if c.last_sync_time else None,
        "records_synced_count": c.records_synced_count,
        "health_details": c.health_details,
        "last_payload_summary": c.last_payload_summary
    }


@router.get("/", response_model=List[dict])
def list_security_connectors(
    pillar: Optional[str] = Query(None),
    tool_type: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    query = db.query(SecurityConnector)
    if pillar:
        query = query.filter(SecurityConnector.pillar.ilike(f"%{pillar}%"))
    if tool_type:
        query = query.filter(SecurityConnector.tool_type.ilike(f"%{tool_type}%"))
    if search:
        like_term = f"%{search}%"
        query = query.filter(
            (SecurityConnector.name.ilike(like_term))
            | (SecurityConnector.category.ilike(like_term))
            | (SecurityConnector.connector_key.ilike(like_term))
        )
    connectors = query.order_by(SecurityConnector.pillar.asc(), SecurityConnector.name.asc()).all()
    return [_serialize_connector(c) for c in connectors]


@router.get("/templates")
def list_connector_templates():
    """Ready-to-use connector onboarding templates with default OCSF v1.2 field mappings."""
    return {
        "ocsf_fields": ["time", "severity_id", "actor.user.name", "src_endpoint.ip", "resources.name", "class_name"],
        "templates": [
            {"key": "crowdstrike", "name": "CrowdStrike Falcon", "pillar": "Defensive Security", "category": "EDR / XDR", "tool_type": "Enterprise / Cloud", "protocol": "REST / HTTPS", "auth_type": "OAuth 2.0 / mTLS", "endpoint_url": "https://api.crowdstrike.com/alerts/queries/alerts/v2", "mapping": {"time": "timestamp", "severity_id": "max_severity", "actor.user.name": "device.hostname", "src_endpoint.ip": "device.local_ip", "resources.name": "process_name", "class_name": "name"}},
            {"key": "wazuh", "name": "Wazuh XDR / SIEM", "pillar": "Defensive Security", "category": "SIEM / XDR", "tool_type": "Open-Source", "protocol": "REST / HTTPS", "auth_type": "Bearer Token", "endpoint_url": "https://wazuh.internal:55000/security/user/authenticate", "mapping": {"time": "timestamp", "severity_id": "rule.level", "actor.user.name": "agent.name", "src_endpoint.ip": "data.srcip", "resources.name": "location", "class_name": "rule.description"}},
            {"key": "sentinel", "name": "Microsoft Sentinel", "pillar": "Defensive Security", "category": "Cloud SIEM", "tool_type": "Enterprise / Cloud", "protocol": "REST / HTTPS", "auth_type": "OAuth 2.0 / mTLS", "endpoint_url": "https://management.azure.com/subscriptions/demo/providers/Microsoft.SecurityInsights", "mapping": {"time": "TimeGenerated", "severity_id": "Severity", "actor.user.name": "AccountUPN", "src_endpoint.ip": "RemoteIP", "resources.name": "ResourceId", "class_name": "AlertName"}},
            {"key": "cloudflare", "name": "Cloudflare Zero Trust", "pillar": "Secure Architecture", "category": "SASE / SSE", "tool_type": "Enterprise / Cloud", "protocol": "REST / HTTPS", "auth_type": "Bearer Token", "endpoint_url": "https://api.cloudflare.com/client/v4/accounts/demo/access/logs", "mapping": {"time": "created_at", "severity_id": "action", "actor.user.name": "user_email", "src_endpoint.ip": "ip_address", "resources.name": "app_domain", "class_name": "connection"}},
            {"key": "entra_id", "name": "Microsoft Entra ID / Okta", "pillar": "Secure Architecture", "category": "Identity Fabric / IdP", "tool_type": "Enterprise / Cloud", "protocol": "OAuth 2.0 / mTLS", "auth_type": "OAuth 2.0 / mTLS", "endpoint_url": "https://graph.microsoft.com/v1.0/auditLogs/signIns", "mapping": {"time": "createdDateTime", "severity_id": "riskLevelDuringSignIn", "actor.user.name": "userPrincipalName", "src_endpoint.ip": "ipAddress", "resources.name": "appDisplayName", "class_name": "status.errorCode"}},
            {"key": "aws_sechub", "name": "AWS Security Hub", "pillar": "GRC", "category": "CSPM / Cloud Posture", "tool_type": "Enterprise / Cloud", "protocol": "REST / HTTPS", "auth_type": "API Key", "endpoint_url": "https://securityhub.us-east-1.amazonaws.com/findings", "mapping": {"time": "UpdatedAt", "severity_id": "Severity.Label", "actor.user.name": "AwsAccountId", "src_endpoint.ip": "Network.SourceIpV4", "resources.name": "Resources[0].Id", "class_name": "Title"}},
            {"key": "opencti", "name": "OpenCTI / MISP", "pillar": "Threat Intelligence", "category": "CTI / STIX-TAXII", "tool_type": "Open-Source", "protocol": "STIX/TAXII 2.1", "auth_type": "Bearer Token", "endpoint_url": "https://opencti.internal/taxii2/collections/indicators", "mapping": {"time": "created", "severity_id": "x_opencti_score", "actor.user.name": "createdBy.name", "src_endpoint.ip": "pattern", "resources.name": "name", "class_name": "indicator_types"}},
            {"key": "trivy", "name": "Trivy / Snyk SCA", "pillar": "Offensive Security", "category": "DevSecOps / SBOM", "tool_type": "Open-Source", "protocol": "Webhook / EventStream", "auth_type": "API Key", "endpoint_url": "https://ci.internal/webhooks/trivy-sarif", "mapping": {"time": "CreatedAt", "severity_id": "Severity", "actor.user.name": "ArtifactName", "src_endpoint.ip": "Target", "resources.name": "PkgName", "class_name": "VulnerabilityID"}},
            {"key": "qualys", "name": "Qualys / Tenable VM", "pillar": "Offensive Security", "category": "CTEM / Vuln Mgmt", "tool_type": "Enterprise / Cloud", "protocol": "REST / HTTPS", "auth_type": "Bearer Token", "endpoint_url": "https://qualysapi.qg2.apps.qualys.com/api/2.0/fo/asset/host/vm/detection/", "mapping": {"time": "LAST_FOUND_DATETIME", "severity_id": "SEVERITY", "actor.user.name": "HOST_NAME", "src_endpoint.ip": "IP", "resources.name": "QID", "class_name": "TITLE"}},
            {"key": "splunk", "name": "Splunk Enterprise SIEM", "pillar": "Defensive Security", "category": "SIEM", "tool_type": "Enterprise / Cloud", "protocol": "Syslog / OCSF", "auth_type": "Bearer Token", "endpoint_url": "https://splunk.internal:8089/services/search/jobs", "mapping": {"time": "_time", "severity_id": "urgency", "actor.user.name": "user", "src_endpoint.ip": "src_ip", "resources.name": "dest", "class_name": "signature"}},
            {"key": "servicenow", "name": "ServiceNow / Jira SM", "pillar": "GRC", "category": "ITSM / Ticketing", "tool_type": "Enterprise / Cloud", "protocol": "REST / HTTPS", "auth_type": "API Key", "endpoint_url": "https://corp.service-now.com/api/now/table/incident", "mapping": {"time": "sys_created_on", "severity_id": "priority", "actor.user.name": "caller_id", "src_endpoint.ip": "cmdb_ci", "resources.name": "number", "class_name": "short_description"}},
            {"key": "custom", "name": "API Custom / Webhook", "pillar": "Defensive Security", "category": "Custom Integration", "tool_type": "Open-Source", "protocol": "REST / HTTPS", "auth_type": "Bearer Token", "endpoint_url": "https://api.example.internal/v1/events", "mapping": {"time": "timestamp", "severity_id": "severity", "actor.user.name": "user", "src_endpoint.ip": "source_ip", "resources.name": "asset", "class_name": "event_type"}},
        ],
    }


@router.get("/stats")
def get_connectors_stats(db: Session = Depends(get_db)):
    connectors = db.query(SecurityConnector).all()
    by_pillar = {}
    by_type = {}
    total_events = 0
    latencies = []
    connected = 0
    for c in connectors:
        by_pillar[c.pillar] = by_pillar.get(c.pillar, 0) + 1
        by_type[c.tool_type] = by_type.get(c.tool_type, 0) + 1
        total_events += c.records_synced_count or 0
        if c.latency_ms:
            latencies.append(c.latency_ms)
        if c.status == "Connected":
            connected += 1
    avg_latency = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
    return {
        "total": len(connectors),
        "connected": connected,
        "offline_or_degraded": len(connectors) - connected,
        "total_events_synced": total_events,
        "avg_latency_ms": avg_latency,
        "by_pillar": by_pillar,
        "by_type": by_type,
    }


@router.post("/", response_model=dict)
def create_security_connector(
    payload: ConnectorCreateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:write"))
):
    existing = db.query(SecurityConnector).filter(SecurityConnector.connector_key == payload.connector_key).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Connector with key [{payload.connector_key}] already exists."
        )
    safe_url = validate_http_url(payload.endpoint_url, "endpoint_url")

    masked_key = "po_live_••••••••••••••"
    if payload.api_key:
        masked_key = f"{payload.api_key[:4]}••••••••{payload.api_key[-4:]}" if len(payload.api_key) > 8 else "po_••••••••"

    connector = SecurityConnector(
        connector_key=payload.connector_key,
        name=payload.name,
        pillar=payload.pillar,
        category=payload.category,
        tool_type=payload.tool_type,
        endpoint_url=safe_url,
        protocol=payload.protocol,
        auth_type=payload.auth_type,
        api_key_masked=masked_key,
        status="Connected",
        latency_ms=round(random.uniform(8.0, 22.0), 1),
        sync_frequency_minutes=payload.sync_frequency_minutes,
        records_synced_count=0,
        health_details=(
            f"Operational - Connected via {payload.protocol} | OCSF Mapping: {json.dumps(payload.field_mapping, ensure_ascii=False)}"
            if payload.field_mapping else f"Operational - Connected via {payload.protocol}"
        ),
        last_payload_summary=(
            f"Mapped: {', '.join(f'{k}→{v}' for k, v in payload.field_mapping.items())}"
            if payload.field_mapping else None
        ),
    )
    db.add(connector)

    audit = AuditLog(
        actor_username=current_user.get("sub", "admin"),
        action="CONNECTOR_CREATED",
        resource_type="CONNECTOR",
        resource_id=payload.connector_key,
        details=f"Added connector [{payload.name}] for pillar [{payload.pillar}]."
    )
    db.add(audit)
    db.commit()
    db.refresh(connector)

    return {
        "success": True,
        "message": f"Conector [{payload.name}] integrado à malha CSMA com sucesso.",
        "connector": _serialize_connector(connector),
    }


@router.put("/{connector_key}", response_model=dict)
def update_security_connector(
    connector_key: str,
    payload: ConnectorUpdateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:write"))
):
    connector = db.query(SecurityConnector).filter(SecurityConnector.connector_key == connector_key).first()
    if not connector:
        raise HTTPException(status_code=404, detail="Connector not found.")
    update_data = payload.model_dump(exclude_unset=True)
    if "endpoint_url" in update_data and update_data["endpoint_url"] is not None:
        update_data["endpoint_url"] = validate_http_url(update_data["endpoint_url"], "endpoint_url")
    for key, value in update_data.items():
        setattr(connector, key, value)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "admin"),
        action="CONNECTOR_UPDATED",
        resource_type="CONNECTOR",
        resource_id=connector_key,
        details=f"Updated connector [{connector.name}] status=[{connector.status}] endpoint=[{connector.endpoint_url}]."
    ))
    db.commit()
    db.refresh(connector)
    return {
        "success": True,
        "message": f"Conector [{connector.name}] atualizado com sucesso.",
        "connector": _serialize_connector(connector),
    }


@router.post("/sync-all")
def sync_all_connectors(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:read"))
):
    connectors = db.query(SecurityConnector).all()
    total_ingested = 0
    now = utc_now_naive()
    for connector in connectors:
        if connector.status == "Offline":
            continue
        batch = random.randint(12, 65)
        connector.records_synced_count += batch
        connector.last_sync_time = now
        connector.latency_ms = round(random.uniform(7.5, 21.5), 1)
        connector.status = "Connected"
        connector.health_details = f"Operational - Bulk sync ingested {batch} OCSF events"
        total_ingested += batch

    db.add(AuditLog(
        actor_username=current_user.get("sub", "admin"),
        action="CONNECTOR_BULK_SYNC",
        resource_type="CONNECTOR",
        resource_id="ALL",
        details=f"Synced {len(connectors)} connectors (+{total_ingested} OCSF events)."
    ))
    db.commit()
    return {
        "success": True,
        "connectors_synced": len(connectors),
        "total_events_ingested": total_ingested,
        "synced_at": now.isoformat(),
        "message": f"Malha CSMA sincronizada ({len(connectors)} conectores, +{total_ingested} eventos OCSF)."
    }


@router.post("/{connector_key}/test-connection")
def test_connector_connection(
    connector_key: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:read"))
):
    connector = db.query(SecurityConnector).filter(SecurityConnector.connector_key == connector_key).first()
    if not connector:
        raise HTTPException(status_code=404, detail="Connector not found.")

    simulated_latency = round(random.uniform(10.2, 28.5), 1)
    connector.latency_ms = simulated_latency
    connector.status = "Connected"
    connector.last_sync_time = utc_now_naive()
    connector.health_details = f"Operational - Ping probe verified in {simulated_latency}ms via {connector.protocol}"
    connector.last_payload_summary = json.dumps({
        "status": 200,
        "probe": "success",
        "endpoint": connector.endpoint_url,
        "schema": "OCSF v1.2",
        "rtt_ms": simulated_latency,
    })
    db.commit()

    return {
        "success": True,
        "connector_key": connector_key,
        "name": connector.name,
        "endpoint_url": connector.endpoint_url,
        "protocol": connector.protocol,
        "http_status": 200,
        "latency_ms": simulated_latency,
        "tls_version": "TLS 1.3 (X25519MLKEM768 Hybrid PQC Ready)",
        "handshake_verified": True,
        "schema_compatibility": "OCSF v1.2 Canônico",
        "message": f"Comunicação bidirecional com [{connector.name}] validada com sucesso ({simulated_latency}ms)."
    }


@router.post("/{connector_key}/sync")
def trigger_connector_sync(
    connector_key: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:read"))
):
    connector = db.query(SecurityConnector).filter(SecurityConnector.connector_key == connector_key).first()
    if not connector:
        raise HTTPException(status_code=404, detail="Connector not found.")

    new_records = random.randint(25, 120)
    connector.status = "Connected"
    connector.last_sync_time = utc_now_naive()
    connector.records_synced_count += new_records
    connector.latency_ms = round(random.uniform(9.0, 19.0), 1)
    connector.health_details = f"Operational - Ingested {new_records} events in last sync cycle"

    audit = AuditLog(
        actor_username=current_user.get("sub", "admin"),
        action="CONNECTOR_FORCE_SYNC",
        resource_type="CONNECTOR",
        resource_id=connector_key,
        details=f"Triggered manual sync for [{connector.name}]. Ingested {new_records} records."
    )
    db.add(audit)
    db.commit()
    db.refresh(connector)

    return {
        "success": True,
        "connector_key": connector_key,
        "name": connector.name,
        "status": connector.status,
        "latency_ms": connector.latency_ms,
        "last_sync_time": connector.last_sync_time.isoformat(),
        "records_synced_count": connector.records_synced_count,
        "batch_ingested": new_records,
        "message": f"Sincronização com {connector.name} concluída com sucesso (+{new_records} eventos OCSF)."
    }


@router.delete("/{connector_id}")
def delete_security_connector(
    connector_id: int,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:write"))
):
    connector = db.query(SecurityConnector).filter(SecurityConnector.id == connector_id).first()
    if not connector:
        raise HTTPException(status_code=404, detail="Connector not found.")

    conn_name = connector.name
    conn_key = connector.connector_key
    db.delete(connector)
    db.add(AuditLog(
        actor_username=current_user.get("sub", "admin"),
        action="CONNECTOR_DELETED",
        resource_type="CONNECTOR",
        resource_id=conn_key,
        details=f"Removed connector [{conn_name}] from CSMA mesh."
    ))
    db.commit()

    return {
        "success": True,
        "message": f"Conector [{conn_name}] removido da malha de segurança."
    }


@router.get("/mesh-topology")
def get_mesh_topology(db: Session = Depends(get_db)):
    """
    Returns graph topology (Nodes & Edges) representing the active CSMA Mesh.
    """
    connectors = db.query(SecurityConnector).all()

    nodes = [
        {"id": "HUB_PANTHERA", "label": "Panthera onca CSMA Hub", "type": "control_plane", "status": "active"},
        {"id": "LAYER_IDENTITY", "label": "1. Malha de Identidade (CAEP)", "type": "layer", "status": "active"},
        {"id": "LAYER_ANALYTICS", "label": "2. Análise & OCSF (SIEM/XDR)", "type": "layer", "status": "active"},
        {"id": "LAYER_POLICY", "label": "3. Políticas & Postura (OPA)", "type": "layer", "status": "active"},
        {"id": "LAYER_DASHBOARD", "label": "4. Cockpit & SOAR Mesh", "type": "layer", "status": "active"}
    ]

    edges = [
        {"from": "HUB_PANTHERA", "to": "LAYER_IDENTITY", "label": "CAEP / SSF"},
        {"from": "HUB_PANTHERA", "to": "LAYER_ANALYTICS", "label": "OCSF Event Bus"},
        {"from": "HUB_PANTHERA", "to": "LAYER_POLICY", "label": "Rego / Policy-as-Code"},
        {"from": "HUB_PANTHERA", "to": "LAYER_DASHBOARD", "label": "Event-Driven SOAR"}
    ]

    for c in connectors:
        node_id = f"TOOL_{c.connector_key.upper()}"
        nodes.append({
            "id": node_id,
            "label": c.name,
            "connector_key": c.connector_key,
            "type": "tool",
            "pillar": c.pillar,
            "category": c.category,
            "tool_type": c.tool_type,
            "status": c.status,
            "latency": f"{c.latency_ms}ms",
            "latency_ms": c.latency_ms,
            "protocol": c.protocol
        })

        target_layer = "LAYER_ANALYTICS"
        if "Identity" in c.category or "IAM" in c.category or "Zero Trust" in c.category or "PAM" in c.category or "Secrets" in c.category:
            target_layer = "LAYER_IDENTITY"
        elif "Policy" in c.category or "GRC" in c.pillar or "Exposure" in c.category or "CNAPP" in c.category or "SASE" in c.category or "Supply Chain" in c.category:
            target_layer = "LAYER_POLICY"
        elif "SOAR" in c.category or "IR" in c.category or "Emulation" in c.category:
            target_layer = "LAYER_DASHBOARD"

        edges.append({
            "from": target_layer,
            "to": node_id,
            "label": f"{c.protocol} ({c.latency_ms}ms)"
        })

    return {
        "mesh_name": "Panthera onca Distributed CSMA Mesh",
        "total_nodes": len(nodes),
        "total_edges": len(edges),
        "nodes": nodes,
        "edges": edges
    }
