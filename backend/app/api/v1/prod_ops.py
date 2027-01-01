"""Production Operations API: Encrypted Credential Vault, Real HTTP Adapters & Go-Live Readiness (v2027.57)."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.services.live_integration_engine import (
    build_prod_readiness_report,
    create_credential,
    execute_live_connector_probe,
    execute_live_feed_pull,
    execute_live_itsm_sync,
    execute_live_webhook_dispatch,
    list_credentials,
    list_deliveries,
    revoke_credential,
    rotate_credential,
)

router = APIRouter(prefix="/prod-ops", tags=["Production Operations, Credential Vault & Live Adapters"])


class CredentialCreateRequest(BaseModel):
    credential_key: str = Field(..., min_length=2, max_length=80, pattern="^[a-zA-Z0-9._-]+$")
    label: str = Field(..., min_length=2, max_length=140)
    provider_key: str = Field(..., min_length=2, max_length=60)
    bound_target_type: str = Field(default="connector", pattern="^(connector|itsm|dispatch|feed|ai_provider)$")
    bound_connector_key: Optional[str] = Field(default=None, max_length=80)
    auth_scheme: str = Field(default="bearer", pattern="^(bearer|api_key|basic|oauth2_client_credentials|webhook_hmac)$")
    secret: str = Field(..., min_length=4, max_length=2000)
    username_or_client_id: Optional[str] = Field(default=None, max_length=200)
    header_name: Optional[str] = Field(default=None, max_length=60)
    token_url: Optional[str] = Field(default=None, max_length=300)
    scopes: Optional[str] = Field(default=None, max_length=200)
    rotation_days: int = Field(default=90, ge=7, le=365)


class CredentialRotateRequest(BaseModel):
    new_secret: str = Field(..., min_length=4, max_length=2000)
    username_or_client_id: Optional[str] = Field(default=None, max_length=200)


class LiveConnectorProbeRequest(BaseModel):
    connector_key: str = Field(..., min_length=1, max_length=80)
    credential_key: Optional[str] = Field(default=None, max_length=80)
    allow_private_network: bool = False
    timeout_s: float = Field(default=4.0, ge=0.5, le=15.0)


class LiveWebhookRequest(BaseModel):
    provider_format: str = Field(default="hmac_webhook", pattern="^(slack|teams|pagerduty|discord|hmac_webhook)$")
    target_url: str = Field(..., min_length=8, max_length=360)
    title: str = Field(..., min_length=2, max_length=160)
    message: str = Field(..., min_length=2, max_length=1500)
    severity: str = Field(default="High", pattern="^(Critical|High|Medium|Low|Info)$")
    credential_key: Optional[str] = Field(default=None, max_length=80)
    dry_run: bool = True
    allow_private_network: bool = False


class LiveITSMSyncRequest(BaseModel):
    provider: str = Field(default="jira", pattern="^(jira|servicenow|generic_webhook)$")
    instance_url: str = Field(..., min_length=8, max_length=300)
    ticket_key: Optional[str] = Field(default=None, max_length=60)
    project_key: str = Field(default="SEC", max_length=60)
    summary: str = Field(..., min_length=2, max_length=200)
    description: str = Field(default="", max_length=2000)
    priority: str = Field(default="High", max_length=30)
    credential_key: Optional[str] = Field(default=None, max_length=80)
    dry_run: bool = True
    allow_private_network: bool = False


class LiveFeedPullRequest(BaseModel):
    feed_key: str = Field(default="cisa_kev", min_length=2, max_length=40)
    feed_url: str = Field(..., min_length=8, max_length=360)
    credential_key: Optional[str] = Field(default=None, max_length=80)


@router.get("/readiness")
def get_prod_readiness(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return build_prod_readiness_report(db)


@router.get("/credentials")
def api_list_credentials(
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:read")),
):
    return {"credentials": list_credentials(db)}


@router.post("/credentials", status_code=status.HTTP_201_CREATED)
def api_create_credential(
    payload: CredentialCreateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:write")),
):
    try:
        return create_credential(
            db,
            credential_key=payload.credential_key,
            label=payload.label,
            provider_key=payload.provider_key,
            bound_target_type=payload.bound_target_type,
            bound_connector_key=payload.bound_connector_key,
            auth_scheme=payload.auth_scheme,
            secret=payload.secret,
            username_or_client_id=payload.username_or_client_id,
            header_name=payload.header_name,
            token_url=payload.token_url,
            scopes=payload.scopes,
            rotation_days=payload.rotation_days,
            actor_username=current_user.get("sub", "admin"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/credentials/{credential_key}/rotate")
def api_rotate_credential(
    credential_key: str,
    payload: CredentialRotateRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:write")),
):
    try:
        return rotate_credential(
            db,
            credential_key=credential_key,
            new_secret=payload.new_secret,
            username_or_client_id=payload.username_or_client_id,
            actor_username=current_user.get("sub", "admin"),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/credentials/{credential_key}/revoke")
def api_revoke_credential(
    credential_key: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:write")),
):
    try:
        return revoke_credential(db, credential_key=credential_key, actor_username=current_user.get("sub", "admin"))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/probe-connector")
def api_probe_connector(
    payload: LiveConnectorProbeRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:write")),
):
    try:
        return execute_live_connector_probe(
            db,
            connector_key=payload.connector_key,
            credential_key=payload.credential_key or None,
            allow_private_network=payload.allow_private_network,
            timeout_s=payload.timeout_s,
            actor_username=current_user.get("sub", "admin"),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/webhook/send")
def api_send_webhook(
    payload: LiveWebhookRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dispatch:send")),
):
    try:
        return execute_live_webhook_dispatch(
            db,
            provider_format=payload.provider_format,
            target_url=payload.target_url,
            title=payload.title,
            message=payload.message,
            severity=payload.severity,
            credential_key=payload.credential_key or None,
            dry_run=payload.dry_run,
            allow_private_network=payload.allow_private_network,
            actor_username=current_user.get("sub", "admin"),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/itsm/sync-ticket")
def api_sync_itsm_ticket(
    payload: LiveITSMSyncRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("itsm:write")),
):
    try:
        return execute_live_itsm_sync(
            db,
            provider=payload.provider,
            instance_url=payload.instance_url,
            ticket_key=payload.ticket_key or None,
            project_key=payload.project_key,
            summary=payload.summary,
            description=payload.description,
            priority=payload.priority,
            credential_key=payload.credential_key or None,
            dry_run=payload.dry_run,
            allow_private_network=payload.allow_private_network,
            actor_username=current_user.get("sub", "admin"),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/feeds/pull")
def api_pull_feed(
    payload: LiveFeedPullRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("connectors:write")),
):
    return execute_live_feed_pull(
        db,
        feed_key=payload.feed_key,
        feed_url=payload.feed_url,
        credential_key=payload.credential_key or None,
        actor_username=current_user.get("sub", "admin"),
    )


@router.get("/deliveries")
def api_list_deliveries(
    limit: int = Query(30, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("audit:read")),
):
    return {"deliveries": list_deliveries(db, limit=limit)}
