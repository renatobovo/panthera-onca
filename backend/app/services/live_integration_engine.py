"""Production-Grade Integration Engine: Encrypted Credential Vault, Real HTTP Adapters & Go-Live Readiness (v2027.57)."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import shlex
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

import httpx
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.time_utils import utc_iso, utc_now_naive
from app.core.validators import validate_http_url
from app.core.vault import _get_fernet
from app.models.connectors import SecurityConnector
from app.models.governance_ops import ITSMTicket
from app.models.prod_ops import IntegrationCredential, LiveDeliveryLog
from app.models.users import AuditLog

SUPPORTED_AUTH_SCHEMES = {
    "bearer",
    "api_key",
    "basic",
    "oauth2_client_credentials",
    "webhook_hmac",
}


def _encrypt_secret_payload(payload: Dict[str, Any]) -> Tuple[str, str, str]:
    """Encrypt secret dict via Fernet (PBKDF2-120k AES-128-CBC + HMAC-SHA256)."""
    raw_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    fp = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
    primary = str(payload.get("secret") or payload.get("client_secret") or payload.get("password") or "")
    tail = primary[-4:] if len(primary) >= 4 else "****"
    masked = f"••••{tail}"
    encrypted = _get_fernet().encrypt(raw_json.encode("utf-8")).decode("ascii")
    return encrypted, fp, masked


def _decrypt_secret_payload(encrypted_blob: str) -> Dict[str, Any]:
    if not encrypted_blob or encrypted_blob == "REVOKED":
        raise ValueError("Credencial revogada — segredo apagado do cofre.")
    raw = _get_fernet().decrypt(encrypted_blob.encode("ascii")).decode("utf-8")
    return json.loads(raw)


def _serialize_credential(c: IntegrationCredential) -> Dict[str, Any]:
    now = utc_now_naive()
    days_left = (c.expires_at - now).days if c.expires_at else None
    health = c.status
    if c.status == "active" and days_left is not None:
        if days_left < 0:
            health = "expired"
        elif days_left <= 14:
            health = "expiring_soon"
    return {
        "credential_key": c.credential_key,
        "label": c.label,
        "provider_key": c.provider_key,
        "bound_target_type": c.bound_target_type,
        "bound_connector_key": c.bound_connector_key,
        "auth_scheme": c.auth_scheme,
        "header_name": c.header_name,
        "token_url": c.token_url,
        "scopes": c.scopes,
        "secret_fingerprint": c.secret_fingerprint[:16],
        "masked_preview": c.masked_preview,
        "rotation_days": c.rotation_days,
        "days_until_expiry": days_left,
        "expires_at": c.expires_at.isoformat() if c.expires_at else None,
        "rotated_at": c.rotated_at.isoformat() if c.rotated_at else None,
        "last_used_at": c.last_used_at.isoformat() if c.last_used_at else None,
        "last_test_status": c.last_test_status,
        "last_test_message": c.last_test_message,
        "status": c.status,
        "health": health,
        "created_by": c.created_by,
    }


def _record_delivery(
    db: Session,
    *,
    channel_type: str,
    provider_format: str,
    target_url: str,
    credential_key: Optional[str],
    delivery_mode: str,
    success: bool,
    http_status: Optional[int],
    latency_ms: float,
    response_snippet: str,
    actor_username: str,
    hmac_sig_prefix: Optional[str] = None,
) -> LiveDeliveryLog:
    rec = LiveDeliveryLog(
        delivery_id=f"DLV-{uuid.uuid4().hex[:10].upper()}",
        channel_type=channel_type,
        provider_format=provider_format,
        target_url=target_url[:355],
        credential_key=credential_key,
        delivery_mode=delivery_mode,
        success=success,
        http_status=http_status,
        latency_ms=round(latency_ms, 2),
        hmac_signature_prefix=hmac_sig_prefix,
        response_snippet=(response_snippet or "")[:600],
        actor_username=actor_username,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def list_credentials(db: Session) -> List[Dict[str, Any]]:
    rows = db.query(IntegrationCredential).order_by(IntegrationCredential.id.desc()).all()
    return [_serialize_credential(r) for r in rows]


def create_credential(
    db: Session,
    *,
    credential_key: str,
    label: str,
    provider_key: str,
    bound_target_type: str,
    bound_connector_key: Optional[str],
    auth_scheme: str,
    secret: str,
    username_or_client_id: Optional[str],
    header_name: Optional[str],
    token_url: Optional[str],
    scopes: Optional[str],
    rotation_days: int,
    actor_username: str,
) -> Dict[str, Any]:
    if auth_scheme not in SUPPORTED_AUTH_SCHEMES:
        raise ValueError(f"Unsupported auth_scheme: {auth_scheme}")
    if db.query(IntegrationCredential).filter(IntegrationCredential.credential_key == credential_key).first():
        raise ValueError(f"Credential key '{credential_key}' already exists.")
    if token_url:
        validate_http_url(token_url, field_name="token_url", allow_private=True)

    secret_dict: Dict[str, Any] = {"secret": secret}
    if auth_scheme == "basic":
        secret_dict = {"username": username_or_client_id or "", "password": secret}
    elif auth_scheme == "oauth2_client_credentials":
        secret_dict = {"client_id": username_or_client_id or "", "client_secret": secret}

    enc, fp, masked = _encrypt_secret_payload(secret_dict)
    eff_header = (header_name or ("X-API-Key" if auth_scheme == "api_key" else "Authorization")).strip()
    now = utc_now_naive()

    cred = IntegrationCredential(
        credential_key=credential_key,
        label=label,
        provider_key=provider_key,
        bound_target_type=bound_target_type,
        bound_connector_key=bound_connector_key or None,
        auth_scheme=auth_scheme,
        header_name=eff_header,
        token_url=token_url or None,
        scopes=scopes or None,
        encrypted_secret_blob=enc,
        secret_fingerprint=fp,
        masked_preview=masked,
        rotation_days=max(7, min(365, int(rotation_days or 90))),
        expires_at=now + datetime.timedelta(days=max(7, min(365, int(rotation_days or 90)))),
        rotated_at=now,
        status="active",
        created_by=actor_username,
    )
    db.add(cred)

    # Reflect masked binding on connector if matched
    if bound_connector_key:
        conn = db.query(SecurityConnector).filter(SecurityConnector.connector_key == bound_connector_key).first()
        if conn:
            conn.api_key_masked = f"vault:{credential_key} ({masked})"

    db.add(
        AuditLog(
            actor_username=actor_username,
            action="CREDENTIAL_VAULT_CREATED",
            resource_type="INTEGRATION_CREDENTIAL",
            resource_id=credential_key,
            details=f"provider={provider_key} scheme={auth_scheme} fp={fp[:12]} bound={bound_connector_key or '-'}",
        )
    )
    db.commit()
    db.refresh(cred)
    return _serialize_credential(cred)


def rotate_credential(
    db: Session,
    credential_key: str,
    new_secret: str,
    username_or_client_id: Optional[str],
    actor_username: str,
) -> Dict[str, Any]:
    cred = db.query(IntegrationCredential).filter(IntegrationCredential.credential_key == credential_key).first()
    if not cred:
        raise LookupError(f"Credential '{credential_key}' not found.")
    if cred.status == "revoked":
        raise ValueError("Cannot rotate a revoked credential; create a new credential key.")

    old_data: Dict[str, Any] = {}
    try:
        old_data = _decrypt_secret_payload(cred.encrypted_secret_blob)
    except Exception:
        pass

    if cred.auth_scheme == "basic":
        payload = {"username": username_or_client_id or old_data.get("username", ""), "password": new_secret}
    elif cred.auth_scheme == "oauth2_client_credentials":
        payload = {"client_id": username_or_client_id or old_data.get("client_id", ""), "client_secret": new_secret}
    else:
        payload = {"secret": new_secret}

    enc, fp, masked = _encrypt_secret_payload(payload)
    now = utc_now_naive()
    cred.encrypted_secret_blob = enc
    cred.secret_fingerprint = fp
    cred.masked_preview = masked
    cred.rotated_at = now
    cred.expires_at = now + datetime.timedelta(days=cred.rotation_days or 90)
    cred.last_test_status = "untested"

    if cred.bound_connector_key:
        conn = db.query(SecurityConnector).filter(SecurityConnector.connector_key == cred.bound_connector_key).first()
        if conn:
            conn.api_key_masked = f"vault:{credential_key} ({masked})"

    db.add(
        AuditLog(
            actor_username=actor_username,
            action="CREDENTIAL_VAULT_ROTATED",
            resource_type="INTEGRATION_CREDENTIAL",
            resource_id=credential_key,
            details=f"New fingerprint={fp[:12]} expires={cred.expires_at.isoformat()}",
        )
    )
    db.commit()
    db.refresh(cred)
    return _serialize_credential(cred)


def revoke_credential(db: Session, credential_key: str, actor_username: str) -> Dict[str, Any]:
    cred = db.query(IntegrationCredential).filter(IntegrationCredential.credential_key == credential_key).first()
    if not cred:
        raise LookupError(f"Credential '{credential_key}' not found.")
    cred.encrypted_secret_blob = "REVOKED"
    cred.masked_preview = "REVOKED"
    cred.status = "revoked"
    cred.last_test_status = "error"
    cred.last_test_message = "Credencial revogada e segredo apagado do cofre."
    if cred.bound_connector_key:
        conn = db.query(SecurityConnector).filter(SecurityConnector.connector_key == cred.bound_connector_key).first()
        if conn:
            conn.api_key_masked = "po_revoked"
    db.add(
        AuditLog(
            actor_username=actor_username,
            action="CREDENTIAL_VAULT_REVOKED",
            resource_type="INTEGRATION_CREDENTIAL",
            resource_id=credential_key,
            details="Secret wiped from vault and status set to revoked.",
        )
    )
    db.commit()
    db.refresh(cred)
    return _serialize_credential(cred)


def _build_auth_headers(cred: IntegrationCredential, timeout_s: float = 4.0) -> Tuple[Dict[str, str], Optional[str]]:
    """Decrypt vault secret and construct real HTTP auth headers (including OAuth2 token exchange)."""
    data = _decrypt_secret_payload(cred.encrypted_secret_blob)
    header = cred.header_name or "Authorization"
    if cred.auth_scheme == "bearer":
        return {header: f"Bearer {data.get('secret', '')}"}, None
    if cred.auth_scheme == "api_key":
        return {header: str(data.get("secret", ""))}, None
    if cred.auth_scheme == "basic":
        token = base64.b64encode(f"{data.get('username', '')}:{data.get('password', '')}".encode("utf-8")).decode("ascii")
        return {header: f"Basic {token}"}, None
    if cred.auth_scheme == "webhook_hmac":
        return {}, str(data.get("secret", ""))
    if cred.auth_scheme == "oauth2_client_credentials":
        if not cred.token_url:
            raise ValueError("OAuth2 client_credentials requires token_url.")
        with httpx.Client(timeout=timeout_s, verify=True, follow_redirects=False) as client:
            resp = client.post(
                cred.token_url,
                data={
                    "grant_type": "client_credentials",
                    "client_id": data.get("client_id", ""),
                    "client_secret": data.get("client_secret", ""),
                    **({"scope": cred.scopes} if cred.scopes else {}),
                },
            )
            resp.raise_for_status()
            tok = resp.json().get("access_token")
            if not tok:
                raise ValueError("OAuth2 token endpoint did not return access_token.")
            return {header: f"Bearer {tok}"}, None
    raise ValueError(f"Unsupported auth scheme: {cred.auth_scheme}")


def execute_live_connector_probe(
    db: Session,
    *,
    connector_key: str,
    credential_key: Optional[str],
    allow_private_network: bool,
    timeout_s: float,
    actor_username: str,
) -> Dict[str, Any]:
    conn = db.query(SecurityConnector).filter(SecurityConnector.connector_key == connector_key).first()
    if not conn:
        raise LookupError(f"Connector '{connector_key}' not found.")
    url = conn.endpoint_url or ""
    try:
        validate_http_url(url, field_name="endpoint_url", allow_private=allow_private_network)
    except HTTPException as exc:
        dlv = _record_delivery(
            db,
            channel_type="connector_probe",
            provider_format="rest",
            target_url=url,
            credential_key=credential_key,
            delivery_mode="blocked_ssrf",
            success=False,
            http_status=None,
            latency_ms=0.0,
            response_snippet=str(exc.detail),
            actor_username=actor_username,
        )
        return {"success": False, "delivery_id": dlv.delivery_id, "delivery_mode": "blocked_ssrf", "message": str(exc.detail)}

    headers: Dict[str, str] = {"User-Agent": "Panthera-onca-CSMA/2027.57", "Accept": "application/json"}
    cred: Optional[IntegrationCredential] = None
    if credential_key:
        cred = db.query(IntegrationCredential).filter(IntegrationCredential.credential_key == credential_key).first()
        if not cred:
            raise LookupError(f"Credential '{credential_key}' not found.")
        try:
            auth_hdrs, _ = _build_auth_headers(cred, timeout_s=timeout_s)
            headers.update(auth_hdrs)
            cred.last_used_at = utc_now_naive()
        except Exception as exc:
            msg = f"Auth build failed: {exc.__class__.__name__}: {str(exc)[:180]}"
            cred.last_test_status = "error"
            cred.last_test_message = msg
            dlv = _record_delivery(
                db,
                channel_type="connector_probe",
                provider_format="rest",
                target_url=url,
                credential_key=credential_key,
                delivery_mode="error",
                success=False,
                http_status=None,
                latency_ms=0.0,
                response_snippet=msg,
                actor_username=actor_username,
            )
            return {"success": False, "delivery_id": dlv.delivery_id, "delivery_mode": "error", "message": msg}

    t0 = time.perf_counter()
    try:
        with httpx.Client(timeout=timeout_s, verify=True, follow_redirects=False) as client:
            resp = client.get(url, headers=headers)
        rtt = round((time.perf_counter() - t0) * 1000, 2)
        ok = 200 <= resp.status_code < 400
        snippet = f"HTTP {resp.status_code} | server={resp.headers.get('server', '-')} | ct={resp.headers.get('content-type', '-')} | {resp.text[:220]}"
        conn.latency_ms = rtt
        conn.last_sync_time = utc_now_naive()
        conn.status = "Connected" if ok else "Degraded"
        conn.health_details = f"[live_http] HTTP {resp.status_code} em {rtt}ms"
        if cred:
            cred.last_test_status = "ok" if ok else "error"
            cred.last_test_message = f"HTTP {resp.status_code} em {rtt}ms"
        dlv = _record_delivery(
            db,
            channel_type="connector_probe",
            provider_format="rest",
            target_url=url,
            credential_key=credential_key,
            delivery_mode="live_http",
            success=ok,
            http_status=resp.status_code,
            latency_ms=rtt,
            response_snippet=snippet,
            actor_username=actor_username,
        )
        return {
            "success": ok,
            "delivery_id": dlv.delivery_id,
            "delivery_mode": "live_http",
            "http_status": resp.status_code,
            "latency_ms": rtt,
            "server": resp.headers.get("server", ""),
            "message": f"Probe HTTP real respondeu {resp.status_code} em {rtt}ms.",
        }
    except Exception as exc:
        rtt = round((time.perf_counter() - t0) * 1000, 2)
        msg = f"Sem alcance HTTP externo ({exc.__class__.__name__}: {str(exc)[:180]})."
        if cred:
            cred.last_test_status = "error"
            cred.last_test_message = msg
        dlv = _record_delivery(
            db,
            channel_type="connector_probe",
            provider_format="rest",
            target_url=url,
            credential_key=credential_key,
            delivery_mode="error",
            success=False,
            http_status=None,
            latency_ms=rtt,
            response_snippet=msg,
            actor_username=actor_username,
        )
        return {
            "success": False,
            "delivery_id": dlv.delivery_id,
            "delivery_mode": "error",
            "http_status": None,
            "latency_ms": rtt,
            "message": msg,
        }


def _build_webhook_payload(provider_format: str, title: str, message: str, severity: str) -> Dict[str, Any]:
    now_iso = utc_iso()
    if provider_format == "slack":
        return {"text": f"*[Panthera onca | {severity.upper()}]* {title}\n{message}\n_Timestamp: {now_iso}_"}
    if provider_format == "teams":
        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "summary": title,
            "themeColor": "EF4444" if severity.lower() == "critical" else "F59E0B",
            "title": f"[Panthera onca | {severity.upper()}] {title}",
            "text": message,
        }
    if provider_format == "pagerduty":
        return {
            "event_action": "trigger",
            "payload": {
                "summary": f"{title}: {message}"[:1024],
                "severity": "critical" if severity.lower() == "critical" else ("error" if severity.lower() == "high" else "warning"),
                "source": "panthera-onca-csma",
                "timestamp": now_iso,
            },
        }
    if provider_format == "discord":
        return {"content": f"**[Panthera onca | {severity.upper()}] {title}**\n{message}\n`{now_iso}`"}
    return {
        "schema": "panthera.webhook.v1",
        "event": "security.alert",
        "severity": severity,
        "title": title,
        "message": message,
        "timestamp": now_iso,
        "source": "panthera-onca-csma",
    }


def execute_live_webhook_dispatch(
    db: Session,
    *,
    provider_format: str,
    target_url: str,
    title: str,
    message: str,
    severity: str,
    credential_key: Optional[str],
    dry_run: bool,
    allow_private_network: bool,
    actor_username: str,
) -> Dict[str, Any]:
    try:
        validate_http_url(target_url, field_name="target_url", allow_private=allow_private_network)
    except HTTPException as exc:
        dlv = _record_delivery(
            db,
            channel_type="webhook",
            provider_format=provider_format,
            target_url=target_url,
            credential_key=credential_key,
            delivery_mode="blocked_ssrf",
            success=False,
            http_status=None,
            latency_ms=0.0,
            response_snippet=str(exc.detail),
            actor_username=actor_username,
        )
        return {"success": False, "delivery_id": dlv.delivery_id, "delivery_mode": "blocked_ssrf", "message": str(exc.detail)}

    payload = _build_webhook_payload(provider_format, title, message, severity)
    body_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    now_unix = str(int(time.time()))
    delivery_uuid = uuid.uuid4().hex[:12].upper()

    headers: Dict[str, str] = {
        "Content-Type": "application/json",
        "User-Agent": "Panthera-onca-Webhook/2027.57",
        "X-Panthera-Timestamp": now_unix,
        "X-Panthera-Delivery-ID": delivery_uuid,
    }
    hmac_prefix: Optional[str] = None
    hmac_secret: Optional[str] = None
    if credential_key:
        cred = db.query(IntegrationCredential).filter(IntegrationCredential.credential_key == credential_key).first()
        if not cred:
            raise LookupError(f"Credential '{credential_key}' not found.")
        auth_hdrs, hmac_secret = _build_auth_headers(cred)
        headers.update(auth_hdrs)
        cred.last_used_at = utc_now_naive()
    if hmac_secret:
        mac = hmac.new(hmac_secret.encode("utf-8"), f"{now_unix}.".encode("utf-8") + body_bytes, hashlib.sha256).hexdigest()
        headers["X-Panthera-Signature-256"] = f"sha256={mac}"
        hmac_prefix = f"sha256={mac[:16]}…"

    curl_cmd = (
        f"curl -X POST {shlex.quote(target_url)} "
        f"-H 'Content-Type: application/json' "
        f"-H 'X-Panthera-Delivery-ID: {delivery_uuid}' "
        + (f"-H 'X-Panthera-Signature-256: <hmac-sha256>' " if hmac_prefix else "")
        + f"-d {shlex.quote(body_bytes.decode('utf-8'))}"
    )

    if dry_run:
        dlv = _record_delivery(
            db,
            channel_type="webhook",
            provider_format=provider_format,
            target_url=target_url,
            credential_key=credential_key,
            delivery_mode="dry_run",
            success=True,
            http_status=None,
            latency_ms=0.0,
            hmac_sig_prefix=hmac_prefix,
            response_snippet=f"Payload {provider_format} validado ({len(body_bytes)} bytes).",
            actor_username=actor_username,
        )
        return {
            "success": True,
            "delivery_id": dlv.delivery_id,
            "delivery_mode": "dry_run",
            "hmac_signature_prefix": hmac_prefix,
            "payload": payload,
            "curl_command": curl_cmd,
            "message": f"Dry-run validado ({provider_format}, {len(body_bytes)} bytes). Pronto para envio real.",
        }

    t0 = time.perf_counter()
    try:
        with httpx.Client(timeout=5.0, verify=True, follow_redirects=False) as client:
            resp = client.post(target_url, content=body_bytes, headers=headers)
        rtt = round((time.perf_counter() - t0) * 1000, 2)
        ok = 200 <= resp.status_code < 300
        dlv = _record_delivery(
            db,
            channel_type="webhook",
            provider_format=provider_format,
            target_url=target_url,
            credential_key=credential_key,
            delivery_mode="live_http",
            success=ok,
            http_status=resp.status_code,
            latency_ms=rtt,
            hmac_sig_prefix=hmac_prefix,
            response_snippet=f"HTTP {resp.status_code}: {resp.text[:240]}",
            actor_username=actor_username,
        )
        return {
            "success": ok,
            "delivery_id": dlv.delivery_id,
            "delivery_mode": "live_http",
            "http_status": resp.status_code,
            "latency_ms": rtt,
            "hmac_signature_prefix": hmac_prefix,
            "curl_command": curl_cmd,
            "message": f"Webhook real ({provider_format}) respondeu HTTP {resp.status_code} em {rtt}ms.",
        }
    except Exception as exc:
        rtt = round((time.perf_counter() - t0) * 1000, 2)
        msg = f"Falha no envio HTTP ({exc.__class__.__name__}: {str(exc)[:180]})."
        dlv = _record_delivery(
            db,
            channel_type="webhook",
            provider_format=provider_format,
            target_url=target_url,
            credential_key=credential_key,
            delivery_mode="error",
            success=False,
            http_status=None,
            latency_ms=rtt,
            hmac_sig_prefix=hmac_prefix,
            response_snippet=msg,
            actor_username=actor_username,
        )
        return {
            "success": False,
            "delivery_id": dlv.delivery_id,
            "delivery_mode": "error",
            "latency_ms": rtt,
            "hmac_signature_prefix": hmac_prefix,
            "curl_command": curl_cmd,
            "message": msg,
        }


def execute_live_itsm_sync(
    db: Session,
    *,
    provider: str,
    instance_url: str,
    ticket_key: Optional[str],
    project_key: str,
    summary: str,
    description: str,
    priority: str,
    credential_key: Optional[str],
    dry_run: bool,
    allow_private_network: bool,
    actor_username: str,
) -> Dict[str, Any]:
    if ticket_key:
        tkt = db.query(ITSMTicket).filter(ITSMTicket.ticket_key == ticket_key).first()
        if tkt:
            summary = summary or tkt.title
            description = description or (tkt.description or "")
            priority = priority or (tkt.priority or "High")

    base = (instance_url or "").rstrip("/")
    if provider == "jira":
        target_url = f"{base}/rest/api/3/issue"
        payload: Dict[str, Any] = {
            "fields": {
                "project": {"key": project_key or "SEC"},
                "summary": summary,
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [{"type": "paragraph", "content": [{"type": "text", "text": description or summary}]}],
                },
                "issuetype": {"name": "Task"},
                "priority": {"name": "Highest" if priority.lower() == "critical" else priority.capitalize()},
                "labels": ["panthera-onca", "csma"],
            }
        }
    elif provider == "servicenow":
        target_url = f"{base}/api/now/table/incident"
        urgency = "1" if priority.lower() == "critical" else ("2" if priority.lower() == "high" else "3")
        payload = {
            "short_description": summary,
            "description": description or summary,
            "urgency": urgency,
            "impact": urgency,
            "category": "security",
            "assignment_group": project_key or "SecOps",
            "correlation_id": ticket_key or f"PANTHERA-{uuid.uuid4().hex[:8].upper()}",
        }
    else:
        target_url = base
        payload = {
            "ticket_key": ticket_key,
            "summary": summary,
            "description": description,
            "priority": priority,
            "queue": project_key,
            "source": "panthera-onca-csma",
        }

    return execute_live_webhook_dispatch(
        db,
        provider_format=provider,
        target_url=target_url,
        title=summary,
        message=json.dumps(payload, ensure_ascii=False)[:400],
        severity=priority,
        credential_key=credential_key,
        dry_run=dry_run,
        allow_private_network=allow_private_network,
        actor_username=actor_username,
    ) | {"itsm_provider": provider, "itsm_endpoint": target_url, "itsm_payload": payload}


def execute_live_feed_pull(
    db: Session,
    *,
    feed_key: str,
    feed_url: str,
    credential_key: Optional[str],
    actor_username: str,
) -> Dict[str, Any]:
    """Perform a real SSRF-safe HTTP GET pull of a threat intel / OCSF / CISA KEV feed."""
    try:
        validate_http_url(feed_url, field_name="feed_url", allow_private=False)
    except HTTPException as exc:
        dlv = _record_delivery(
            db,
            channel_type="feed_pull",
            provider_format=feed_key,
            target_url=feed_url,
            credential_key=credential_key,
            delivery_mode="blocked_ssrf",
            success=False,
            http_status=None,
            latency_ms=0.0,
            response_snippet=str(exc.detail),
            actor_username=actor_username,
        )
        return {"success": False, "delivery_id": dlv.delivery_id, "delivery_mode": "blocked_ssrf", "message": str(exc.detail)}

    headers = {"User-Agent": "Panthera-onca-FeedPull/2027.57", "Accept": "application/json"}
    if credential_key:
        cred = db.query(IntegrationCredential).filter(IntegrationCredential.credential_key == credential_key).first()
        if cred:
            auth_hdrs, _ = _build_auth_headers(cred)
            headers.update(auth_hdrs)
            cred.last_used_at = utc_now_naive()

    t0 = time.perf_counter()
    try:
        with httpx.Client(timeout=8.0, verify=True, follow_redirects=False) as client:
            resp = client.get(feed_url, headers=headers)
        rtt = round((time.perf_counter() - t0) * 1000, 2)
        item_count = 0
        if resp.status_code == 200:
            try:
                body = resp.json()
                if isinstance(body, dict) and isinstance(body.get("vulnerabilities"), list):
                    item_count = len(body["vulnerabilities"])
                elif isinstance(body, list):
                    item_count = len(body)
                elif isinstance(body, dict) and isinstance(body.get("objects"), list):
                    item_count = len(body["objects"])
            except Exception:
                pass
        ok = 200 <= resp.status_code < 300
        snippet = f"HTTP {resp.status_code} | {len(resp.content)} bytes | items={item_count}"
        dlv = _record_delivery(
            db,
            channel_type="feed_pull",
            provider_format=feed_key,
            target_url=feed_url,
            credential_key=credential_key,
            delivery_mode="live_http",
            success=ok,
            http_status=resp.status_code,
            latency_ms=rtt,
            response_snippet=snippet,
            actor_username=actor_username,
        )
        return {
            "success": ok,
            "delivery_id": dlv.delivery_id,
            "delivery_mode": "live_http",
            "http_status": resp.status_code,
            "latency_ms": rtt,
            "bytes_received": len(resp.content),
            "items_parsed": item_count,
            "message": f"Feed '{feed_key}' respondeu HTTP {resp.status_code} ({item_count} itens, {rtt}ms).",
        }
    except Exception as exc:
        rtt = round((time.perf_counter() - t0) * 1000, 2)
        msg = f"Ambiente air-gapped ou feed inacessível ({exc.__class__.__name__}: {str(exc)[:180]})."
        dlv = _record_delivery(
            db,
            channel_type="feed_pull",
            provider_format=feed_key,
            target_url=feed_url,
            credential_key=credential_key,
            delivery_mode="error",
            success=False,
            http_status=None,
            latency_ms=rtt,
            response_snippet=msg,
            actor_username=actor_username,
        )
        return {
            "success": False,
            "delivery_id": dlv.delivery_id,
            "delivery_mode": "error",
            "latency_ms": rtt,
            "items_parsed": 0,
            "message": msg,
        }


def list_deliveries(db: Session, limit: int = 30) -> List[Dict[str, Any]]:
    rows = db.query(LiveDeliveryLog).order_by(LiveDeliveryLog.id.desc()).limit(limit).all()
    return [
        {
            "delivery_id": r.delivery_id,
            "channel_type": r.channel_type,
            "provider_format": r.provider_format,
            "target_url": r.target_url,
            "credential_key": r.credential_key,
            "delivery_mode": r.delivery_mode,
            "success": r.success,
            "http_status": r.http_status,
            "latency_ms": r.latency_ms,
            "hmac_signature_prefix": r.hmac_signature_prefix,
            "response_snippet": r.response_snippet,
            "actor_username": r.actor_username,
            "executed_at": r.executed_at.isoformat() if r.executed_at else None,
        }
        for r in rows
    ]


def build_prod_readiness_report(db: Session) -> Dict[str, Any]:
    """Honest Go-Live diagnostic showing exact runtime posture & production blockers."""
    issues = settings.production_readiness_issues()
    creds = db.query(IntegrationCredential).all()
    active_creds = [c for c in creds if c.status == "active"]
    now = utc_now_naive()
    expiring = [c for c in active_creds if c.expires_at and (c.expires_at - now).days <= 14]
    deliveries = db.query(LiveDeliveryLog).all()
    live_deliveries = [d for d in deliveries if d.delivery_mode == "live_http"]
    live_ok = [d for d in live_deliveries if d.success]

    checks = [
        {
            "key": "secret_key",
            "label": "SECRET_KEY Forte (≥32 chars, não padrão)",
            "status": "pass" if not any("SECRET_KEY" in i for i in issues) else "warn",
            "action": "Defina SECRET_KEY exclusiva via Vault/KMS antes do Go-Live.",
        },
        {
            "key": "auth_strict",
            "label": "Autenticação Estrita (ALLOW_DEMO_MODE=False)",
            "status": "pass" if not settings.demo_mode_enabled else "warn",
            "action": "Em produção defina ENVIRONMENT=production e ALLOW_DEMO_MODE=False.",
        },
        {
            "key": "database_engine",
            "label": "Banco Multi-Worker (PostgreSQL 16+ / RLS)",
            "status": "pass" if not settings.DATABASE_URL.startswith("sqlite") else "warn",
            "action": "SQLite WAL é excelente para local/air-gap; para alta concorrência use docker-compose.enterprise.yml.",
        },
        {
            "key": "vault_key",
            "label": "Chave Dedicada do Cofre (PANTHERA_VAULT_KEY)",
            "status": "pass" if not any("PANTHERA_VAULT_KEY" in i for i in issues) else "warn",
            "action": "Separe PANTHERA_VAULT_KEY de SECRET_KEY para isolamento criptográfico.",
        },
        {
            "key": "redis_store",
            "label": "Redis Compartilhado (Rate-Limit & Revogação JWT)",
            "status": "pass" if bool(settings.REDIS_URL) else "warn",
            "action": "Configure REDIS_URL para compartilhar sessões e rate-limit entre réplicas.",
        },
        {
            "key": "credential_vault",
            "label": "Cofre de Credenciais Externas (Fernet AES+HMAC)",
            "status": "pass" if len(active_creds) > 0 else "info",
            "action": f"{len(active_creds)} credencial(is) ativa(s) criptografada(s); {len(expiring)} expirando em ≤14 dias.",
        },
        {
            "key": "live_deliveries",
            "label": "Entregas HTTP Reais Verificadas",
            "status": "pass" if len(live_ok) > 0 else "info",
            "action": f"{len(live_ok)}/{len(live_deliveries)} entrega(s) HTTP reais OK ({len(deliveries)} registros totais).",
        },
    ]
    passed = sum(1 for c in checks if c["status"] == "pass")
    score_pct = round((passed / len(checks)) * 100, 1)

    return {
        "environment": settings.ENVIRONMENT,
        "readiness_score_pct": score_pct,
        "checks": checks,
        "issues_count": len(issues),
        "issues": issues,
        "credentials_active": len(active_creds),
        "credentials_total": len(creds),
        "credentials_expiring_14d": len(expiring),
        "deliveries_total": len(deliveries),
        "deliveries_live_ok": len(live_ok),
        "cisa_kev_default_url": settings.CISA_KEV_FEED_URL,
    }
