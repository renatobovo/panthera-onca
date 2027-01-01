"""Reusable input validation & output sanitization helpers (OWASP aligned)."""
import ipaddress
from urllib.parse import urlparse

from fastapi import HTTPException, status

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "|")


def sanitize_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236) including leading-whitespace variants."""
    if value is None:
        return ""
    text = str(value)
    stripped = text.lstrip(" ")
    if stripped and stripped[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def validate_http_url(url: str, field_name: str = "url", allow_private: bool = True) -> str:
    """Allow only http/https URLs with a valid host, optionally blocking SSRF metadata/private IPs."""
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {field_name}: only http:// and https:// URLs with a valid host are permitted.",
        )
    host = parsed.hostname.lower()
    # Always block cloud instance metadata endpoints (SSRF critical risk)
    if host in ("169.254.169.254", "metadata.google.internal", "metadata.goog", "fd00:ec2::254"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Blocked {field_name}: cloud metadata endpoints are strictly forbidden (SSRF guard).",
        )
    if not allow_private:
        if host in ("localhost", "ip6-localhost"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Blocked {field_name}: loopback hosts are not allowed for external feeds.",
            )
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Blocked {field_name}: private/loopback/link-local IP ranges are forbidden (SSRF guard).",
                )
        except ValueError:
            pass
    return cleaned


def validate_identifier(value: str, field_name: str = "identifier", max_len: int = 80) -> str:
    """Reject overly long or control-character identifiers."""
    cleaned = (value or "").strip()
    if not cleaned or len(cleaned) > max_len or any(ord(ch) < 32 for ch in cleaned):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {field_name}: must be 1-{max_len} printable characters.",
        )
    return cleaned
