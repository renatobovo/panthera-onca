"""Reusable input validation & output sanitization helpers (OWASP aligned)."""
from urllib.parse import urlparse
from fastapi import HTTPException, status

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236) on CSV export."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def validate_http_url(url: str, field_name: str = "url") -> str:
    """Allow only http/https URLs with a non-empty network host."""
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {field_name}: only http:// and https:// URLs with a valid host are permitted.",
        )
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
