"""Timezone-safe UTC helpers compatible with SQLite naive DateTime columns."""
import datetime


def utc_now() -> datetime.datetime:
    """Return timezone-aware UTC datetime."""
    return datetime.datetime.now(datetime.timezone.utc)


def utc_now_naive() -> datetime.datetime:
    """Return UTC datetime without tzinfo for consistent SQLite ORM storage."""
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def utc_iso() -> str:
    """Return ISO-8601 UTC timestamp string."""
    return utc_now().isoformat()
