"""Lightweight thread-safe TTL micro-cache for read-heavy executive endpoints.

Invalidated automatically on any mutating HTTP request (POST/PUT/PATCH/DELETE).
For multi-worker production (Tier 2/3), swap this backend for Redis.
"""

import threading
import time
from typing import Any, Dict, Optional, Tuple


class TTLCache:
    def __init__(self, max_entries: int = 256):
        self._lock = threading.Lock()
        self._store: Dict[str, Tuple[float, Any]] = {}
        self._max_entries = max_entries

    def get(self, key: str) -> Optional[Any]:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if not entry:
                return None
            exp, val = entry
            if exp <= now:
                self._store.pop(key, None)
                return None
            return val

    def set(self, key: str, value: Any, ttl_seconds: float = 5.0) -> None:
        now = time.monotonic()
        with self._lock:
            if len(self._store) >= self._max_entries:
                expired = [k for k, (e, _) in self._store.items() if e <= now]
                for k in expired:
                    self._store.pop(k, None)
                if len(self._store) >= self._max_entries:
                    self._store.clear()
            self._store[key] = (now + ttl_seconds, value)

    def invalidate_all(self) -> None:
        with self._lock:
            self._store.clear()


response_cache = TTLCache()
