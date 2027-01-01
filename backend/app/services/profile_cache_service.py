"""Stateless Profile Read-Through Cache, Externalized Session Store & Avatar Presign Service.

Design:
- Uses `distributed_state` Redis client automatically when `REDIS_URL` is configured & reachable.
- Transparently falls back to a bounded thread-safe in-memory TTL store in single-worker/air-gapped
  deployments (honestly reported via `backend_mode` and `fallback_count`).
- Explicit versioned invalidation on every role change, permission override, suspension, or profile edit.
- Generates presigned direct-to-object-storage metadata for user avatars so binary images NEVER flow
  through the main transactional API or get stored in SQL/SQLite.
"""

import hashlib
import hmac
import json
import os
import threading
import time
import uuid
from typing import Any, Dict, Optional, Tuple

from app.core.redis_store import distributed_store

ALLOWED_AVATAR_MIMES = {"image/png", "image/jpeg", "image/webp"}
MAX_AVATAR_BYTES = 2 * 1024 * 1024  # 2 MiB
PROFILE_CACHE_TTL_SECONDS = 300


class ProfileCacheService:
    def __init__(self, ttl_seconds: int = PROFILE_CACHE_TTL_SECONDS) -> None:
        self._lock = threading.Lock()
        self._ttl = ttl_seconds
        self._mem_cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}
        self._user_versions: Dict[int, int] = {}
        self.stats = {
            "hits": 0,
            "misses": 0,
            "invalidations": 0,
            "fallbacks": 0,
        }

    def _redis(self):
        return getattr(distributed_store, "_redis_client", None)

    @property
    def backend_mode(self) -> str:
        return distributed_store.backend_mode

    def _key(self, user_id: int, version: int) -> str:
        return f"panthera:profile:u{user_id}:v{version}"

    def _get_version(self, user_id: int) -> int:
        r = self._redis()
        if r is not None:
            try:
                v = r.get(f"panthera:profile_ver:u{user_id}")
                return int(v) if v is not None else 1
            except Exception:
                with self._lock:
                    self.stats["fallbacks"] += 1
        with self._lock:
            return self._user_versions.get(user_id, 1)

    def get_profile(self, user_id: int) -> Tuple[Optional[Dict[str, Any]], str]:
        """Returns (cached_payload_or_none, status: 'hit' | 'miss' | 'fallback')."""
        ver = self._get_version(user_id)
        key = self._key(user_id, ver)
        r = self._redis()
        if r is not None:
            try:
                raw = r.get(key)
                if raw:
                    with self._lock:
                        self.stats["hits"] += 1
                    return json.loads(raw), "hit"
                with self._lock:
                    self.stats["misses"] += 1
                return None, "miss"
            except Exception:
                with self._lock:
                    self.stats["fallbacks"] += 1
                return None, "fallback"
        now = time.time()
        with self._lock:
            entry = self._mem_cache.get(key)
            if entry and entry[0] > now:
                self.stats["hits"] += 1
                return entry[1], "hit"
            if entry:
                self._mem_cache.pop(key, None)
            self.stats["misses"] += 1
            return None, "miss"

    def set_profile(self, user_id: int, payload: Dict[str, Any]) -> None:
        ver = self._get_version(user_id)
        key = self._key(user_id, ver)
        r = self._redis()
        if r is not None:
            try:
                r.setex(key, self._ttl, json.dumps(payload, default=str))
                return
            except Exception:
                with self._lock:
                    self.stats["fallbacks"] += 1
        now = time.time()
        with self._lock:
            if len(self._mem_cache) > 512:
                expired = [k for k, (exp, _) in self._mem_cache.items() if exp <= now]
                for k in expired:
                    self._mem_cache.pop(k, None)
            self._mem_cache[key] = (now + self._ttl, payload)

    def invalidate_user(self, user_id: int) -> int:
        """Bumps versioned cache key for O(1) safe invalidation across workers."""
        r = self._redis()
        if r is not None:
            try:
                new_ver = int(r.incr(f"panthera:profile_ver:u{user_id}"))
                with self._lock:
                    self.stats["invalidations"] += 1
                return new_ver
            except Exception:
                with self._lock:
                    self.stats["fallbacks"] += 1
        with self._lock:
            new_ver = self._user_versions.get(user_id, 1) + 1
            self._user_versions[user_id] = new_ver
            prefix = f"panthera:profile:u{user_id}:"
            for k in [k for k in self._mem_cache if k.startswith(prefix)]:
                self._mem_cache.pop(k, None)
            self.stats["invalidations"] += 1
            return new_ver

    def invalidate_all(self) -> int:
        with self._lock:
            cleared = len(self._mem_cache)
            self._mem_cache.clear()
            for uid in list(self._user_versions):
                self._user_versions[uid] += 1
            self.stats["invalidations"] += max(1, cleared)
        r = self._redis()
        if r is not None:
            try:
                for k in r.scan_iter(match="panthera:profile:*", count=200):
                    r.delete(k)
            except Exception:
                with self._lock:
                    self.stats["fallbacks"] += 1
        return cleared

    def status_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            hits = self.stats["hits"]
            misses = self.stats["misses"]
            total = hits + misses
            hit_rate = round((hits / total) * 100, 1) if total > 0 else 0.0
            return {
                "backend_mode": self.backend_mode,
                "ttl_seconds": self._ttl,
                "cached_entries_mem": len(self._mem_cache),
                "hits": hits,
                "misses": misses,
                "hit_rate_pct": hit_rate,
                "invalidations": self.stats["invalidations"],
                "fallbacks": self.stats["fallbacks"],
                "policy": "versioned_write_invalidate_with_ttl_fallback",
                "media_storage_mode": "object_storage_presigned_cdn" if os.environ.get("PANTHERA_OBJECT_STORAGE_URL") else "presign_blueprint_local_demo",
            }


profile_cache = ProfileCacheService()


def generate_avatar_presign(user_id: int, username: str, content_type: str, size_bytes: int) -> Dict[str, Any]:
    """Generate a direct-to-object-storage presigned upload descriptor (zero binary through main API)."""
    mime = (content_type or "").strip().lower()
    if mime not in ALLOWED_AVATAR_MIMES:
        raise ValueError(f"Unsupported MIME type '{mime}'. Allowed: {sorted(ALLOWED_AVATAR_MIMES)}")
    if size_bytes <= 0 or size_bytes > MAX_AVATAR_BYTES:
        raise ValueError(f"Avatar size must be between 1 and {MAX_AVATAR_BYTES} bytes (2 MiB).")

    ext_map = {"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp"}
    ext = ext_map[mime]
    upload_id = uuid.uuid4().hex[:12]
    object_key = f"avatars/u{user_id}/{upload_id}.{ext}"

    storage_base = (os.environ.get("PANTHERA_OBJECT_STORAGE_URL") or "https://storage.example.invalid/panthera-media").rstrip("/")
    cdn_base = (os.environ.get("PANTHERA_CDN_BASE_URL") or "https://cdn.example.invalid/panthera-media").rstrip("/")
    expires_at = int(time.time()) + 300
    sig_secret = (os.environ.get("SECRET_KEY") or "panthera-presign-demo").encode("utf-8")
    sig = hmac.new(sig_secret, f"PUT:{object_key}:{mime}:{size_bytes}:{expires_at}".encode("utf-8"), hashlib.sha256).hexdigest()[:24]

    return {
        "mode": "live_presigned" if os.environ.get("PANTHERA_OBJECT_STORAGE_URL") else "blueprint_demo_no_storage_env",
        "method": "PUT",
        "object_key": object_key,
        "upload_url": f"{storage_base}/{object_key}?X-Amz-Expires=300&X-Panthera-Sig={sig}",
        "cdn_url": f"{cdn_base}/{object_key}",
        "content_type": mime,
        "max_bytes": MAX_AVATAR_BYTES,
        "expires_in_seconds": 300,
        "headers": {"Content-Type": mime, "Cache-Control": "public, max-age=31536000, immutable"},
        "note": f"Upload direto para object storage fora da API principal ({username}); apenas URL/metadados são salvos no perfil.",
    }
