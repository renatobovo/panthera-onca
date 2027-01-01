"""Optional Distributed Redis State Store (JWT jti Revocation & Multi-Worker Rate Limiting).

Behaviour:
- When REDIS_URL is configured and the `redis` package is installed & reachable, uses Redis
  atomically (`SETEX` for revoked JWT jti, `INCR` + `EXPIRE` for fixed-window API rate limits).
- Otherwise falls back transparently and thread-safely to bounded in-memory stores
  (ideal for Tier 1 Open Edition / single-worker air-gapped deployments).
"""

import logging
import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Optional, Tuple

logger = logging.getLogger("panthera_onca.redis_store")


class DistributedStateStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._mem_jtis: Dict[str, float] = {}
        self._mem_rates: Dict[str, Deque[float]] = defaultdict(deque)
        self._redis_client = None
        self._redis_initialized = False
        self._redis_url: Optional[str] = None

    def configure(self, redis_url: Optional[str]) -> None:
        cleaned = (redis_url or "").strip() or None
        if cleaned == self._redis_url and self._redis_initialized:
            return
        self._redis_url = cleaned
        self._redis_client = None
        self._redis_initialized = True
        if not cleaned:
            return
        try:
            import redis  # type: ignore
            client = redis.from_url(cleaned, socket_timeout=1.5, socket_connect_timeout=1.5, decode_responses=True)
            client.ping()
            self._redis_client = client
            logger.info("Connected to Redis distributed state store for JWT revocation & rate limiting.")
        except Exception as exc:
            logger.warning(f"Redis unavailable ({exc}); falling back safely to single-worker in-memory store.")
            self._redis_client = None

    @property
    def backend_mode(self) -> str:
        return "redis_distributed" if self._redis_client is not None else "memory_single_worker"

    def _evict_mem_jtis(self, now_ts: float) -> None:
        if len(self._mem_jtis) > 64:
            expired = [k for k, exp_ts in self._mem_jtis.items() if exp_ts <= now_ts]
            for k in expired:
                self._mem_jtis.pop(k, None)
        if len(self._mem_jtis) > 16384:
            # Cap memory growth under sustained revocation floods
            oldest = sorted(self._mem_jtis.items(), key=lambda kv: kv[1])[:4096]
            for k, _ in oldest:
                self._mem_jtis.pop(k, None)

    def revoke_jti(self, jti: Optional[str], ttl_seconds: int) -> None:
        if not jti:
            return
        ttl = max(60, int(ttl_seconds))
        if self._redis_client is not None:
            try:
                self._redis_client.setex(f"panthera:revoked_jti:{jti}", ttl, "1")
                return
            except Exception as exc:
                logger.warning(f"Redis revoke_jti failed ({exc}); using memory fallback.")
        now_ts = time.time()
        with self._lock:
            self._mem_jtis[str(jti)] = now_ts + ttl
            self._evict_mem_jtis(now_ts)

    def is_jti_revoked(self, jti: Optional[str]) -> bool:
        if not jti:
            return False
        if self._redis_client is not None:
            try:
                return bool(self._redis_client.exists(f"panthera:revoked_jti:{jti}"))
            except Exception as exc:
                logger.warning(f"Redis is_jti_revoked failed ({exc}); checking memory fallback.")
        now_ts = time.time()
        with self._lock:
            exp_ts = self._mem_jtis.get(str(jti))
            if exp_ts is None:
                return False
            if exp_ts <= now_ts:
                self._mem_jtis.pop(str(jti), None)
                return False
            return True

    def revoked_jti_count(self) -> int:
        if self._redis_client is not None:
            try:
                return sum(1 for _ in self._redis_client.scan_iter(match="panthera:revoked_jti:*", count=200))
            except Exception:  # noqa: S110
                pass
        now_ts = time.time()
        with self._lock:
            self._evict_mem_jtis(now_ts)
            return len(self._mem_jtis)

    def check_rate_limit(self, client_ip: str, limit_per_minute: int) -> Tuple[bool, int]:
        """Returns (allowed, current_count) for the 60-second window."""
        if limit_per_minute <= 0:
            return True, 0
        if self._redis_client is not None:
            try:
                window = int(time.time() // 60)
                key = f"panthera:rl:{client_ip}:{window}"
                count = int(self._redis_client.incr(key))
                if count == 1:
                    self._redis_client.expire(key, 65)
                return count <= limit_per_minute, count
            except Exception as exc:
                logger.warning(f"Redis rate-limit failed ({exc}); falling back to memory.")
        now = time.time()
        cutoff = now - 60.0
        with self._lock:
            bucket = self._mem_rates[client_ip]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= limit_per_minute:
                return False, len(bucket)
            if len(self._mem_rates) > 4096:
                stale = [ip for ip, b in self._mem_rates.items() if not b or b[-1] < cutoff]
                for ip in stale:
                    self._mem_rates.pop(ip, None)
            bucket.append(now)
            return True, len(bucket)


distributed_store = DistributedStateStore()
