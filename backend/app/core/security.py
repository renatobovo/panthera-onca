import datetime
import threading
import time
import uuid
from typing import Any, Dict, Optional, Union
from jose import jwt, JWTError
from passlib.context import CryptContext
from app.core.config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Thread-safe in-memory JWT jti denylist with expiry eviction.
# For multi-worker/cluster production, back this with Redis SETEX.
_revoked_jtis: Dict[str, float] = {}
_revoked_lock = threading.Lock()


def _evict_expired_jtis(now_ts: float) -> None:
    if len(_revoked_jtis) > 4096 or (len(_revoked_jtis) > 64):
        expired = [k for k, exp_ts in _revoked_jtis.items() if exp_ts <= now_ts]
        for k in expired:
            _revoked_jtis.pop(k, None)


def revoke_jti(jti: Optional[str], exp_ts: Optional[float] = None) -> None:
    if not jti:
        return
    now_ts = time.time()
    ttl_end = float(exp_ts) if exp_ts and float(exp_ts) > now_ts else (now_ts + settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60)
    with _revoked_lock:
        _revoked_jtis[str(jti)] = ttl_end
        _evict_expired_jtis(now_ts)


def is_jti_revoked(jti: Optional[str]) -> bool:
    if not jti:
        return False
    now_ts = time.time()
    with _revoked_lock:
        exp_ts = _revoked_jtis.get(str(jti))
        if exp_ts is None:
            return False
        if exp_ts <= now_ts:
            _revoked_jtis.pop(str(jti), None)
            return False
        return True


def revoked_jti_count() -> int:
    now_ts = time.time()
    with _revoked_lock:
        _evict_expired_jtis(now_ts)
        return len(_revoked_jtis)


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def create_access_token(
    subject: Union[str, Any],
    role: str,
    permissions: list,
    username: Optional[str] = None,
    expires_delta: Optional[datetime.timedelta] = None
) -> str:
    now = utc_now()
    expire = now + (expires_delta or datetime.timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode = {
        "exp": expire,
        "iat": now,
        "jti": str(uuid.uuid4()),
        "sub": str(subject),
        "role": role,
        "permissions": permissions,
        "iss": settings.JWT_ISSUER,
    }
    if username:
        to_encode["username"] = username
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_token(token: str) -> Optional[Dict[str, Any]]:
    try:
        decoded = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
            issuer=settings.JWT_ISSUER,
        )
        if is_jti_revoked(decoded.get("jti")):
            return None
        return decoded
    except JWTError:
        return None
