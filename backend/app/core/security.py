import datetime
import time
import uuid
from typing import Any, Dict, Optional, Union

from jose import JWTError, jwt
from passlib.context import CryptContext

from app.core.config import settings
from app.core.redis_store import distributed_store

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def revoke_jti(jti: Optional[str], exp_ts: Optional[float] = None) -> None:
    if not jti:
        return
    now_ts = time.time()
    ttl = int(float(exp_ts) - now_ts) if exp_ts and float(exp_ts) > now_ts else settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    distributed_store.revoke_jti(jti, ttl)


def is_jti_revoked(jti: Optional[str]) -> bool:
    return distributed_store.is_jti_revoked(jti)


def revoked_jti_count() -> int:
    return distributed_store.revoked_jti_count()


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
