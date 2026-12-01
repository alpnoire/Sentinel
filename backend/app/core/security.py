import hashlib
import hmac
from dataclasses import dataclass
from typing import Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import APIKeyHeader
from redis.exceptions import RedisError

from backend.app.core.config import settings
from backend.app.db.redis import redis_client


api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


@dataclass(frozen=True)
class Principal:
    role: str
    key_fingerprint: str


def _configured_keys() -> dict[str, str]:
    configured = {
        "admin": settings.SENTINEL_ADMIN_API_KEY,
        "analyst": settings.SENTINEL_ANALYST_API_KEY,
        "ingest": settings.SENTINEL_INGEST_API_KEY,
    }
    return {role: key for role, key in configured.items() if key}


def enforce_rate_limit(api_key: str = Depends(api_key_header)) -> None:
    if not api_key:
        return
    fingerprint = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    redis_key = f"sentinel:rate-limit:{fingerprint}"
    try:
        count = redis_client.incr(redis_key)
        if count == 1:
            redis_client.expire(redis_key, 60)
    except RedisError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting service is unavailable",
        ) from exc

    if count > settings.API_RATE_LIMIT_PER_MINUTE:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="API rate limit exceeded. Retry in one minute.",
            headers={"Retry-After": "60"},
        )


def get_current_principal(
    api_key: str | None = Depends(api_key_header),
    _: None = Depends(enforce_rate_limit),
) -> Principal:
    configured = _configured_keys()
    if not configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured",
        )
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A valid X-API-Key header is required",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    for role, expected_key in configured.items():
        if hmac.compare_digest(api_key, expected_key):
            return Principal(
                role=role,
                key_fingerprint=hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:16],
            )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid API key",
        headers={"WWW-Authenticate": "ApiKey"},
    )


def require_roles(*allowed_roles: str) -> Callable:
    def dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        if principal.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Your API key does not have permission for this operation",
            )
        return principal

    return dependency


require_admin = require_roles("admin")
require_analyst = require_roles("admin", "analyst")
require_ingest = require_roles("admin", "ingest")
