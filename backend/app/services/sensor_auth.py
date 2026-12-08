"""Signed host-sensor ingestion with timestamp and nonce replay protection."""

from __future__ import annotations

import hashlib
import hmac
import time

from fastapi import HTTPException, Request, status
from redis.exceptions import RedisError

from backend.app.db.redis import redis_client


SENSOR_SIGNATURE_WINDOW_SECONDS = 300
SENSOR_NONCE_TTL_SECONDS = 600


async def verify_sensor_signature(request: Request) -> None:
    """Verify HMAC-SHA256 over timestamp, nonce, and the exact request body."""
    api_key = request.headers.get("X-API-Key")
    timestamp = request.headers.get("X-Sentinel-Timestamp", "")
    nonce = request.headers.get("X-Sentinel-Nonce", "")
    signature = request.headers.get("X-Sentinel-Signature", "")

    if not api_key or not timestamp or not nonce or not signature:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Signed sensor headers are required",
        )
    if len(nonce) > 128 or len(signature) != 64:
        raise HTTPException(status_code=401, detail="Invalid sensor signature headers")
    try:
        sent_at = int(timestamp)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Invalid sensor timestamp") from exc

    now = int(time.time())
    if abs(now - sent_at) > SENSOR_SIGNATURE_WINDOW_SECONDS:
        raise HTTPException(status_code=401, detail="Sensor request timestamp expired")

    body = await request.body()
    signed_message = timestamp.encode() + b"." + nonce.encode() + b"." + body
    expected = hmac.new(api_key.encode("utf-8"), signed_message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature.lower(), expected):
        raise HTTPException(status_code=401, detail="Invalid sensor request signature")

    try:
        accepted = redis_client.set(
            f"sentinel:sensor-nonce:{nonce}", "1",
            nx=True, ex=SENSOR_NONCE_TTL_SECONDS,
        )
    except RedisError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Replay protection service is unavailable",
        ) from exc
    if not accepted:
        raise HTTPException(status_code=409, detail="Sensor request replay detected")
