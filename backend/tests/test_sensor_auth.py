import hashlib
import hmac
import json
import time

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.db.database import Base, get_db
from backend.app.db.redis import redis_client
from backend.app.main import app


def _signed_headers(body: bytes, nonce: str = "unit-test-nonce"):
    timestamp = str(int(time.time()))
    message = timestamp.encode() + b"." + nonce.encode() + b"." + body
    signature = hmac.new(b"test-ingest-key", message, hashlib.sha256).hexdigest()
    return {
        "X-API-Key": "test-ingest-key",
        "X-Sentinel-Timestamp": timestamp,
        "X-Sentinel-Nonce": nonce,
        "X-Sentinel-Signature": signature,
        "Content-Type": "application/json",
    }


def test_signed_sensor_event_is_accepted_and_nonce_is_reserved(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    seen = set()

    def reserve_nonce(key, value, nx, ex):
        if key in seen:
            return None
        seen.add(key)
        return True

    monkeypatch.setattr(redis_client, "set", reserve_nonce)
    app.dependency_overrides[get_db] = override_get_db
    body = json.dumps({
        "event_type": "network_connection",
        "source_ip": "192.168.1.10",
        "destination_ip": "198.51.100.20",
        "severity": "low",
        "description": "Signed host sensor observation",
        "event_metadata": {"sensor": "sentinel-x-host-sensor"},
    }, separators=(",", ":")).encode()

    try:
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/events/sensor",
                content=body,
                headers=_signed_headers(body),
            )
        assert response.status_code == 201
        assert response.json()["event_type"] == "network_connection"
        assert len(seen) == 1
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_signed_sensor_endpoint_rejects_replayed_nonce(monkeypatch):
    monkeypatch.setattr(redis_client, "set", lambda *args, **kwargs: None)
    body = json.dumps({
        "event_type": "network_connection",
        "severity": "low",
        "description": "Replay attempt",
    }, separators=(",", ":")).encode()
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/events/sensor",
            content=body,
            headers=_signed_headers(body, nonce="already-used"),
        )
    assert response.status_code == 409


def test_signed_sensor_endpoint_rejects_invalid_signature(monkeypatch):
    monkeypatch.setattr(redis_client, "set", lambda *args, **kwargs: True)
    body = b'{"event_type":"network_connection","severity":"low","description":"Tampered"}'
    headers = _signed_headers(body)
    headers["X-Sentinel-Signature"] = "0" * 64
    with TestClient(app) as client:
        response = client.post("/api/v1/events/sensor", content=body, headers=headers)
    assert response.status_code == 401


def test_signed_sensor_endpoint_rejects_expired_timestamp(monkeypatch):
    monkeypatch.setattr(redis_client, "set", lambda *args, **kwargs: True)
    body = b'{"event_type":"network_connection","severity":"low","description":"Stale event"}'
    timestamp = str(int(time.time()) - 600)
    nonce = "expired-nonce"
    message = timestamp.encode() + b"." + nonce.encode() + b"." + body
    signature = hmac.new(b"test-ingest-key", message, hashlib.sha256).hexdigest()
    headers = {
        "X-API-Key": "test-ingest-key",
        "X-Sentinel-Timestamp": timestamp,
        "X-Sentinel-Nonce": nonce,
        "X-Sentinel-Signature": signature,
        "Content-Type": "application/json",
    }
    with TestClient(app) as client:
        response = client.post("/api/v1/events/sensor", content=body, headers=headers)
    assert response.status_code == 401
