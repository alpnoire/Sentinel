import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.db.database import Base, get_db
from backend.app.main import app


@pytest.fixture()
def client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app, headers={"X-API-Key": "test-admin-key"}) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def test_root_endpoint(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["name"] == "Sentinel X"


def test_health_endpoint(client):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert response.json()["service"] == "sentinel-x"


def test_create_and_retrieve_security_event(client):
    payload = {
        "event_type": "suspicious_login",
        "source_ip": "203.0.113.10",
        "destination_ip": "192.0.2.20",
        "severity": "high",
        "description": "Repeated failed login attempts",
        "event_metadata": {"failed_attempts": 12},
    }

    created = client.post("/api/v1/events", json=payload)
    assert created.status_code == 201
    event = created.json()
    assert event["id"] == 1
    assert event["severity"] == "high"
    assert event["source_ip"] == "203.0.113.10"

    fetched = client.get(f"/api/v1/events/{event['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["description"] == payload["description"]


def test_list_security_events_with_severity_filter(client):
    for severity in ("low", "critical"):
        response = client.post(
            "/api/v1/events",
            json={
                "event_type": "network_alert",
                "severity": severity,
                "description": f"{severity} severity event",
            },
        )
        assert response.status_code == 201

    response = client.get("/api/v1/events", params={"severity": "critical"})
    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["severity"] == "critical"


def test_invalid_event_payload_is_rejected(client):
    response = client.post(
        "/api/v1/events",
        json={
            "event_type": "login",
            "source_ip": "not-an-ip",
            "severity": "urgent",
            "description": "Invalid test event",
        },
    )
    assert response.status_code == 422


def test_missing_event_returns_404(client):
    response = client.get("/api/v1/events/999")
    assert response.status_code == 404
    assert response.json()["detail"] == "Security event not found"
