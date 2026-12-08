from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.db.database import Base, get_db
from backend.app.main import app


def test_detection_engine_creates_brute_force_alert():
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

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app, headers={"X-API-Key": "test-admin-key"}) as client:
            for attempt in range(5):
                response = client.post(
                    "/api/v1/events",
                    json={
                        "event_type": "login_failed",
                        "source_ip": "203.0.113.55",
                        "severity": "low",
                        "description": f"Failed login attempt {attempt + 1}",
                    },
                )
                assert response.status_code == 201

            alerts = client.get("/api/v1/detections/alerts")
            assert alerts.status_code == 200
            assert len(alerts.json()) == 1
            assert alerts.json()[0]["rule_id"] == "AUTH-001"
            assert alerts.json()[0]["severity"] == "high"
            assert alerts.json()[0]["evidence"]["failed_attempts"] == 5
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_direct_threat_event_creates_alert_and_can_be_resolved():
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

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app, headers={"X-API-Key": "test-admin-key"}) as client:
            created = client.post(
                "/api/v1/events",
                json={
                    "event_type": "malware_detected",
                    "source_ip": "198.51.100.20",
                    "severity": "critical",
                    "description": "Endpoint reported malware detection",
                },
            )
            assert created.status_code == 201

            alerts = client.get("/api/v1/detections/alerts")
            assert len(alerts.json()) == 1
            alert_id = alerts.json()[0]["id"]

            updated = client.patch(
                f"/api/v1/detections/alerts/{alert_id}",
                json={"status": "resolved"},
            )
            assert updated.status_code == 200
            assert updated.json()["status"] == "resolved"
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_detection_rules_endpoint_lists_active_rules():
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

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app, headers={"X-API-Key": "test-admin-key"}) as client:
            response = client.get("/api/v1/detections/rules")
            assert response.status_code == 200
            assert len(response.json()["rules"]) == 3
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()



def test_detection_engine_identifies_port_scan():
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

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app, headers={"X-API-Key": "test-admin-key"}) as client:
            for port in range(8000, 8010):
                response = client.post(
                    "/api/v1/events",
                    json={
                        "event_type": "port_probe",
                        "source_ip": "203.0.113.77",
                        "severity": "low",
                        "description": f"Connection attempt to port {port}",
                        "event_metadata": {"destination_port": port},
                    },
                )
                assert response.status_code == 201

            alerts = client.get("/api/v1/detections/alerts")
            assert alerts.status_code == 200
            port_scan_alerts = [
                alert for alert in alerts.json() if alert["rule_id"] == "NET-001"
            ]
            assert len(port_scan_alerts) == 1
            assert port_scan_alerts[0]["evidence"]["port_count"] == 10
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_generic_network_connection_events_do_not_trigger_port_scan():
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

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app, headers={"X-API-Key": "test-admin-key"}) as client:
            for port in range(443, 453):
                response = client.post(
                    "/api/v1/events",
                    json={
                        "event_type": "network_connection",
                        "source_ip": "192.168.1.50",
                        "destination_ip": "198.51.100.50",
                        "severity": "low",
                        "description": f"Observed ordinary connection to port {port}",
                        "event_metadata": {"destination_port": port},
                    },
                )
                assert response.status_code == 201

            alerts = client.get("/api/v1/detections/alerts")
            assert alerts.status_code == 200
            assert all(alert["rule_id"] != "NET-001" for alert in alerts.json())
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()
