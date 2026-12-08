from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.db.database import Base, get_db
from backend.app.db.models import SecurityEvent
from backend.app.main import app
from backend.app.services.network_behavior import analyze_network_behavior


def _database():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    return engine


def _event(db, created_at, *, process="browser.exe", destination="198.51.100.10", port=443):
    db.add(SecurityEvent(
        event_type="network_connection",
        source_ip="192.168.1.10",
        destination_ip=destination,
        severity="low",
        description="Passive connection telemetry",
        event_metadata={
            "hostname": "test-host",
            "process_name": process,
            "destination_port": port,
            "protocol": "tcp",
        },
        created_at=created_at,
    ))


def test_network_behavior_reports_insufficient_data_without_false_alarm():
    engine = _database()
    now = datetime.now(timezone.utc)
    try:
        with Session(engine) as db:
            for index in range(3):
                _event(db, now - timedelta(minutes=index))
            db.commit()

            result = analyze_network_behavior(db, now=now)
            assert result["events_analyzed"] == 3
            profile = result["profiles"][0]
            assert profile["status"] == "insufficient_data"
            assert profile["risk_score"] == 0
            assert profile["risk_level"] == "low"
    finally:
        engine.dispose()


def test_network_behavior_flags_volume_burst_against_process_baseline():
    engine = _database()
    now = datetime.now(timezone.utc)
    try:
        with Session(engine) as db:
            for index in range(6):
                _event(db, now - timedelta(minutes=10 + index))
            for index in range(12):
                _event(
                    db,
                    now - timedelta(seconds=index * 10),
                    destination=f"198.51.100.{index + 1}",
                    port=443,
                )
            db.commit()

            result = analyze_network_behavior(db, now=now)
            profile = result["profiles"][0]
            assert profile["process_name"] == "browser.exe"
            assert profile["recent_events"] == 12
            assert profile["baseline_events"] == 6
            assert profile["status"] == "anomaly_candidate"
            assert profile["risk_score"] >= 35
            assert any("baseline rate" in reason for reason in profile["reasons"])
    finally:
        engine.dispose()


def test_network_behavior_separates_process_profiles():
    engine = _database()
    now = datetime.now(timezone.utc)
    try:
        with Session(engine) as db:
            _event(db, now - timedelta(seconds=10), process="browser.exe")
            _event(db, now - timedelta(seconds=5), process="updater.exe")
            db.commit()

            result = analyze_network_behavior(db, now=now)
            assert result["profiles_analyzed"] == 2
            assert {p["process_name"] for p in result["profiles"]} == {
                "browser.exe", "updater.exe"
            }
    finally:
        engine.dispose()


def test_network_behavior_api_requires_analyst_and_returns_profiles():
    engine = _database()
    testing_session = sessionmaker(bind=engine, expire_on_commit=False)

    def override_get_db():
        with testing_session() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app, headers={"X-API-Key": "test-analyst-key"}) as client:
            response = client.get("/api/v1/analytics/network-behavior")
            assert response.status_code == 200
            body = response.json()
            assert body["events_analyzed"] == 0
            assert body["profiles"] == []
            assert body["window_minutes"] == 60
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
