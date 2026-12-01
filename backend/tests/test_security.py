from fastapi.testclient import TestClient

from backend.app.main import app


def test_protected_endpoint_rejects_missing_api_key():
    with TestClient(app) as client:
        response = client.get("/api/v1/detections/rules")
    assert response.status_code == 401


def test_ingest_key_cannot_read_alerts():
    with TestClient(app) as client:
        response = client.get(
            "/api/v1/detections/alerts",
            headers={"X-API-Key": "test-ingest-key"},
        )
    assert response.status_code == 403


def test_analyst_can_read_but_cannot_change_alert_status():
    with TestClient(app) as client:
        rules = client.get(
            "/api/v1/detections/rules",
            headers={"X-API-Key": "test-analyst-key"},
        )
        update = client.patch(
            "/api/v1/detections/alerts/1",
            headers={"X-API-Key": "test-analyst-key"},
            json={"status": "resolved"},
        )
    assert rules.status_code == 200
    assert update.status_code == 403


def test_invalid_api_key_is_rejected():
    with TestClient(app) as client:
        response = client.get(
            "/api/v1/detections/alerts",
            headers={"X-API-Key": "not-a-valid-key"},
        )
    assert response.status_code == 401
