import pytest

from backend.app.core.config import settings
from backend.app.core.security import enforce_rate_limit
from backend.app.main import app


@pytest.fixture(autouse=True)
def configure_test_auth(monkeypatch):
    monkeypatch.setattr(settings, "SENTINEL_ADMIN_API_KEY", "test-admin-key")
    monkeypatch.setattr(settings, "SENTINEL_ANALYST_API_KEY", "test-analyst-key")
    monkeypatch.setattr(settings, "SENTINEL_INGEST_API_KEY", "test-ingest-key")
    app.dependency_overrides[enforce_rate_limit] = lambda: None
    yield
    app.dependency_overrides.clear()
