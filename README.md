# Sentinel X

Sentinel X is the backend foundation for an AI-assisted cybersecurity monitoring platform. This repository currently provides a FastAPI service, PostgreSQL persistence for security events, Redis connectivity utilities, and database migrations.

> Current scope: event ingestion and retrieval are implemented. Automated threat detection, AI/ML classification, alert delivery, user authentication, and a management dashboard are not implemented yet.

## Features

- FastAPI application with versioned API routes.
- PostgreSQL-backed security event storage using SQLAlchemy.
- Alembic migration for the `security_events` table.
- Redis client utility for future caching and queue-based processing.
- Input validation for event severity and IP addresses.
- Docker Compose services bound to localhost.
- Automated API tests using an isolated SQLite test database.

## Requirements

- Python 3.11+
- Docker Desktop with Docker Compose
- Git

## Setup

1. Create a local environment file:

   ```powershell
   Copy-Item .env.example .env
   ```

2. Edit `.env` and set strong, unique passwords. Do not commit `.env`.

3. Create and activate a virtual environment:

   ```powershell
   py -3.11 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   ```

4. Start PostgreSQL and Redis:

   ```powershell
   docker compose up -d
   ```

5. Apply database migrations:

   ```powershell
   alembic upgrade head
   ```

6. Start the API:

   ```powershell
   uvicorn backend.app.main:app --reload
   ```

The API is available at http://127.0.0.1:8000. Interactive documentation is at http://127.0.0.1:8000/docs.

## API

All versioned routes use the `/api/v1` prefix.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/` | Basic service information |
| GET | `/api/v1/health` | Application liveness check |
| POST | `/api/v1/events` | Ingest a security event |
| GET | `/api/v1/events` | List events, optionally filtered by severity |
| GET | `/api/v1/events/{event_id}` | Retrieve one event |

Example event:

```json
{
  "event_type": "suspicious_login",
  "source_ip": "203.0.113.10",
  "destination_ip": "192.0.2.20",
  "severity": "high",
  "description": "Repeated failed login attempts detected",
  "event_metadata": {
    "failed_attempts": 12,
    "source": "auth-gateway"
  }
}
```

Example request:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/events -ContentType "application/json" -Body (Get-Content .\event.json -Raw)
```

Severity values: `low`, `medium`, `high`, `critical`. IP fields accept valid IPv4 or IPv6 addresses.

## Tests

Run the test suite:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The event API tests use an isolated in-memory SQLite database and do not require running Docker services.

## Security notes

- Keep secrets in the local `.env` file or a secrets manager. Never commit real credentials.
- PostgreSQL and Redis ports are bound to `127.0.0.1` by default.
- This API currently has no authentication or authorization. Do not expose it to the public internet or use it as a production security sensor until authentication, rate limiting, audit controls, and deployment hardening are implemented.
- The health endpoint currently checks application liveness, not database or Redis readiness.

## Roadmap

1. Authentication, roles, and API key management.
2. Detection pipeline with pluggable rules and ML model interface.
3. Background processing and alerting through Redis-backed workers.
4. Sensor/agent ingestion protocol and signed event payloads.
5. Dashboard, observability, deployment hardening, and end-to-end tests.

## Detection engine (v0.2)

Security events are evaluated automatically after ingestion by deterministic rules:

| Rule | Trigger | Severity |
| --- | --- | --- |
| `AUTH-001` | 5 failed authentication events from one source IP within 5 minutes | High |
| `NET-001` | 10 distinct destination ports probed from one source IP within 60 seconds | High |
| `MAL-001` | Explicit malware, ransomware, SQL injection, XSS, or unauthorized-access event types | High/Critical |

Generated alerts are grouped by rule and source IP while an alert remains open and active within a 15-minute cooldown. The alert occurrence count and latest evidence are updated instead of creating a new alert for every matching event.

### Detection endpoints

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/v1/detections/rules` | List active detection rules |
| GET | `/api/v1/detections/alerts` | List alerts; filter with `status` and/or `severity` |
| GET | `/api/v1/detections/alerts/{alert_id}` | Retrieve one alert |
| PATCH | `/api/v1/detections/alerts/{alert_id}` | Set status to `acknowledged` or `resolved` |

The detection engine is rule-based and explainable. It is not an AI/ML model and does not inspect raw network traffic by itself. It analyzes structured events submitted to the event-ingestion API. A trusted sensor or application integration must provide those events.

### Database migration

After starting PostgreSQL, apply the new alerts table migration:

```powershell
.\.venv\Scripts\python.exe -m alembic upgrade head
```

Run tests without Docker:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```
