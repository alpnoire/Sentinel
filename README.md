# Sentinel X

Sentinel X is the backend foundation for an AI-assisted cybersecurity monitoring platform. This repository currently provides a FastAPI service, PostgreSQL persistence for security events, Redis connectivity utilities, and database migrations.

> Current scope: authenticated event ingestion, role-based API access, Redis-backed rate limiting, deterministic threat detection, and alert management are implemented. AI/ML classification and a management dashboard are planned.

## Features

- FastAPI application with versioned API routes.
- PostgreSQL-backed security event storage using SQLAlchemy.
- Alembic migration for the `security_events` table.
- Redis client utility for future caching and queue-based processing.
- Input validation for event severity and IP addresses.
- API-key authentication with admin, analyst, and ingest roles.
- Redis-backed per-key rate limiting.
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

The API is available at http://127.0.0.1:8000. Interactive documentation is at http://127.0.0.1:8000/docs. Use the **Authorize** button in Swagger UI and provide the `X-API-Key` value from your local `.env` file.

## API

All versioned routes use the `/api/v1` prefix.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/` | Basic service information |
| GET | `/api/v1/health` | Application liveness check |
| POST | `/api/v1/events` | Ingest a security event |
| GET | `/api/v1/events` | List events, optionally filtered by severity |
| GET | `/api/v1/events/{event_id}` | Retrieve one event |
| GET | `/api/v1/detections/rules` | List detection rules |
| GET | `/api/v1/detections/alerts` | List alerts |
| GET | `/api/v1/detections/alerts/{alert_id}` | Retrieve one alert |
| PATCH | `/api/v1/detections/alerts/{alert_id}` | Update alert status |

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
- All event and detection routes require an `X-API-Key`. Three roles are supported: `admin` can ingest, read, and update alerts; `analyst` can read events, rules, and alerts; `ingest` can submit events only. The root and liveness endpoints remain public.
- API keys are stored only in the local `.env` file. The repository contains placeholders in `.env.example`; never commit real keys. Rotate a key by replacing its value in `.env` and restarting the API.
- Redis enforces a configurable per-key limit (`API_RATE_LIMIT_PER_MINUTE`, default 120 requests per minute). If Redis is unavailable, authenticated API requests fail closed with HTTP 503 rather than bypassing rate limiting.
- This is a development security baseline, not production certification. Before public deployment, add TLS, durable audit logging, key revocation/rotation workflow, monitoring, backups, and deployment hardening. Keep the API bound to trusted interfaces.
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


## Authentication and authorization (v0.3)

Set three independent, high-entropy values in `.env`:

- `SENTINEL_ADMIN_API_KEY`
- `SENTINEL_ANALYST_API_KEY`
- `SENTINEL_INGEST_API_KEY`

The local development `.env` has been provisioned with unique random values. Do not paste these values into source code, screenshots, issue trackers, or Git. Swagger UI accepts the key through its **Authorize** dialog. API clients send it as `X-API-Key`.

| Role | Submit events | Read events/rules/alerts | Change alert status |
| --- | --- | --- | --- |
| `admin` | Yes | Yes | Yes |
| `analyst` | No | Yes | No |
| `ingest` | Yes | No | No |

Redis applies a fixed 60-second per-key counter. The default limit is 120 requests per minute and can be changed with `API_RATE_LIMIT_PER_MINUTE`. Missing or invalid keys receive HTTP 401; insufficient role permissions receive HTTP 403; rate-limit excess receives HTTP 429; Redis unavailability receives HTTP 503.
