# Sentinel X

Sentinel X is the backend foundation for an AI-assisted cybersecurity monitoring platform. This repository currently provides a FastAPI service, PostgreSQL persistence for security events, Redis connectivity utilities, and database migrations.

> Current scope: authenticated event ingestion, role-based API access, Redis-backed rate limiting, deterministic threat detection, alert management, passive host telemetry, network behaviour analytics, and an experimental offline ML flow-classification pipeline are implemented. Live sensor-to-ML flow integration and a management dashboard remain planned.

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
\.\.venv\Scripts\python.exe -m pytest -q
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
\.\.venv\Scripts\python.exe -m alembic upgrade head
```

Run tests without Docker:

```powershell
\.\.venv\Scripts\python.exe -m pytest -q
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


## Passive host network sensor (v0.4)

Sentinel X now includes a separate host sensor under `sensor/`. It passively reads the operating system's visible TCP/UDP connection table with psutil. It does not scan, probe, block, or alter network traffic.

### Run on Windows

From the repository root, install the updated dependencies and run:

```powershell
\.\.venv\Scripts\python.exe -m pip install -r requirements.txt
\.\.venv\Scripts\python.exe -m sensor.main --once
\.\.venv\Scripts\python.exe -m sensor.main --interval 3
```

Run the terminal as Administrator if Windows restricts visibility into process/network connection details. The sensor uses the existing `SENTINEL_INGEST_API_KEY` from the local `.env`; the key is never stored in source code. By default it sends to `http://127.0.0.1:8000`. Override the endpoint with `--api-url` or `SENTINEL_API_URL`.

The sensor emits one event when a new connection tuple appears. Events include process name/PID when accessible, protocol, local and remote ports, connection state, host name, and observation time. Duplicate connections are suppressed while they remain active. If the API is unavailable, events are queued in `sensor/data/pending_events.jsonl` and replayed when connectivity returns. The spool contains network metadata and should be treated as operational security data; it is ignored by Git.

Use `--no-send` for a local observation-only run. Use `--once` for a single snapshot. This is a first sensor milestone, not a full packet-inspection engine: it sees connection metadata exposed by the OS, not packet payloads, and short-lived connections between polling intervals may be missed.

Sensor tests:

```powershell
\.\.venv\Scripts\python.exe -m pytest sensor/tests -q
```


## Network Behaviour Analysis (v0.5)

The first Network Behaviour Analysis Engine is now available for passive host-connection telemetry. It groups observations by hostname and process, compares the latest five-minute activity window with that process's preceding historical activity, and reports explainable indicators such as connection-volume bursts, destination fan-out, and destination-port diversity.

### Network behaviour endpoint

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/v1/analytics/network-behavior` | Summarize per-process network behaviour and anomaly candidates |

Optional query parameters:

- `window_minutes`: historical window from 5 to 1440 minutes (default 60).
- `recent_minutes`: recent comparison window, at least 1 and smaller than the historical window (default 5).

The endpoint requires the analyst or admin API role. Results include event counts, baseline rate, volume ratio, distinct destinations and ports, a risk score, confidence, and human-readable reasons. The initial engine is deliberately advisory: it does not automatically create alerts, and an anomaly candidate is not proof of malicious activity. Profiles with too little history are marked `insufficient_data`. No database migration is required.

This is an explainable heuristic baseline, not machine learning. The next phase will validate feature quality and thresholds against a labelled dataset before introducing a trained model.
## Offline ML pipeline (v0.6)

Sentinel X includes an offline binary flow-classification pipeline under ml/. It is designed for CIC-IDS2017-style CSV files containing a Label column. It maps BENIGN to class 0 and all other non-empty labels to class 1 (attack), normalizes headers, removes IP/flow identifiers and source ports, converts usable flow measurements to numeric values, handles infinite/missing values, and takes a bounded per-file sample so the complete dataset need not be loaded into RAM.

### Dataset source and citation

Use the official Canadian Institute for Cybersecurity / University of New Brunswick CIC-IDS2017 page: https://www.unb.ca/cic/datasets/ids-2017.html. Download the MachineLearningCSV.zip flow-feature CSV archive only. Do not download the multi-day PCAP captures for this first ML milestone; they are much larger and are not needed for CSV-based training. Extract the CSV files under datasets/CICIDS2017/.

The official page states that the labelled flow CSVs are publicly available for researchers and requests citation of the original paper. Do not assume this grants unrestricted commercial redistribution or use. Verify terms for uses beyond research. Cite: Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," ICISSP, 2018.

### Inspect before training

Run: .\.venv\Scripts\python.exe -m ml.inspect --data .\datasets\CICIDS2017 --output .\artifacts\dataset_audit.json

The audit reports each CSV's row count, normalized column count, label distribution, and duplicate normalized headers. Review it before fitting a model.

### Train and evaluate

Run: .\.venv\Scripts\python.exe -m pip install -r requirements.txt
Then: .\.venv\Scripts\python.exe -m ml.train --data .\datasets\CICIDS2017 --output .\artifacts\sentinel_x_flow_model.joblib

The training command prefers a file-held-out test split to reduce leakage between rows from the same source CSV. If no valid file-level split contains both classes in train and test, it reports and uses a stratified row-level fallback. Metrics include attack precision/recall/F1, balanced accuracy, confusion matrix, and false-positive rate. Because sampling is balanced independently per class and source file, precision reflects the sampled class mix and must be recalibrated on representative traffic before operational use. Model and metrics are written under artifacts/, which is excluded from Git.

### Score another flow CSV

Run: .\.venv\Scripts\python.exe -m ml.predict --model .\artifacts\sentinel_x_flow_model.joblib --input .\datasets\CICIDS2017\some-flows.csv --output .\artifacts\predictions.csv

This model operates on CICFlowMeter-style flow features. It is not yet connected to the passive host sensor, which currently emits connection metadata rather than aggregated flow statistics. A separate feature-aggregation layer and validation against real sensor observations are required before enabling live ML alerts. Treat benchmark scores as dataset-specific, not proof of production detection performance.

### Strict model comparison and experimental candidate

The additional `GeneratedLabelledFlows.zip` archive is stored separately under `datasets/CICIDS2017_GeneratedLabelledFlows/`. Its MD5 checksum was verified against the accompanying checksum file before extraction. The archive contains eight CSVs and some rows with missing labels; the loader excludes missing labels rather than treating them as attacks.

Run strict leave-one-source-file-out comparison:

```powershell
.\.venv\Scripts\python.exe -m ml.evaluate --data .\datasets\CICIDS2017_GeneratedLabelledFlows --output .\artifacts\group_cv_threshold_diagnostics.json --max-rows-per-class-per-file 10000
```

This evaluates Random Forest, Extra Trees, HistGradientBoosting, and class-weighted HistGradientBoosting. Every evaluated fold holds out an entire CSV file. Monday is skipped because it contains benign traffic only. The threshold sweep is diagnostic; do not select a production threshold from the same held-out test folds.

The first strict comparison showed HistGradientBoosting ranking attacks better than the two random-forest variants. Class-weighted HistGradientBoosting had macro mean average precision 0.745 and ROC AUC 0.914 across seven held-out files. At the default 0.5 threshold, macro mean attack recall was 0.261 and false-positive rate 0.016. At 0.05, diagnostic macro mean recall rose to 0.353 with a 0.028 false-positive rate. Performance varied sharply by held-out capture: DDoS and WebAttack folds were substantially easier than PortScan, Bot, FTP/SSH Patator, and the tiny Infiltration sample. This is evidence of dataset/capture shift, not proof of general zero-day detection.

Fit the experimental class-weighted HistGradientBoosting candidate on the bounded sample from all source files:

```powershell
.\.venv\Scripts\python.exe -m ml.train_candidate --data .\datasets\CICIDS2017_GeneratedLabelledFlows --output .\artifacts\sentinel_x_flow_model_hgb_balanced.joblib
```

The candidate keeps a conservative 0.5 decision threshold by default. You can inspect alternate thresholds offline with `ml.predict --threshold`, but threshold changes must be calibrated against independent representative validation traffic before operational alerting. The original Random Forest artifact is retained for comparison. Neither model is connected to the live sensor.

Audit feature reliance and capture-to-capture feature shifts:

```powershell
.\.venv\Scripts\python.exe -m ml.feature_audit --data .\datasets\CICIDS2017_GeneratedLabelledFlows --output .\artifacts\feature_audit.json
```

The audit fits class-weighted HistGradientBoosting on all but one source CSV at a time, then computes permutation importance on a bounded sample from the held-out CSV. It reports the most influential features and their median shifts relative to training data. Importance is model reliance, not proof that a feature causes an attack or generalization failure.

## Accuracy-first ML track (v0.7)

The quick baseline is retained for comparison, but the preferred research path is now a slower full-data CatBoost pipeline. It uses the cleaner `MachineLearningCSV` archive, preserves the natural benign/attack prevalence (no per-file class balancing or fixed-size class reservoir), and trains with class weighting rather than artificially changing the test distribution.

The accuracy-first command performs:
1. Full chunked ingestion of all labelled rows, with duplicate normalized columns removed and IP/flow identifiers/source ports/timestamps excluded from model features.
2. A grouped train/validation/test split where all flows from the same source CSV and timestamp minute stay together. The held-out test set is not used for tuning or threshold selection.
3. Optuna TPE search over CatBoost depth, learning rate, regularization, sampling and border parameters. Each trial uses early stopping against validation data and optimizes average precision.
4. A validation-only threshold selection that maximizes attack F1 subject to a configurable false-positive-rate ceiling (default 1%).
5. Final refit on train + validation, followed by one evaluation on the untouched grouped test set and per-source-file reporting.

Run the longer experiment:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m ml.accuracy_pipeline --data .\datasets\CICIDS2017 --output .\artifacts\sentinel_x_accuracy_catboost.joblib --trials 12 --iterations 1600 --max-fpr 0.01
```

This experiment is intentionally compute-intensive. On the available 16 GB machine, close memory-heavy applications before starting. It can take substantially longer than the baseline. Increase trials to 20 or 30 only after the first run completes cleanly.

Do not optimize raw accuracy alone: a classifier that predicts every flow as benign can look accurate on an imbalanced dataset while missing attacks. The primary tuning metric is average precision; final reporting includes attack precision/recall/F1, balanced accuracy, ROC-AUC, and false-positive rate. The threshold is chosen on validation data under the stated FPR budget.

CICIDS2017 still has important limitations: a few attack families have very small sample counts (for example, Infiltration and Heartbleed), and this benchmark is not an independent real-world capture. A strong score here is not evidence of zero-day detection or production readiness. The trained flow model is still separate from the passive host sensor until a compatible flow aggregation layer is implemented and validated.


See [`docs/ML_MODEL_CARD.md`](docs/ML_MODEL_CARD.md) for the model's intended use, evaluation design, operational safeguards, and known limitations. The `ml.predict` command supports both the original baseline bundle and the accuracy-first CatBoost bundle.
## Signed sensor ingestion (v0.8)

The host sensor now sends telemetry through a dedicated signed endpoint, `POST /api/v1/events/sensor`. Each delivery uses HMAC-SHA256 with the ingest API key and covers the exact JSON body, a timestamp, and a fresh nonce. The API rejects invalid signatures, requests older than five minutes, and previously used nonces. Redis reserves accepted nonces for ten minutes; if Redis is unavailable, sensor ingestion fails closed.

The sensor creates a new signature for every send attempt, including events replayed from its offline JSONL spool. Existing trusted integrations can continue using `POST /api/v1/events`. HMAC protects integrity and authenticity but does not encrypt data, so use HTTPS outside localhost.

See [docs/SENSOR_INGESTION_V0.8.md](docs/SENSOR_INGESTION_V0.8.md) for the protocol details and security boundary.


The signed sensor endpoint is separate from the general event-ingestion route. Host sensor v0.2.0 uses this signed endpoint automatically; no manual signing step is required.
