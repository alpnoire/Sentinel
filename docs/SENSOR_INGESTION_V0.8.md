# Sentinel X v0.8: Signed Sensor Ingestion

## What changed
- Host sensor events now use a dedicated `POST /api/v1/events/sensor` endpoint.
- Every sensor request is signed with HMAC-SHA256 using the ingest API key.
- The signature covers the exact request body, a Unix timestamp, and a unique nonce.
- The API rejects stale requests (outside a five-minute window), invalid signatures, and replayed nonces.
- Redis stores accepted nonces for ten minutes. If Redis is unavailable, signed ingestion fails closed with HTTP 503.
- The existing `POST /api/v1/events` endpoint remains available for trusted integrations and manual event submission.

## Request headers
- `X-API-Key`: ingest API key.
- `X-Sentinel-Timestamp`: Unix timestamp in seconds.
- `X-Sentinel-Nonce`: unique random nonce for this attempt.
- `X-Sentinel-Signature`: lowercase hexadecimal HMAC-SHA256.

The signed message is:

```text
timestamp + "." + nonce + "." + exact_request_body_bytes
```

The sensor generates a fresh timestamp, nonce, and signature for every delivery attempt, including events replayed from its local spool. Do not reuse signatures or nonces.

## Security boundary
HMAC provides message integrity and proof of possession of the shared ingest key. It does not encrypt telemetry; use HTTPS whenever traffic leaves the local machine. The API key remains the credential and should be rotated if exposed. Redis-backed nonce storage is required for replay protection across API workers.

## Verification
Run the complete test suite:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```
