"""Authenticated event transport with durable retry spool and signed sensor requests."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class EventTransport:
    def __init__(self, api_url: str, api_key: str, spool_path: Path):
        self.api_url = api_url.rstrip("/") + "/api/v1/events/sensor"
        self.api_key = api_key
        self.spool_path = spool_path
        self.spool_path.parent.mkdir(parents=True, exist_ok=True)

    def _post(self, event: dict) -> str:
        body = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        timestamp = str(int(time.time()))
        nonce = uuid.uuid4().hex
        signed_message = timestamp.encode() + b"." + nonce.encode() + b"." + body
        signature = hmac.new(
            self.api_key.encode("utf-8"), signed_message, hashlib.sha256
        ).hexdigest()
        request = Request(
            self.api_url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-API-Key": self.api_key,
                "X-Sentinel-Timestamp": timestamp,
                "X-Sentinel-Nonce": nonce,
                "X-Sentinel-Signature": signature,
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=3) as response:
                return "sent" if 200 <= response.status < 300 else "retry"
        except HTTPError as exc:
            if exc.code in (408, 425, 429) or exc.code >= 500:
                return "retry"
            print(f"[transport] Event permanently rejected (HTTP {exc.code}); not queued. Check API key, signature, role, and payload.")
            return "rejected"
        except (URLError, TimeoutError, OSError):
            return "retry"

    def _spool(self, event: dict) -> None:
        with self.spool_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, separators=(",", ":")) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def flush(self) -> int:
        if not self.spool_path.exists():
            return 0
        try:
            lines = self.spool_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return 0
        remaining = []
        sent = 0
        for index, line in enumerate(lines):
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            result = self._post(event)
            if result == "sent":
                sent += 1
            elif result == "retry":
                remaining.extend(lines[index:])
                break
        if remaining:
            self.spool_path.write_text("\n".join(remaining) + "\n", encoding="utf-8")
        else:
            self.spool_path.unlink(missing_ok=True)
        return sent

    def send(self, event: dict) -> str:
        result = self._post(event)
        if result == "retry":
            self._spool(event)
        return result
