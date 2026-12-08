"""Explainable, baseline-aware analytics for passive host connection telemetry.

This first version is deliberately advisory: it produces scored observations,
not automatic security alerts. It does not inspect payloads or initiate traffic.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.db.models import SecurityEvent


def _safe_text(value: Any, default: str) -> str:
    if value is None:
        return default
    text = str(value).strip()
    return text[:160] if text else default


def analyze_network_behavior(
    db: Session,
    *,
    now: datetime | None = None,
    lookback_minutes: int = 60,
    recent_minutes: int = 5,
) -> dict:
    """Summarize recent network activity and compare it with its own baseline."""
    if not 5 <= lookback_minutes <= 1440:
        raise ValueError("lookback_minutes must be between 5 and 1440")
    if not 1 <= recent_minutes < lookback_minutes:
        raise ValueError("recent_minutes must be at least 1 and less than lookback_minutes")

    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    start = now - timedelta(minutes=lookback_minutes)
    recent_start = now - timedelta(minutes=recent_minutes)
    statement = (
        select(SecurityEvent)
        .where(
            SecurityEvent.event_type == "network_connection",
            SecurityEvent.created_at >= start,
        )
        .order_by(SecurityEvent.created_at.desc())
        .limit(5000)
    )
    events = list(db.scalars(statement).all())

    groups: dict[tuple[str, str], list[SecurityEvent]] = defaultdict(list)
    for event in events:
        metadata = event.event_metadata or {}
        host = _safe_text(metadata.get("hostname"), "unknown-host")
        process = _safe_text(metadata.get("process_name"), "unknown-process")
        groups[(host, process)].append(event)

    profiles = []
    for (host, process), items in groups.items():
        recent = [
            item for item in items
            if _as_utc(item.created_at) >= recent_start
        ]
        baseline = [
            item for item in items
            if _as_utc(item.created_at) < recent_start
        ]
        destinations = {
            item.destination_ip for item in recent if item.destination_ip
        }
        ports = set()
        protocols = set()
        for item in recent:
            metadata = item.event_metadata or {}
            port = metadata.get("destination_port")
            if port is not None:
                try:
                    ports.add(int(port))
                except (TypeError, ValueError):
                    pass
            protocol = metadata.get("protocol")
            if protocol:
                protocols.add(str(protocol).lower())

        baseline_expected = len(baseline) / max(
            1, (lookback_minutes - recent_minutes) / recent_minutes
        )
        burst_ratio = (
            round(len(recent) / baseline_expected, 2)
            if baseline_expected > 0 else None
        )

        score = 0
        reasons = []
        if len(items) < 5:
            confidence = "low"
            status = "insufficient_data"
        else:
            confidence = "medium" if len(baseline) >= 5 else "low"
            status = "normal"

        if len(recent) >= 5 and len(baseline) >= 5 and burst_ratio is not None and burst_ratio >= 3:
            score += 35
            reasons.append(
                f"Connection volume is {burst_ratio}x the process's observed baseline rate."
            )
            status = "anomaly_candidate"

        if len(ports) >= 8:
            score += 20
            reasons.append(
                f"{len(ports)} distinct destination ports appeared in the recent window."
            )
            status = "anomaly_candidate"

        if len(destinations) >= 20:
            score += 15
            reasons.append(
                f"Connections reached {len(destinations)} distinct destination IPs in the recent window."
            )
            status = "anomaly_candidate"

        score = min(score, 100)
        risk = "elevated" if score >= 50 else "moderate" if score >= 25 else "low"
        if not reasons:
            reasons.append("No configured behavioural threshold was crossed.")

        latest = max((_as_utc(item.created_at) for item in items), default=now)
        profiles.append({
            "hostname": host,
            "process_name": process,
            "events_in_window": len(items),
            "recent_events": len(recent),
            "baseline_events": len(baseline),
            "baseline_expected_recent_events": round(baseline_expected, 2),
            "volume_ratio": burst_ratio,
            "unique_destinations_recent": len(destinations),
            "unique_destination_ports_recent": len(ports),
            "protocols_recent": sorted(protocols),
            "risk_score": score,
            "risk_level": risk,
            "status": status,
            "confidence": confidence,
            "reasons": reasons,
            "last_seen_at": latest.isoformat(),
        })

    profiles.sort(
        key=lambda profile: (
            profile["risk_score"],
            profile["recent_events"],
            profile["events_in_window"],
        ),
        reverse=True,
    )
    return {
        "window_minutes": lookback_minutes,
        "recent_window_minutes": recent_minutes,
        "events_analyzed": len(events),
        "profiles_analyzed": len(profiles),
        "truncated": len(events) == 5000,
        "method": "explainable heuristic with per-process historical baseline",
        "profiles": profiles,
        "notice": (
            "Advisory analytics only. A candidate is not proof of malicious activity. "
            "The first version uses connection metadata, not packet payloads or ML."
        ),
    }


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)
