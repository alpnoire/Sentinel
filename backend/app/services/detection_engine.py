from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.db.models import SecurityAlert, SecurityEvent


BRUTE_FORCE_EVENT_TYPES = (
    "login_failed",
    "failed_login",
    "authentication_failure",
    "auth_failure",
)
PORT_PROBE_EVENT_TYPES = (
    "connection_attempt",
    "network_connection",
    "port_probe",
)

RULES = [
    {
        "id": "AUTH-001",
        "name": "Brute-force login detection",
        "description": "Triggers after 5 failed authentication events from one source IP within 5 minutes.",
        "severity": "high",
    },
    {
        "id": "NET-001",
        "name": "Port-scan detection",
        "description": "Triggers after 10 distinct destination ports are probed by one source IP within 60 seconds.",
        "severity": "high",
    },
    {
        "id": "MAL-001",
        "name": "Known malicious activity",
        "description": "Raises an alert for explicitly reported malware, ransomware, exploitation, or unauthorized access events.",
        "severity": "critical",
    },
]

DIRECT_THREAT_TYPES = {
    "malware_detected": ("MAL-001", "Malware detected", "critical"),
    "ransomware_detected": ("MAL-001", "Ransomware activity detected", "critical"),
    "sql_injection_attempt": ("MAL-001", "SQL injection attempt", "high"),
    "xss_attempt": ("MAL-001", "Cross-site scripting attempt", "high"),
    "unauthorized_access": ("MAL-001", "Unauthorized access detected", "high"),
}

ALERT_COOLDOWN = timedelta(minutes=15)


def _upsert_alert(
    db: Session,
    *,
    rule_id: str,
    title: str,
    severity: str,
    description: str,
    event: SecurityEvent,
    evidence: dict,
) -> SecurityAlert:
    now = datetime.now(timezone.utc)
    existing = db.scalar(
        select(SecurityAlert)
        .where(
            SecurityAlert.rule_id == rule_id,
            SecurityAlert.source_ip == event.source_ip,
            SecurityAlert.status == "open",
            SecurityAlert.last_seen_at >= now - ALERT_COOLDOWN,
        )
        .order_by(SecurityAlert.last_seen_at.desc())
        .limit(1)
    )

    if existing:
        existing.occurrence_count += 1
        existing.last_seen_at = now
        existing.event_id = event.id
        existing.evidence = evidence
        if severity == "critical" or (
            severity == "high" and existing.severity == "medium"
        ):
            existing.severity = severity
        return existing

    alert = SecurityAlert(
        rule_id=rule_id,
        title=title,
        severity=severity,
        status="open",
        description=description,
        source_ip=event.source_ip,
        event_id=event.id,
        evidence=evidence,
        occurrence_count=1,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.add(alert)
    return alert


def evaluate_event(db: Session, event: SecurityEvent) -> list[SecurityAlert]:
    """Evaluate a persisted event against deterministic, explainable rules."""
    event_type = event.event_type.strip().lower()
    detected: list[SecurityAlert] = []
    now = datetime.now(timezone.utc)

    if event.source_ip and event_type in BRUTE_FORCE_EVENT_TYPES:
        window_start = now - timedelta(minutes=5)
        count = db.scalar(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.event_type.in_(BRUTE_FORCE_EVENT_TYPES),
                SecurityEvent.created_at >= window_start,
            )
        ) or 0

        if count >= 5:
            detected.append(
                _upsert_alert(
                    db,
                    rule_id="AUTH-001",
                    title="Possible brute-force login attack",
                    severity="high",
                    description=(
                        f"{count} failed authentication events from "
                        f"{event.source_ip} within 5 minutes."
                    ),
                    event=event,
                    evidence={"failed_attempts": count, "window_seconds": 300},
                )
            )

    if event.source_ip and event_type in PORT_PROBE_EVENT_TYPES:
        window_start = now - timedelta(seconds=60)
        recent_events = db.scalars(
            select(SecurityEvent).where(
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.event_type.in_(PORT_PROBE_EVENT_TYPES),
                SecurityEvent.created_at >= window_start,
            )
        ).all()
        ports = set()
        for item in recent_events:
            metadata = item.event_metadata or {}
            port = metadata.get("destination_port", metadata.get("port"))
            if port is not None:
                try:
                    ports.add(int(port))
                except (TypeError, ValueError):
                    continue

        if len(ports) >= 10:
            detected.append(
                _upsert_alert(
                    db,
                    rule_id="NET-001",
                    title="Possible network port scan",
                    severity="high",
                    description=(
                        f"{len(ports)} distinct destination ports probed by "
                        f"{event.source_ip} within 60 seconds."
                    ),
                    event=event,
                    evidence={
                        "distinct_ports": sorted(ports),
                        "port_count": len(ports),
                        "window_seconds": 60,
                    },
                )
            )

    direct_rule = DIRECT_THREAT_TYPES.get(event_type)
    if direct_rule:
        rule_id, title, severity = direct_rule
        detected.append(
            _upsert_alert(
                db,
                rule_id=rule_id,
                title=title,
                severity=severity,
                description=event.description,
                event=event,
                evidence={
                    "reported_event_type": event.event_type,
                    "reported_severity": event.severity,
                    "metadata": event.event_metadata or {},
                },
            )
        )

    if detected:
        db.commit()
        for alert in detected:
            db.refresh(alert)

    return detected
