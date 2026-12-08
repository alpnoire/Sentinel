from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.security import require_analyst, require_ingest
from backend.app.db.database import get_db
from backend.app.db.models import SecurityEvent
from backend.app.schemas.security_event import SecurityEventCreate, SecurityEventRead
from backend.app.services.detection_engine import evaluate_event
from backend.app.services.sensor_auth import verify_sensor_signature

router = APIRouter()


def _store_event(payload: SecurityEventCreate, db: Session):
    event = SecurityEvent(**payload.model_dump())
    db.add(event)
    db.commit()
    db.refresh(event)
    evaluate_event(db, event)
    return event


@router.post(
    "/events",
    response_model=SecurityEventRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_ingest)],
)
def create_security_event(
    payload: SecurityEventCreate,
    db: Session = Depends(get_db),
):
    return _store_event(payload, db)


@router.post(
    "/events/sensor",
    response_model=SecurityEventRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_ingest), Depends(verify_sensor_signature)],
)
def create_signed_sensor_event(
    payload: SecurityEventCreate,
    db: Session = Depends(get_db),
):
    """Accept host-sensor telemetry only when its HMAC signature is valid and fresh."""
    return _store_event(payload, db)


@router.get(
    "/events",
    response_model=list[SecurityEventRead],
    dependencies=[Depends(require_analyst)],
)
def list_security_events(
    severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    statement = select(SecurityEvent)
    if severity:
        statement = statement.where(SecurityEvent.severity == severity)
    statement = statement.order_by(SecurityEvent.created_at.desc()).offset(offset).limit(limit)
    return list(db.scalars(statement).all())


@router.get(
    "/events/{event_id}",
    response_model=SecurityEventRead,
    dependencies=[Depends(require_analyst)],
)
def get_security_event(event_id: int, db: Session = Depends(get_db)):
    event = db.get(SecurityEvent, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Security event not found")
    return event
