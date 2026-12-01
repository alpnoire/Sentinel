from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.security import require_admin, require_analyst
from backend.app.db.database import get_db
from backend.app.db.models import SecurityAlert
from backend.app.schemas.security_alert import (
    SecurityAlertRead,
    SecurityAlertStatusUpdate,
)
from backend.app.services.detection_engine import RULES

router = APIRouter()


@router.get("/rules", dependencies=[Depends(require_analyst)])
def list_detection_rules():
    return {"rules": RULES}


@router.get("/alerts", response_model=list[SecurityAlertRead], dependencies=[Depends(require_analyst)])
def list_alerts(
    status: str | None = Query(default=None, pattern="^(open|acknowledged|resolved)$"),
    severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    statement = select(SecurityAlert)
    if status:
        statement = statement.where(SecurityAlert.status == status)
    if severity:
        statement = statement.where(SecurityAlert.severity == severity)
    statement = (
        statement.order_by(SecurityAlert.last_seen_at.desc())
        .offset(offset)
        .limit(limit)
    )
    return list(db.scalars(statement).all())


@router.get("/alerts/{alert_id}", response_model=SecurityAlertRead, dependencies=[Depends(require_analyst)])
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Security alert not found")
    return alert


@router.patch("/alerts/{alert_id}", response_model=SecurityAlertRead, dependencies=[Depends(require_admin)])
def update_alert_status(
    alert_id: int,
    payload: SecurityAlertStatusUpdate,
    db: Session = Depends(get_db),
):
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Security alert not found")
    alert.status = payload.status
    db.commit()
    db.refresh(alert)
    return alert
