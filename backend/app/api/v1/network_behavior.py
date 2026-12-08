from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.app.core.security import require_analyst
from backend.app.db.database import get_db
from backend.app.services.network_behavior import analyze_network_behavior

router = APIRouter()


@router.get(
    "/network-behavior",
    dependencies=[Depends(require_analyst)],
    summary="Analyze recent host network behaviour",
)
def get_network_behavior(
    window_minutes: int = Query(default=60, ge=5, le=1440),
    recent_minutes: int = Query(default=5, ge=1, le=60),
    db: Session = Depends(get_db),
):
    if recent_minutes >= window_minutes:
        raise HTTPException(
            status_code=422,
            detail="recent_minutes must be smaller than window_minutes",
        )
    return analyze_network_behavior(
        db,
        lookback_minutes=window_minutes,
        recent_minutes=recent_minutes,
    )
