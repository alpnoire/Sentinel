from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


AlertStatus = Literal["open", "acknowledged", "resolved"]


class SecurityAlertRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_id: str
    title: str
    severity: str
    status: AlertStatus
    description: str
    source_ip: str | None
    event_id: int
    evidence: dict
    occurrence_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime


class SecurityAlertStatusUpdate(BaseModel):
    status: AlertStatus
