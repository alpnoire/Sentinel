import ipaddress
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


Severity = Literal["low", "medium", "high", "critical"]


class SecurityEventCreate(BaseModel):
    event_type: str = Field(min_length=2, max_length=100)
    source_ip: str | None = None
    destination_ip: str | None = None
    severity: Severity = "low"
    description: str = Field(min_length=3, max_length=5000)
    event_metadata: dict | None = None

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_address(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError("Must be a valid IPv4 or IPv6 address") from exc

    @field_validator("event_type", "description")
    @classmethod
    def strip_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Value must not be blank")
        return value


class SecurityEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_type: str
    source_ip: str | None
    destination_ip: str | None
    severity: Severity
    description: str
    event_metadata: dict | None
    created_at: datetime
