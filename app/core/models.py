from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from pydantic import BaseModel, Field


class Severity(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class InsiderAlert(BaseModel):
    id: str
    ts: datetime

    severity: Severity
    title: str
    rule: str

    user: str = Field(..., description="User involved")
    host: str = Field(..., description="Host involved")
    source_ip: str | None = None

    technique: str | None = Field(None, description="MITRE-ish technique label")
    action: str = Field(..., description="What happened")
    status: str = Field("open", description="open|triaged|closed")

    risk_score: int = Field(0, ge=0, le=100)


class Stats(BaseModel):
    total_alerts: int
    open_alerts: int
    by_severity: dict[Severity, int]


class WsEvent(BaseModel):
    type: str
    payload: dict
