from datetime import datetime
from typing import Literal

from pydantic import BaseModel, model_validator

from app.schemas.common import AuditOut, In, Line, NoteOut, Out, Prose
from app.schemas.events import EventOut

Status = Literal["new", "in_progress", "escalated", "resolved"]
Disposition = Literal["true_positive", "false_positive", "benign_true_positive"]


class AlertOut(Out):
    id: int
    rule_id: str
    rule_version: int
    title: str
    severity: str
    confidence: int
    status: str
    disposition: str | None
    resolution_reason: str | None
    assigned_to: str | None
    hostname: str | None
    username: str | None
    source_ip: str | None
    destination_ip: str | None
    event_count: int
    occurrences: int
    first_event_at: datetime
    last_event_at: datetime
    created_at: datetime
    updated_at: datetime
    acknowledged_at: datetime | None
    resolved_at: datetime | None
    detection_latency_ms: int | None
    is_simulated: bool


class AlertUpdate(In):
    status: Status | None = None
    disposition: Disposition | None = None
    resolution_reason: Prose | None = None
    # An empty string is not accepted; send null to unassign.
    assigned_to: Line | None = None

    @model_validator(mode="after")
    def _verdict(self) -> "AlertUpdate":
        if self.status == "resolved" and not (self.disposition and self.resolution_reason):
            raise ValueError("resolving an alert needs a disposition and a resolution_reason")
        if self.status != "resolved" and (self.disposition or self.resolution_reason):
            raise ValueError("a disposition can only be set together with status=resolved")
        return self


class IncidentRef(BaseModel):
    id: int
    title: str
    status: str
    severity: str
    score: int | None
    reasons: dict


class AlertDetail(AlertOut):
    explanation: dict
    entities: dict
    priority: dict
    rule: dict
    techniques: list[dict]
    events: list[EventOut]
    context_events: list[EventOut]
    indicators: list[dict]
    related_alerts: list[AlertOut]
    incident: IncidentRef | None
    asset: dict | None
    notes: list[NoteOut]
    history: list[AuditOut]
