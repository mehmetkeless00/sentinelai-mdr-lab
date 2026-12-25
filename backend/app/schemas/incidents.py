from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.alerts import AlertOut
from app.schemas.common import AuditOut, In, Line, NoteOut, Out, Prose

IncidentStatus = Literal["open", "investigating", "containment_proposed", "contained",
                         "eradication_proposed", "recovery", "closed"]
Classification = Literal["credential_compromise", "malware", "phishing", "data_exfiltration",
                         "web_attack", "insider_activity", "authorized_activity",
                         "false_positive", "other"]
ActionType = Literal["host_isolation_review", "account_disable_review", "credential_reset",
                     "log_review", "network_indicator_review", "escalate"]


class IncidentOut(Out):
    id: int
    title: str
    severity: str
    status: str
    classification: str | None
    assigned_to: str | None
    created_by: str
    resolution_summary: str | None
    first_event_at: datetime | None
    last_event_at: datetime | None
    created_at: datetime
    updated_at: datetime
    contained_at: datetime | None
    closed_at: datetime | None
    is_simulated: bool


class IncidentRow(IncidentOut):
    alert_count: int


class IncidentCreate(In):
    title: Line
    alert_ids: list[int] = Field(min_length=1, max_length=100)


class IncidentUpdate(In):
    status: IncidentStatus | None = None
    classification: Classification | None = None
    resolution_summary: Prose | None = None
    assigned_to: Line | None = None
    title: Line | None = None


class LinkIn(In):
    alert_id: int


class EvidenceIn(In):
    title: Line
    description: str = Field(default="", max_length=5000, pattern=r"^[^\x00]*$")
    event_id: int | None = None


class EvidenceOut(Out):
    id: int
    title: str
    description: str
    event_id: int | None
    added_by: str
    created_at: datetime


class ActionIn(In):
    action_type: ActionType
    target: Line
    rationale: Prose


class ActionDecision(In):
    state: Literal["approved", "simulated", "rejected"]


class ActionOut(Out):
    id: int
    action_type: str
    target: str
    rationale: str
    state: str
    decided_by: str | None
    decided_at: datetime | None
    created_at: datetime


class LinkedAlert(AlertOut):
    link_score: int | None
    link_reasons: dict
    linked_by: str
    tactics: list[str]


class TimelineItem(BaseModel):
    at: datetime
    kind: Literal["event", "alert", "action", "note"]
    title: str
    detail: str = ""
    ref_id: int | None = None
    severity: str | None = None


class IncidentDetail(IncidentOut):
    alerts: list[LinkedAlert]
    affected_assets: list[dict]
    affected_identities: list[str]
    techniques: list[dict]
    allowed_transitions: list[str]
    evidence: list[EvidenceOut]
    actions: list[ActionOut]
    notes: list[NoteOut]
    timeline: list[TimelineItem]
    history: list[AuditOut]
    caveat: str
