from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, Index, String, Text, desc
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import TS, Base, CreatedAt, one_of
from app.models.telemetry import SEVERITIES

INCIDENT_STATUSES = (
    "open",
    "investigating",
    "containment_proposed",
    "contained",
    "eradication_proposed",
    "recovery",
    "closed",
)
CLASSIFICATIONS = (
    "credential_compromise",
    "malware",
    "phishing",
    "data_exfiltration",
    "web_attack",
    "insider_activity",
    "authorized_activity",
    "false_positive",
    "other",
)


class Incident(CreatedAt, Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint(one_of("severity", SEVERITIES), name="severity"),
        CheckConstraint(one_of("status", INCIDENT_STATUSES), name="status"),
        CheckConstraint(
            f"classification IS NULL OR {one_of('classification', CLASSIFICATIONS)}",
            name="classification",
        ),
        CheckConstraint(
            "status <> 'closed' OR (classification IS NOT NULL AND resolution_summary IS NOT NULL)",
            name="closed_complete",
        ),
        Index("ix_incidents_created", desc("created_at"), desc("id")),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(24), default="open", index=True)
    classification: Mapped[str | None] = mapped_column(String(32))
    assigned_to: Mapped[str | None] = mapped_column(String(64), index=True)
    created_by: Mapped[str] = mapped_column(String(64))
    resolution_summary: Mapped[str | None] = mapped_column(Text)
    first_event_at: Mapped[datetime | None] = mapped_column(TS)
    last_event_at: Mapped[datetime | None] = mapped_column(TS)
    updated_at: Mapped[datetime] = mapped_column(TS)
    contained_at: Mapped[datetime | None] = mapped_column(TS)
    closed_at: Mapped[datetime | None] = mapped_column(TS)
    is_simulated: Mapped[bool] = mapped_column(default=False)


class IncidentAlert(Base):
    __tablename__ = "incident_alerts"

    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True
    )
    # An alert belongs to at most one incident.
    alert_id: Mapped[int] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True, unique=True
    )
    linked_by: Mapped[str] = mapped_column(String(64))
    linked_at: Mapped[datetime] = mapped_column(TS)
    score: Mapped[int | None]
    # Score breakdown and the alert this one was matched with.
    reasons: Mapped[dict] = mapped_column(JSONB, default=dict)


class IncidentNote(CreatedAt, Base):
    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    author: Mapped[str] = mapped_column(String(64))
    body: Mapped[str] = mapped_column(Text)


class InvestigationEvidence(CreatedAt, Base):
    __tablename__ = "investigation_evidence"

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    event_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_events.id", ondelete="SET NULL")
    )
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    added_by: Mapped[str] = mapped_column(String(64))


class ResponseAction(CreatedAt, Base):
    """Checklist items and simulated response steps. Nothing here touches a real system."""

    __tablename__ = "response_actions"
    __table_args__ = (
        CheckConstraint(
            one_of("state", ("proposed", "approved", "simulated", "rejected")), name="state"
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    action_type: Mapped[str] = mapped_column(String(48))
    target: Mapped[str] = mapped_column(String(255), default="")
    rationale: Mapped[str] = mapped_column(Text, default="")
    state: Mapped[str] = mapped_column(String(16), default="proposed")
    decided_by: Mapped[str | None] = mapped_column(String(64))
    decided_at: Mapped[datetime | None] = mapped_column(TS)
