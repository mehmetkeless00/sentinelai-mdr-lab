from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, Index, String, Text, desc, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import TS, Base, CreatedAt, one_of
from app.models.telemetry import SEVERITIES

ALERT_STATUSES = ("new", "in_progress", "escalated", "resolved")
DISPOSITIONS = ("true_positive", "false_positive", "benign_true_positive")


class DetectionRule(CreatedAt, Base):
    __tablename__ = "detection_rules"
    __table_args__ = (CheckConstraint(one_of("severity", SEVERITIES), name="severity"),)

    rule_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(160))
    rule_type: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[int]
    enabled: Mapped[bool] = mapped_column(default=True)
    version: Mapped[int] = mapped_column(default=1)
    # Full validated definition (app.detection.schema.RuleDefinition).
    definition: Mapped[dict] = mapped_column(JSONB)
    updated_at: Mapped[datetime] = mapped_column(TS)
    # Hash of the shipped YAML, so a restart does not overwrite analyst tuning.
    source_hash: Mapped[str] = mapped_column(String(64), default="")


class RuleVersion(CreatedAt, Base):
    __tablename__ = "rule_versions"

    rule_id: Mapped[str] = mapped_column(
        ForeignKey("detection_rules.rule_id", ondelete="CASCADE"), primary_key=True
    )
    version: Mapped[int] = mapped_column(primary_key=True)
    definition: Mapped[dict] = mapped_column(JSONB)
    changed_by: Mapped[str] = mapped_column(String(64))
    change_note: Mapped[str] = mapped_column(Text, default="")


class Alert(CreatedAt, Base):
    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(one_of("severity", SEVERITIES), name="severity"),
        CheckConstraint(one_of("status", ALERT_STATUSES), name="status"),
        CheckConstraint(
            f"disposition IS NULL OR {one_of('disposition', DISPOSITIONS)}", name="disposition"
        ),
        # A verdict exists exactly when the alert is resolved.
        CheckConstraint("(status = 'resolved') = (disposition IS NOT NULL)", name="verdict"),
        CheckConstraint("confidence BETWEEN 0 AND 100", name="confidence"),
        # At most one open alert per rule and entity: deduplication enforced by the database.
        Index("uq_alerts_open_fingerprint", "fingerprint", unique=True,
              postgresql_where=text("status <> 'resolved'")),
        Index("ix_alerts_created", desc("created_at"), desc("id")),
        Index("ix_alerts_status_severity", "status", "severity"),
        Index("ix_alerts_last_event", "last_event_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    rule_id: Mapped[str] = mapped_column(ForeignKey("detection_rules.rule_id"), index=True)
    rule_version: Mapped[int]
    title: Mapped[str] = mapped_column(String(255))
    fingerprint: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[int]
    status: Mapped[str] = mapped_column(String(16), default="new")
    disposition: Mapped[str | None] = mapped_column(String(24))
    resolution_reason: Mapped[str | None] = mapped_column(Text)
    assigned_to: Mapped[str | None] = mapped_column(String(64), index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), index=True)
    username: Mapped[str | None] = mapped_column(String(255), index=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45))
    # Every entity seen in the evidence: {"username": [...], "hostname": [...], ...}
    entities: Mapped[dict] = mapped_column(JSONB, default=dict)
    # Why the rule fired: matched conditions, measured value, threshold, window.
    explanation: Mapped[dict] = mapped_column(JSONB, default=dict)
    event_count: Mapped[int] = mapped_column(default=0)
    # Number of evaluations merged into this alert instead of opening a new one.
    occurrences: Mapped[int] = mapped_column(default=1)
    first_event_at: Mapped[datetime] = mapped_column(TS)
    last_event_at: Mapped[datetime] = mapped_column(TS)
    updated_at: Mapped[datetime] = mapped_column(TS)
    acknowledged_at: Mapped[datetime | None] = mapped_column(TS)
    resolved_at: Mapped[datetime | None] = mapped_column(TS)
    detection_latency_ms: Mapped[int | None]
    is_simulated: Mapped[bool] = mapped_column(default=False)
    rule: Mapped[DetectionRule] = relationship(lazy="joined")


class AlertEvent(Base):
    __tablename__ = "alert_events"

    alert_id: Mapped[int] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True
    )
    event_id: Mapped[int] = mapped_column(
        ForeignKey("security_events.id", ondelete="CASCADE"), primary_key=True, index=True
    )


class AlertNote(CreatedAt, Base):
    __tablename__ = "alert_notes"

    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    author: Mapped[str] = mapped_column(String(64))
    body: Mapped[str] = mapped_column(Text)
