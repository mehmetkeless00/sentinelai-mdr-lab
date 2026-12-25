from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Index, String, Text, desc, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import TS, Base, CreatedAt, one_of

SEVERITIES = ("informational", "low", "medium", "high", "critical")
OUTCOMES = ("success", "failure", "unknown")
JOB_STATES = ("queued", "done", "failed")


class Asset(CreatedAt, Base):
    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint(one_of("criticality", ("low", "medium", "high", "critical")),
                        name="criticality"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255), unique=True)
    asset_type: Mapped[str] = mapped_column(String(32), default="unknown")
    owner: Mapped[str | None] = mapped_column(String(120))
    criticality: Mapped[str] = mapped_column(String(16), default="medium")
    ip_address: Mapped[str | None] = mapped_column(String(45))
    first_seen: Mapped[datetime | None] = mapped_column(TS)
    last_seen: Mapped[datetime | None] = mapped_column(TS)


class IngestionBatch(CreatedAt, Base):
    __tablename__ = "ingestion_batches"

    id: Mapped[int] = mapped_column(primary_key=True)
    source_type: Mapped[str] = mapped_column(String(32))
    input_format: Mapped[str] = mapped_column(String(16))
    filename: Mapped[str | None] = mapped_column(String(255))
    submitted_by: Mapped[str] = mapped_column(String(64))
    received: Mapped[int] = mapped_column(default=0)
    accepted: Mapped[int] = mapped_column(default=0)
    duplicates: Mapped[int] = mapped_column(default=0)
    rejected: Mapped[int] = mapped_column(default=0)
    duration_ms: Mapped[int] = mapped_column(default=0)


class IngestionError(Base):
    __tablename__ = "ingestion_errors"

    id: Mapped[int] = mapped_column(primary_key=True)
    batch_id: Mapped[int] = mapped_column(
        ForeignKey("ingestion_batches.id", ondelete="CASCADE"), index=True
    )
    line: Mapped[int]
    reason: Mapped[str] = mapped_column(Text)


class SecurityEvent(Base):
    """One normalised event. Common fields are columns (indexed, typed); everything
    source-specific stays in `attributes`, and the untouched input in `raw_event`."""

    __tablename__ = "security_events"
    __table_args__ = (
        CheckConstraint(one_of("severity", SEVERITIES), name="severity"),
        CheckConstraint(one_of("event_outcome", OUTCOMES), name="event_outcome"),
        Index("ix_events_time", desc("timestamp"), desc("id")),
        Index("ix_events_user_time", "username", "timestamp"),
        Index("ix_events_host_time", "hostname", "timestamp"),
        Index("ix_events_srcip_time", "source_ip", "timestamp"),
        Index("ix_events_action_time", "event_action", "timestamp"),
        Index("ix_events_simulation", "simulation_run_id",
              postgresql_where=text("simulation_run_id IS NOT NULL")),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True)
    dedup_hash: Mapped[str] = mapped_column(String(64), unique=True)
    batch_id: Mapped[int | None] = mapped_column(
        ForeignKey("ingestion_batches.id", ondelete="SET NULL"), index=True
    )
    simulation_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("simulation_runs.id", ondelete="SET NULL")
    )
    timestamp: Mapped[datetime] = mapped_column(TS)
    received_at: Mapped[datetime] = mapped_column(TS)
    source_type: Mapped[str] = mapped_column(String(32))
    event_category: Mapped[str] = mapped_column(String(32))
    event_action: Mapped[str] = mapped_column(String(64))
    event_outcome: Mapped[str] = mapped_column(String(16), default="unknown")
    severity: Mapped[str] = mapped_column(String(16), default="informational")
    source_ip: Mapped[str | None] = mapped_column(String(45))
    source_port: Mapped[int | None]
    destination_ip: Mapped[str | None] = mapped_column(String(45))
    destination_port: Mapped[int | None]
    hostname: Mapped[str | None] = mapped_column(String(255))
    username: Mapped[str | None] = mapped_column(String(255))
    process_name: Mapped[str | None] = mapped_column(String(255))
    parent_process: Mapped[str | None] = mapped_column(String(255))
    command_line: Mapped[str | None] = mapped_column(Text)
    file_hash: Mapped[str | None] = mapped_column(String(128))
    domain: Mapped[str | None] = mapped_column(String(255))
    url: Mapped[str | None] = mapped_column(Text)
    network_protocol: Mapped[str | None] = mapped_column(String(16))
    bytes_out: Mapped[int | None] = mapped_column(BigInteger)
    message: Mapped[str] = mapped_column(Text, default="")
    attributes: Mapped[dict] = mapped_column(JSONB, default=dict)
    raw_event: Mapped[dict] = mapped_column(JSONB, default=dict)


class PipelineJob(CreatedAt, Base):
    """Outbox row written in the same transaction as the events it refers to."""

    __tablename__ = "pipeline_jobs"
    __table_args__ = (
        CheckConstraint(one_of("state", JOB_STATES), name="state"),
        Index("ix_pipeline_jobs_queued", "id", postgresql_where=text("state = 'queued'")),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    batch_id: Mapped[int] = mapped_column(
        ForeignKey("ingestion_batches.id", ondelete="CASCADE"), index=True
    )
    state: Mapped[str] = mapped_column(String(16), default="queued")
    attempts: Mapped[int] = mapped_column(default=0)
    last_error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(TS)
    finished_at: Mapped[datetime | None] = mapped_column(TS)
    result: Mapped[dict] = mapped_column(JSONB, default=dict)
