from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, Index, String, Text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import TS, Base, CreatedAt, one_of

INDICATOR_TYPES = ("ip", "domain", "hash", "url")
REPUTATIONS = ("malicious", "suspicious", "unknown", "benign")


class ThreatIndicator(CreatedAt, Base):
    __tablename__ = "threat_indicators"
    __table_args__ = (
        CheckConstraint(one_of("indicator_type", INDICATOR_TYPES), name="indicator_type"),
        CheckConstraint(one_of("reputation", REPUTATIONS), name="reputation"),
        CheckConstraint("confidence BETWEEN 0 AND 100", name="confidence"),
        Index("uq_indicator_value", "indicator_type", "value", unique=True),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    indicator_type: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(2048))
    reputation: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[int]
    source: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    tags: Mapped[list[str]] = mapped_column(ARRAY(String(48)), default=list)
    first_seen: Mapped[datetime | None] = mapped_column(TS)
    last_seen: Mapped[datetime | None] = mapped_column(TS)


class IndicatorMatch(Base):
    __tablename__ = "indicator_matches"

    indicator_id: Mapped[int] = mapped_column(
        ForeignKey("threat_indicators.id", ondelete="CASCADE"), primary_key=True
    )
    event_id: Mapped[int] = mapped_column(
        ForeignKey("security_events.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    field: Mapped[str] = mapped_column(String(32), primary_key=True)


class MitreTechnique(Base):
    __tablename__ = "mitre_techniques"

    technique_id: Mapped[str] = mapped_column(String(16), primary_key=True)
    name: Mapped[str] = mapped_column(String(160))
    tactics: Mapped[list[str]] = mapped_column(ARRAY(String(48)))
    is_subtechnique: Mapped[bool]
    description: Mapped[str] = mapped_column(Text, default="")
    url: Mapped[str] = mapped_column(String(255))
    attack_version: Mapped[str] = mapped_column(String(16))


class RuleMitreMapping(Base):
    __tablename__ = "rule_mitre_mappings"

    rule_id: Mapped[str] = mapped_column(
        ForeignKey("detection_rules.rule_id", ondelete="CASCADE"), primary_key=True
    )
    technique_id: Mapped[str] = mapped_column(
        ForeignKey("mitre_techniques.technique_id"), primary_key=True, index=True
    )
    tactic: Mapped[str] = mapped_column(String(48), primary_key=True)


class KbDocument(CreatedAt, Base):
    __tablename__ = "kb_documents"

    doc_id: Mapped[str] = mapped_column(String(96), primary_key=True)
    title: Mapped[str] = mapped_column(String(255))
    source: Mapped[str] = mapped_column(String(160))
    url: Mapped[str | None] = mapped_column(String(512))
    licence: Mapped[str] = mapped_column(Text, default="")
    kind: Mapped[str] = mapped_column(String(32))
    content_hash: Mapped[str] = mapped_column(String(64))


class KbChunk(Base):
    __tablename__ = "kb_chunks"

    chunk_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    doc_id: Mapped[str] = mapped_column(
        ForeignKey("kb_documents.doc_id", ondelete="CASCADE"), index=True
    )
    section: Mapped[str] = mapped_column(String(255), default="")
    text: Mapped[str] = mapped_column(Text)
    # Optional embedding, filled only when semantic search is enabled.
    embedding: Mapped[list | None] = mapped_column(JSONB)


class AiAnalysis(CreatedAt, Base):
    __tablename__ = "ai_analyses"
    __table_args__ = (
        CheckConstraint(one_of("engine", ("deterministic", "llm")), name="engine"),
        Index("ix_ai_analyses_subject", "subject_type", "subject_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    subject_type: Mapped[str] = mapped_column(String(16))
    subject_id: Mapped[int]
    engine: Mapped[str] = mapped_column(String(16))
    model: Mapped[str | None] = mapped_column(String(80))
    requested_by: Mapped[str] = mapped_column(String(64))
    output: Mapped[dict] = mapped_column(JSONB)
    # Validation result: rejected LLM output is recorded with the reasons.
    validation: Mapped[dict] = mapped_column(JSONB, default=dict)
    duration_ms: Mapped[int] = mapped_column(default=0)


class SimulationRun(CreatedAt, Base):
    __tablename__ = "simulation_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    scenario_id: Mapped[str] = mapped_column(String(64), index=True)
    seed: Mapped[int]
    started_by: Mapped[str] = mapped_column(String(64))
    event_count: Mapped[int] = mapped_column(default=0)
    batch_ids: Mapped[list[int]] = mapped_column(JSONB, default=list)
    expected_rules: Mapped[list[str]] = mapped_column(JSONB, default=list)
