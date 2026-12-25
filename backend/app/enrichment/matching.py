"""Match new events against the local indicator database. Nothing is looked up online."""

from sqlalchemy import func, literal, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import IndicatorMatch, SecurityEvent, ThreatIndicator

FIELDS = {"source_ip": "ip", "destination_ip": "ip", "domain": "domain", "file_hash": "hash",
          "url": "url"}


def match_events(db: Session, *, batch_id: int | None = None,
                 indicator_id: int | None = None) -> int:
    """Insert matches for one batch (new events) or one indicator (retroactive search)."""
    total = 0
    for field, kind in FIELDS.items():
        column = getattr(SecurityEvent, field)
        query = (
            select(ThreatIndicator.id, SecurityEvent.id, literal(field))
            .join(SecurityEvent, column == ThreatIndicator.value)
            .where(ThreatIndicator.indicator_type == kind)
        )
        if batch_id is not None:
            query = query.where(SecurityEvent.batch_id == batch_id)
        if indicator_id is not None:
            query = query.where(ThreatIndicator.id == indicator_id)
        statement = insert(IndicatorMatch).from_select(
            ["indicator_id", "event_id", "field"], query
        ).on_conflict_do_nothing().returning(IndicatorMatch.indicator_id)
        matched = set(db.scalars(statement))
        total += len(matched)
        if matched:
            _touch(db, matched)
    return total


def _touch(db: Session, indicator_ids: set[int]) -> None:
    seen = (
        select(IndicatorMatch.indicator_id, func.min(SecurityEvent.timestamp),
               func.max(SecurityEvent.timestamp))
        .join(SecurityEvent, SecurityEvent.id == IndicatorMatch.event_id)
        .where(IndicatorMatch.indicator_id.in_(indicator_ids))
        .group_by(IndicatorMatch.indicator_id)
    )
    for indicator_id, first, last in db.execute(seen).all():
        row = db.get_one(ThreatIndicator, indicator_id)
        row.first_seen = min(row.first_seen or first, first)
        row.last_seen = max(row.last_seen or last, last)
