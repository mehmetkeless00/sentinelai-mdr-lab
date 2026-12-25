"""Event queries shared by detection, investigation context and the API."""

from collections.abc import Iterable
from datetime import datetime
from typing import Any

from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from app.detection.engine import Event
from app.detection.schema import COLUMN_FIELDS, RuleDefinition
from app.models import SecurityEvent

_COLUMNS = sorted(COLUMN_FIELDS)
_SELECT = select(
    SecurityEvent.id, SecurityEvent.timestamp, SecurityEvent.attributes,
    *(getattr(SecurityEvent, name) for name in _COLUMNS),
)
MAX_IN = 500


def _to_events(db: Session, statement: Select) -> list[Event]:
    out = []
    for row in db.execute(statement.execution_options(yield_per=2000)):
        fields: dict[str, Any] = dict(zip(_COLUMNS, row[3:], strict=True))
        fields["attributes"] = row[2]
        out.append(Event(row[0], row[1], fields))
    return out


def batch_events(db: Session, batch_id: int) -> list[Event]:
    return _to_events(db, _SELECT.where(SecurityEvent.batch_id == batch_id))


def events_by_ids(db: Session, ids: Iterable[int]) -> list[Event]:
    return _to_events(db, _SELECT.where(SecurityEvent.id.in_(list(ids)))
                      .order_by(SecurityEvent.timestamp, SecurityEvent.id))


def _actions(rule: RuleDefinition) -> set[str] | None:
    """Every event_action the rule can match, or None if a selection does not restrict it."""
    actions: set[str] = set()
    for selection in rule.selections:
        found = [c for c in selection.all if c.field == "event_action" and c.op in {"eq", "in"}]
        if not found:
            return None
        value = found[0].value
        actions.update(value if isinstance(value, list) else [value])
    return actions


def rule_candidates(
    db: Session, rule: RuleDefinition, start: datetime, end: datetime,
    near: Iterable[Event] | None = None,
) -> list[Event]:
    """Events the rule might match in a time range. The SQL filter only narrows the set;
    the engine makes the decision. `near` restricts to the groups touched by new events."""
    statement = _SELECT.where(SecurityEvent.timestamp.between(start, end))
    if (actions := _actions(rule)) is not None:
        statement = statement.where(SecurityEvent.event_action.in_(actions))
    if near is not None:
        members = list(near)
        for name in rule.grouping_fields:
            if name not in COLUMN_FIELDS:
                continue
            values = {v for e in members if (v := e.get(name)) is not None}
            if 0 < len(values) <= MAX_IN:
                statement = statement.where(getattr(SecurityEvent, name).in_(values))
    return _to_events(db, statement)
