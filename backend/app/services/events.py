"""Event search with keyset pagination: fast at any depth, unlike OFFSET."""

import base64
import binascii
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, or_, select, tuple_
from sqlalchemy.orm import Session

from app.errors import InvalidInput, NotFound
from app.models import AlertEvent, SecurityEvent
from app.schemas.events import EventDetail, EventOut, EventPage
from app.services.alerts import indicators_for

COUNT_LIMIT = 10_000


@dataclass
class EventFilter:
    q: str | None = None
    start: datetime | None = None
    end: datetime | None = None
    source_type: list[str] | None = None
    event_category: list[str] | None = None
    event_action: str | None = None
    event_outcome: str | None = None
    severity: list[str] | None = None
    username: str | None = None
    hostname: str | None = None
    ip: str | None = None
    simulation_run_id: int | None = None

    def conditions(self) -> list:
        e = SecurityEvent
        out: list = []
        if self.start:
            out.append(e.timestamp >= self.start)
        if self.end:
            out.append(e.timestamp <= self.end)
        for name in ("source_type", "event_category", "severity"):
            if values := getattr(self, name):
                out.append(getattr(e, name).in_(values))
        for name in ("event_action", "event_outcome", "simulation_run_id"):
            if (value := getattr(self, name)) is not None:
                out.append(getattr(e, name) == value)
        for name in ("username", "hostname"):
            if value := getattr(self, name):
                out.append(getattr(e, name) == value.strip().lower())
        if self.ip:
            out.append(or_(e.source_ip == self.ip.strip(), e.destination_ip == self.ip.strip()))
        if self.q:
            words = self.q.split()[:6]
            for word in words:
                out.append(or_(*(getattr(e, c).icontains(word, autoescape=True) for c in (
                    "message", "username", "hostname", "source_ip", "destination_ip", "domain",
                    "process_name", "command_line", "event_action"))))
        return out


def _encode(event: SecurityEvent) -> str:
    return base64.urlsafe_b64encode(
        f"{event.timestamp.isoformat()}|{event.id}".encode()).decode()


def _decode(cursor: str) -> tuple[datetime, int]:
    try:
        moment, _, number = base64.urlsafe_b64decode(cursor.encode()).decode().partition("|")
        return datetime.fromisoformat(moment), int(number)
    except (ValueError, binascii.Error, UnicodeError) as exc:
        raise InvalidInput("The cursor is not valid") from exc


def search(db: Session, filters: EventFilter, cursor: str | None, limit: int,
           descending: bool) -> EventPage:
    where = filters.conditions()
    key = tuple_(SecurityEvent.timestamp, SecurityEvent.id)
    statement = select(SecurityEvent).where(*where)
    if cursor:
        position = tuple_(*_decode(cursor))
        statement = statement.where(key < position if descending else key > position)
    order = ((SecurityEvent.timestamp.desc(), SecurityEvent.id.desc()) if descending
             else (SecurityEvent.timestamp, SecurityEvent.id))
    rows = list(db.scalars(statement.order_by(*order).limit(limit + 1)))
    capped = select(SecurityEvent.id).where(*where).limit(COUNT_LIMIT + 1).subquery()
    total = db.scalar(select(func.count()).select_from(capped)) or 0
    more = len(rows) > limit
    rows = rows[:limit]
    return EventPage(items=[EventOut.model_validate(r) for r in rows],
                     next_cursor=_encode(rows[-1]) if more else None,
                     total=min(total, COUNT_LIMIT), total_capped=total > COUNT_LIMIT)


def detail(db: Session, event_id: int) -> EventDetail:
    event = db.get(SecurityEvent, event_id)
    if event is None:
        raise NotFound(f"Event {event_id} does not exist")
    return EventDetail(
        **EventOut.model_validate(event).model_dump(), raw_event=event.raw_event,
        alert_ids=list(db.scalars(select(AlertEvent.alert_id).where(
            AlertEvent.event_id == event_id).order_by(AlertEvent.alert_id))),
        indicators=indicators_for(db, [event_id]))
