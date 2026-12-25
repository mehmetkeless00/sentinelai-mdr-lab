from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import Field
from sqlalchemy import func, or_, select

from app.api.deps import Analyst, Db, Paging, Viewer
from app.enrichment.indicators import normalise
from app.enrichment.matching import match_events
from app.errors import Conflict, NotFound
from app.models import IndicatorMatch, SecurityEvent, ThreatIndicator
from app.schemas.common import In, Line, Out, Page
from app.schemas.events import EventOut
from app.services import audit

router = APIRouter(prefix="/threat-intelligence", tags=["threat intelligence"])
Kind = Literal["ip", "domain", "hash", "url"]
Reputation = Literal["malicious", "suspicious", "unknown", "benign"]
Tag = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,47}$")]


class IndicatorIn(In):
    indicator_type: Kind
    value: str = Field(min_length=3, max_length=2048, pattern=r"^[^\x00]+$")
    reputation: Reputation
    confidence: int = Field(ge=0, le=100)
    source: Line
    description: str = Field(default="", max_length=2000, pattern=r"^[^\x00]*$")
    tags: list[Tag] = Field(default_factory=list, max_length=20)


class IndicatorOut(Out):
    id: int
    indicator_type: str
    value: str
    reputation: str
    confidence: int
    source: str
    description: str
    tags: list[str]
    first_seen: datetime | None
    last_seen: datetime | None
    created_at: datetime
    match_count: int = 0


class IndicatorDetail(IndicatorOut):
    events: list[EventOut]


@router.get("", response_model=Page[IndicatorOut])
def list_indicators(
    _: Viewer, db: Db, paging: Annotated[Paging, Depends()],
    q: Annotated[str | None, Query(max_length=200, pattern=r"^[^\x00]*$")] = None,
    indicator_type: Kind | None = None, reputation: Reputation | None = None,
) -> Page[IndicatorOut]:
    query = select(ThreatIndicator)
    if q:
        word = q.strip().replace("[.]", ".")
        query = query.where(or_(ThreatIndicator.value.icontains(word, autoescape=True),
                                ThreatIndicator.description.icontains(word, autoescape=True),
                                ThreatIndicator.tags.any(word.lower())))  # type: ignore[arg-type]
    if indicator_type:
        query = query.where(ThreatIndicator.indicator_type == indicator_type)
    if reputation:
        query = query.where(ThreatIndicator.reputation == reputation)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = list(db.scalars(query.order_by(ThreatIndicator.last_seen.desc().nulls_last(),
                                          ThreatIndicator.id).offset(paging.offset)
                           .limit(paging.page_size)))
    counts = {i: n for i, n in db.execute(
        select(IndicatorMatch.indicator_id, func.count(func.distinct(IndicatorMatch.event_id)))
        .where(IndicatorMatch.indicator_id.in_([r.id for r in rows]))
        .group_by(IndicatorMatch.indicator_id))}
    items = [IndicatorOut.model_validate(r).model_copy(
        update={"match_count": counts.get(r.id, 0)}) for r in rows]
    return Page(items=items, total=total, page=paging.page, page_size=paging.page_size)


def _get(db: Db, indicator_id: int) -> ThreatIndicator:
    row = db.get(ThreatIndicator, indicator_id)
    if row is None:
        raise NotFound("The indicator does not exist")
    return row


@router.post("", response_model=IndicatorOut, status_code=201)
def create(body: IndicatorIn, user: Analyst, db: Db) -> IndicatorOut:
    """Store an indicator and search existing events for it. The value is never contacted."""
    value = normalise(body.indicator_type, body.value)
    if db.scalar(select(ThreatIndicator.id).where(
            ThreatIndicator.indicator_type == body.indicator_type,
            ThreatIndicator.value == value)):
        raise Conflict("This indicator already exists")
    row = ThreatIndicator(**{**body.model_dump(), "value": value})
    db.add(row)
    db.flush()
    match_events(db, indicator_id=row.id)
    audit.record(db, user.username, "indicator.created", "indicator", row.id, value=value)
    db.flush()
    count = db.scalar(select(func.count(func.distinct(IndicatorMatch.event_id))).where(
        IndicatorMatch.indicator_id == row.id)) or 0
    return IndicatorOut.model_validate(row).model_copy(update={"match_count": count})


@router.get("/{indicator_id}", response_model=IndicatorDetail)
def get_indicator(indicator_id: int, _: Viewer, db: Db) -> IndicatorDetail:
    row = _get(db, indicator_id)
    matched = select(IndicatorMatch.event_id).where(IndicatorMatch.indicator_id == indicator_id)
    events = db.scalars(select(SecurityEvent).where(SecurityEvent.id.in_(matched))
                        .order_by(SecurityEvent.timestamp.desc()).limit(50))
    count = db.scalar(select(func.count()).select_from(matched.distinct().subquery())) or 0
    base = IndicatorOut.model_validate(row).model_dump() | {"match_count": count}
    return IndicatorDetail(**base, events=[EventOut.model_validate(e) for e in events])


@router.delete("/{indicator_id}", status_code=204)
def delete_indicator(indicator_id: int, user: Analyst, db: Db) -> None:
    row = _get(db, indicator_id)
    audit.record(db, user.username, "indicator.deleted", "indicator", row.id, value=row.value)
    db.delete(row)
