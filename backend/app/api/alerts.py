from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel
from sqlalchemy import Select, func, or_, select

from app.api.deps import Analyst, Db, Paging, Viewer
from app.models import Alert, RuleMitreMapping
from app.schemas.alerts import AlertDetail, AlertOut, AlertUpdate
from app.schemas.common import NoteIn, NoteOut, Page, UtcDatetime
from app.services import alerts as service
from app.services import reports

router = APIRouter(prefix="/alerts", tags=["alerts"])
Sort = Literal["created_at", "last_event_at", "severity", "confidence", "event_count"]
EXPORT_LIMIT = 5000


class Escalated(BaseModel):
    incident_id: int


def _filtered(
    q: str | None, status: list[str] | None, severity: list[str] | None,
    disposition: list[str] | None, rule_id: str | None, technique: str | None,
    assigned_to: str | None, username: str | None, hostname: str | None,
    start: UtcDatetime | None, end: UtcDatetime | None,
) -> Select:
    query = select(Alert)
    for column, values in ((Alert.status, status), (Alert.severity, severity),
                           (Alert.disposition, disposition)):
        if values:
            query = query.where(column.in_(values))
    if rule_id:
        query = query.where(Alert.rule_id == rule_id)
    if technique:
        query = query.where(Alert.rule_id.in_(select(RuleMitreMapping.rule_id).where(
            RuleMitreMapping.technique_id == technique)))
    if assigned_to:
        query = query.where(Alert.assigned_to.is_(None) if assigned_to == "unassigned"
                            else Alert.assigned_to == assigned_to)
    if username:
        query = query.where(Alert.username == username.lower())
    if hostname:
        query = query.where(Alert.hostname == hostname.lower())
    if start:
        query = query.where(Alert.last_event_at >= start)
    if end:
        query = query.where(Alert.last_event_at <= end)
    for word in (q or "").split()[:6]:
        query = query.where(or_(*(c.icontains(word, autoescape=True) for c in (
            Alert.title, Alert.username, Alert.hostname, Alert.source_ip, Alert.rule_id))))
    return query


Many = Annotated[list[str] | None, Query()]
Search = Annotated[str | None, Query(max_length=200, pattern=r"^[^\x00]*$")]


@router.get("", response_model=Page[AlertOut])
def list_alerts(
    _: Viewer, db: Db, paging: Annotated[Paging, Depends()], q: Search = None,
    status: Many = None, severity: Many = None, disposition: Many = None,
    rule_id: str | None = None, technique: str | None = None, assigned_to: str | None = None,
    username: str | None = None, hostname: str | None = None,
    start: UtcDatetime | None = None, end: UtcDatetime | None = None,
    sort: Sort = "created_at", order: Literal["asc", "desc"] = "desc",
) -> Page[AlertOut]:
    query = _filtered(q, status, severity, disposition, rule_id, technique, assigned_to,
                      username, hostname, start, end)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    column = service.severity_rank(Alert.severity) if sort == "severity" else getattr(Alert, sort)
    direction = column.desc() if order == "desc" else column.asc()
    rows = db.scalars(query.order_by(direction, Alert.id.desc())
                      .offset(paging.offset).limit(paging.page_size))
    return Page(items=[AlertOut.model_validate(r) for r in rows], total=total,
                page=paging.page, page_size=paging.page_size)


@router.get("/export.csv")
def export(_: Viewer, db: Db, q: Search = None, status: Many = None, severity: Many = None,
           start: UtcDatetime | None = None, end: UtcDatetime | None = None) -> Response:
    query = _filtered(q, status, severity, None, None, None, None, None, None, start, end)
    rows = db.scalars(query.order_by(Alert.created_at.desc()).limit(EXPORT_LIMIT))
    return Response(reports.alerts_csv(rows), media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": 'attachment; filename="alerts.csv"'})


@router.get("/{alert_id}", response_model=AlertDetail)
def get_alert(alert_id: int, _: Viewer, db: Db) -> AlertDetail:
    return service.alert_detail(db, alert_id)


@router.patch("/{alert_id}", response_model=AlertOut)
def update_alert(alert_id: int, body: AlertUpdate, user: Analyst, db: Db) -> Alert:
    return service.update_alert(db, alert_id, body, user.username)


@router.post("/{alert_id}/escalate", response_model=Escalated)
def escalate(alert_id: int, user: Analyst, db: Db) -> Escalated:
    return Escalated(incident_id=service.escalate(db, alert_id, user.username))


@router.post("/{alert_id}/notes", response_model=NoteOut, status_code=201)
def add_note(alert_id: int, body: NoteIn, user: Analyst, db: Db):  # type: ignore[no-untyped-def]
    return service.add_note(db, alert_id, body.body, user.username)
