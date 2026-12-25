from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import func, or_, select

from app.api.deps import Analyst, Db, Paging, Viewer
from app.models import Incident, IncidentAlert
from app.schemas.common import NoteIn, NoteOut, Page, UtcDatetime
from app.schemas.incidents import (
    ActionDecision,
    ActionIn,
    ActionOut,
    EvidenceIn,
    EvidenceOut,
    IncidentCreate,
    IncidentDetail,
    IncidentOut,
    IncidentRow,
    IncidentUpdate,
    LinkIn,
)
from app.services import incidents as service
from app.services import reports
from app.services.alerts import severity_rank

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("", response_model=Page[IncidentRow])
def list_incidents(
    _: Viewer, db: Db, paging: Annotated[Paging, Depends()],
    q: Annotated[str | None, Query(max_length=200, pattern=r"^[^\x00]*$")] = None,
    status: Annotated[list[str] | None, Query()] = None,
    severity: Annotated[list[str] | None, Query()] = None, assigned_to: str | None = None,
    start: UtcDatetime | None = None, end: UtcDatetime | None = None,
    sort: Literal["created_at", "updated_at", "severity"] = "created_at",
    order: Literal["asc", "desc"] = "desc",
) -> Page[IncidentRow]:
    query = select(Incident)
    if status:
        query = query.where(Incident.status.in_(status))
    if severity:
        query = query.where(Incident.severity.in_(severity))
    if assigned_to:
        query = query.where(Incident.assigned_to.is_(None) if assigned_to == "unassigned"
                            else Incident.assigned_to == assigned_to)
    if start:
        query = query.where(Incident.created_at >= start)
    if end:
        query = query.where(Incident.created_at <= end)
    for word in (q or "").split()[:6]:
        query = query.where(or_(Incident.title.icontains(word, autoescape=True),
                                Incident.assigned_to.icontains(word, autoescape=True)))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    column = severity_rank(Incident.severity) if sort == "severity" else getattr(Incident, sort)
    rows = list(db.scalars(query.order_by(column.desc() if order == "desc" else column.asc(),
                                          Incident.id.desc())
                           .offset(paging.offset).limit(paging.page_size)))
    counts = dict(db.execute(
        select(IncidentAlert.incident_id, func.count())
        .where(IncidentAlert.incident_id.in_([r.id for r in rows]))
        .group_by(IncidentAlert.incident_id)).all())  # type: ignore[arg-type]
    return Page(items=[IncidentRow(**IncidentOut.model_validate(r).model_dump(),
                                   alert_count=counts.get(r.id, 0)) for r in rows],
                total=total, page=paging.page, page_size=paging.page_size)


@router.post("", response_model=IncidentOut, status_code=201)
def create(body: IncidentCreate, user: Analyst, db: Db) -> Incident:
    return service.create(db, body.title, body.alert_ids, user.username)


@router.get("/{incident_id}", response_model=IncidentDetail)
def get_incident(incident_id: int, _: Viewer, db: Db) -> IncidentDetail:
    return service.incident_detail(db, incident_id)


@router.patch("/{incident_id}", response_model=IncidentOut)
def update(incident_id: int, body: IncidentUpdate, user: Analyst, db: Db) -> Incident:
    return service.update(db, incident_id, body, user.username)


@router.post("/{incident_id}/alerts", status_code=204)
def link_alert(incident_id: int, body: LinkIn, user: Analyst, db: Db) -> None:
    service.link_alert(db, incident_id, body.alert_id, user.username)


@router.delete("/{incident_id}/alerts/{alert_id}", status_code=204)
def unlink_alert(incident_id: int, alert_id: int, user: Analyst, db: Db) -> None:
    service.unlink_alert(db, incident_id, alert_id, user.username)


@router.post("/{incident_id}/notes", response_model=NoteOut, status_code=201)
def add_note(incident_id: int, body: NoteIn, user: Analyst, db: Db):  # type: ignore[no-untyped-def]
    return service.add_note(db, incident_id, body.body, user.username)


@router.post("/{incident_id}/evidence", response_model=EvidenceOut, status_code=201)
def add_evidence(incident_id: int, body: EvidenceIn, user: Analyst, db: Db):  # type: ignore[no-untyped-def]
    return service.add_evidence(db, incident_id, body.title, body.description, body.event_id,
                                user.username)


@router.post("/{incident_id}/actions", response_model=ActionOut, status_code=201)
def propose(incident_id: int, body: ActionIn, user: Analyst, db: Db):  # type: ignore[no-untyped-def]
    """Propose a response step. Steps are recorded only; nothing is executed."""
    return service.propose_action(db, incident_id, body.action_type, body.target,
                                  body.rationale, user.username)


@router.patch("/{incident_id}/actions/{action_id}", response_model=ActionOut)
def decide(incident_id: int, action_id: int, body: ActionDecision, user: Analyst, db: Db):  # type: ignore[no-untyped-def]
    return service.decide_action(db, incident_id, action_id, body.state, user.username)


@router.get("/{incident_id}/report.md")
def report(incident_id: int, _: Viewer, db: Db) -> Response:
    return Response(reports.incident_markdown(db, incident_id),
                    media_type="text/markdown; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="incident-{incident_id}.md"'})
