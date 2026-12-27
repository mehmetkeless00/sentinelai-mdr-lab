"""Incident workflow. Response steps are simulated: no external system is ever contacted."""

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.correlation.service import CAVEAT, create_incident, link, linked_alerts, refresh
from app.errors import Conflict, InvalidInput, NotFound
from app.models import (
    Asset,
    Incident,
    IncidentAlert,
    IncidentNote,
    InvestigationEvidence,
    ResponseAction,
    SecurityEvent,
)
from app.schemas.alerts import AlertOut
from app.schemas.common import AuditOut, NoteOut
from app.schemas.incidents import (
    ActionOut,
    EvidenceOut,
    IncidentDetail,
    IncidentOut,
    IncidentUpdate,
    LinkedAlert,
    TimelineItem,
)
from app.services import audit
from app.services.alerts import (
    check_assignee,
    evidence_events,
    get_alert,
    set_status,
    techniques_for,
)

TRANSITIONS = {
    "open": ["investigating"],
    "investigating": ["containment_proposed", "closed"],
    "containment_proposed": ["contained", "investigating"],
    "contained": ["eradication_proposed"],
    "eradication_proposed": ["recovery"],
    "recovery": ["closed"],
    "closed": ["investigating"],
}
# Only these may be closed straight from investigation, without containment and recovery.
NO_THREAT = {"false_positive": "false_positive", "authorized_activity": "benign_true_positive"}


def get_incident(db: Session, incident_id: int, *, lock: bool = False) -> Incident:
    statement = select(Incident).where(Incident.id == incident_id)
    incident = db.scalar(statement.with_for_update() if lock else statement)
    if incident is None:
        raise NotFound(f"Incident {incident_id} does not exist")
    return incident


def _open_incident(db: Session, incident_id: int) -> Incident:
    incident = get_incident(db, incident_id, lock=True)
    if incident.status == "closed":
        raise Conflict("The incident is closed. Reopen it first.")
    return incident


def create(db: Session, title: str, alert_ids: list[int], actor: str) -> Incident:
    alerts = [get_alert(db, i, lock=True) for i in sorted(set(alert_ids))]
    for alert in alerts:
        _ensure_unlinked(db, alert.id)
    incident = create_incident(db, actor, title, simulated=all(a.is_simulated for a in alerts))
    for alert in alerts:
        link(db, incident, alert, actor, None, {"role": "added by analyst"})
    refresh(db, incident)
    return incident


def _ensure_unlinked(db: Session, alert_id: int) -> None:
    existing = db.scalar(select(IncidentAlert.incident_id).where(
        IncidentAlert.alert_id == alert_id))
    if existing:
        raise Conflict(f"Alert {alert_id} already belongs to incident {existing}")


def link_alert(db: Session, incident_id: int, alert_id: int, actor: str) -> None:
    incident = _open_incident(db, incident_id)
    alert = get_alert(db, alert_id, lock=True)
    _ensure_unlinked(db, alert_id)
    link(db, incident, alert, actor, None, {"role": "added by analyst"})
    refresh(db, incident)


def unlink_alert(db: Session, incident_id: int, alert_id: int, actor: str) -> None:
    incident = _open_incident(db, incident_id)
    row = db.get(IncidentAlert, (incident_id, alert_id))
    if row is None:
        raise NotFound(f"Alert {alert_id} is not part of incident {incident_id}")
    if len(linked_alerts(db, incident_id)) == 1:
        raise Conflict("The last alert of an incident cannot be removed")
    db.delete(row)
    db.flush()
    audit.record(db, actor, "incident.alert_unlinked", "incident", incident_id, alert_id=alert_id)
    refresh(db, incident)


def update(db: Session, incident_id: int, change: IncidentUpdate, actor: str) -> Incident:
    incident = get_incident(db, incident_id, lock=True)
    fields = change.model_fields_set
    if incident.status == "closed" and (change.status is None
                                        or change.status == "closed"):
        raise Conflict("The incident is closed. Reopen it first.")
    if "assigned_to" in fields and change.assigned_to != incident.assigned_to:
        check_assignee(db, change.assigned_to)
        audit.record(db, actor, "incident.assigned", "incident", incident.id,
                     old=incident.assigned_to, new=change.assigned_to)
        incident.assigned_to = change.assigned_to
    if change.title:
        incident.title = change.title
        audit.record(db, actor, "incident.renamed", "incident", incident.id, title=change.title)
    if change.classification:
        incident.classification = change.classification
        audit.record(db, actor, "incident.classified", "incident", incident.id,
                     classification=change.classification)
    if change.resolution_summary:
        incident.resolution_summary = change.resolution_summary
    if change.status and change.status != incident.status:
        _move(db, incident, change.status, actor)
    incident.updated_at = datetime.now(UTC)
    db.flush()
    return incident


def _move(db: Session, incident: Incident, status: str, actor: str) -> None:
    allowed = TRANSITIONS[incident.status]
    if status not in allowed:
        raise Conflict(f"An incident cannot move from {incident.status} to {status}",
                       {"allowed": allowed})
    now, old = datetime.now(UTC), incident.status
    if status == "closed":
        if not (incident.classification and incident.resolution_summary):
            raise InvalidInput("Closing needs a classification and a resolution summary")
        if old == "investigating" and incident.classification not in NO_THREAT:
            raise Conflict("A real threat must pass containment and recovery before closing. "
                           "Only false positives and authorised activity close directly.")
        incident.closed_at = now
        verdict = NO_THREAT.get(incident.classification, "true_positive")
        for alert in linked_alerts(db, incident.id):
            if alert.status != "resolved":
                set_status(db, alert, "resolved", actor, verdict,
                           f"Closed with incident {incident.id}: {incident.resolution_summary}")
    elif status == "contained":
        incident.contained_at = incident.contained_at or now
    elif old == "closed":
        incident.closed_at = None
    incident.status = status
    audit.record(db, actor, "incident.status_changed", "incident", incident.id,
                 old=old, new=status)


def add_note(db: Session, incident_id: int, body: str, actor: str) -> IncidentNote:
    get_incident(db, incident_id)
    note = IncidentNote(incident_id=incident_id, author=actor, body=body)
    db.add(note)
    db.flush()
    audit.record(db, actor, "incident.note_added", "incident", incident_id, note_id=note.id)
    return note


def add_evidence(db: Session, incident_id: int, title: str, description: str,
                 event_id: int | None, actor: str) -> InvestigationEvidence:
    _open_incident(db, incident_id)
    if event_id is not None and db.get(SecurityEvent, event_id) is None:
        raise InvalidInput(f"Event {event_id} does not exist")
    row = InvestigationEvidence(incident_id=incident_id, title=title, description=description,
                                event_id=event_id, added_by=actor)
    db.add(row)
    db.flush()
    audit.record(db, actor, "incident.evidence_added", "incident", incident_id,
                 evidence_id=row.id, event_id=event_id)
    return row


def propose_action(db: Session, incident_id: int, action_type: str, target: str,
                   rationale: str, actor: str) -> ResponseAction:
    _open_incident(db, incident_id)
    row = ResponseAction(incident_id=incident_id, action_type=action_type, target=target,
                         rationale=rationale, state="proposed")
    db.add(row)
    db.flush()
    audit.record(db, actor, "response.proposed", "incident", incident_id, action_id=row.id,
                 action_type=action_type, target=target)
    return row


ACTION_FLOW = {"proposed": {"approved", "rejected"}, "approved": {"simulated", "rejected"}}


def decide_action(db: Session, incident_id: int, action_id: int, state: str,
                  actor: str) -> ResponseAction:
    _open_incident(db, incident_id)
    row = db.scalar(select(ResponseAction).where(
        ResponseAction.id == action_id, ResponseAction.incident_id == incident_id
    ).with_for_update())
    if row is None:
        raise NotFound(f"Action {action_id} does not exist")
    if state not in ACTION_FLOW.get(row.state, set()):
        raise Conflict(f"An action cannot move from {row.state} to {state}")
    row.state, row.decided_by, row.decided_at = state, actor, datetime.now(UTC)
    db.flush()
    audit.record(db, actor, f"response.{state}", "incident", incident_id, action_id=row.id,
                 action_type=row.action_type, target=row.target, simulated=True)
    return row


def timeline(db: Session, incident: Incident) -> list[TimelineItem]:
    items: list[TimelineItem] = []
    for alert in linked_alerts(db, incident.id):
        noun = "event" if alert.event_count == 1 else "events"
        items.append(TimelineItem(at=alert.first_event_at, kind="alert", title=alert.title,
                                  detail=f"{alert.event_count} {noun}, confidence "
                                         f"{alert.confidence}",
                                  ref_id=alert.id, severity=alert.severity))
        events = evidence_events(db, alert.id, 500)
        # A run of identical events (for example 30 failed logons) becomes one line.
        run: list[SecurityEvent] = []
        for event in [*events, None]:
            if run and (event is None or _kind(event) != _kind(run[-1])):
                last = run[-1]
                count = f"{len(run)} times until {last.timestamp:%H:%M:%S} UTC: " if len(
                    run) > 1 else ""
                items.append(TimelineItem(at=run[0].timestamp, kind="event", ref_id=run[0].id,
                                          title=_kind(run[0]).replace("_", " "),
                                          detail=f"{count}{run[0].message}"[:400]))
                run = []
            if event is not None:
                run.append(event)
    for row in audit.history(db, "incident", incident.id, 500):
        if row.action.startswith(("incident.status", "response.", "incident.created")):
            what = row.details.get("new") or row.details.get("action_type") or ""
            items.append(TimelineItem(at=row.created_at, kind="action",
                                      title=f"{row.action.replace('.', ' ').replace('_', ' ')}"
                                            f" {str(what).replace('_', ' ')}".strip(),
                                      detail=f"by {row.actor}"))
    for note in db.scalars(select(IncidentNote).where(IncidentNote.incident_id == incident.id)):
        items.append(TimelineItem(at=note.created_at, kind="note", title=f"Note by {note.author}",
                                  detail=note.body))
    unique = {(i.at, i.kind, i.title, i.detail): i for i in items}
    return sorted(unique.values(), key=lambda i: i.at)


def _kind(event: SecurityEvent) -> str:
    outcome = "" if event.event_outcome == "unknown" else f" {event.event_outcome}"
    return f"{event.event_action}{outcome}"


def incident_detail(db: Session, incident_id: int) -> IncidentDetail:
    incident = get_incident(db, incident_id)
    alerts = linked_alerts(db, incident.id)
    links = {row.alert_id: row for row in db.scalars(select(IncidentAlert).where(
        IncidentAlert.incident_id == incident.id))}
    hosts = sorted({h for a in alerts for h in a.entities.get("hostname", [])})
    users = sorted({u for a in alerts for key in ("username", "target_user")
                    for u in a.entities.get(key, [])})
    assets = {a.hostname: a for a in db.scalars(select(Asset).where(Asset.hostname.in_(hosts)))}
    mappings = {(m["tactic"], m["technique"]): m for a in alerts
                for m in a.rule.definition["mitre"]}

    def rows(model):  # type: ignore[no-untyped-def]
        return db.scalars(select(model).where(model.incident_id == incident.id)
                          .order_by(model.id))

    return IncidentDetail(
        **IncidentOut.model_validate(incident).model_dump(),
        alerts=[LinkedAlert(
            **AlertOut.model_validate(a).model_dump(), link_score=links[a.id].score,
            link_reasons=links[a.id].reasons, linked_by=links[a.id].linked_by,
            tactics=list(dict.fromkeys(m["tactic"] for m in a.rule.definition["mitre"])),
        ) for a in alerts],
        affected_assets=[{"hostname": h,
                          "criticality": assets[h].criticality if h in assets else None,
                          "asset_type": assets[h].asset_type if h in assets else None}
                         for h in hosts],
        affected_identities=users,
        techniques=techniques_for(db, list(mappings.values())),
        allowed_transitions=TRANSITIONS[incident.status],
        evidence=[EvidenceOut.model_validate(r) for r in rows(InvestigationEvidence)],
        actions=[ActionOut.model_validate(r) for r in rows(ResponseAction)],
        notes=[NoteOut.model_validate(r) for r in rows(IncidentNote)],
        timeline=timeline(db, incident),
        history=[AuditOut.model_validate(h)
                 for h in audit.history(db, "incident", incident.id)],
        caveat=CAVEAT,
    )
