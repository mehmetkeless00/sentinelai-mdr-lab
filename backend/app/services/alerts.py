"""Alert triage: workflow, verdicts and investigation context."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.correlation.service import create_incident, incident_of, link, refresh
from app.errors import Conflict, InvalidInput, NotFound
from app.models import (
    SEVERITIES,
    Alert,
    AlertEvent,
    AlertNote,
    Asset,
    IncidentAlert,
    IndicatorMatch,
    MitreTechnique,
    RuleVersion,
    SecurityEvent,
    ThreatIndicator,
    User,
)
from app.schemas.alerts import AlertDetail, AlertOut, AlertUpdate, IncidentRef
from app.schemas.common import AuditOut, NoteOut
from app.schemas.events import EventOut
from app.services import audit

TRANSITIONS = {
    "new": {"in_progress", "escalated", "resolved"},
    "in_progress": {"new", "escalated", "resolved"},
    "escalated": {"in_progress", "resolved"},
    "resolved": {"in_progress"},
}
CONTEXT = timedelta(minutes=30)
EVIDENCE_LIMIT = 200
CONTEXT_LIMIT = 60


def severity_rank(column):  # type: ignore[no-untyped-def]
    return case({name: i for i, name in enumerate(SEVERITIES)}, value=column)


def get_alert(db: Session, alert_id: int, *, lock: bool = False) -> Alert:
    statement = select(Alert).where(Alert.id == alert_id)
    if lock:
        statement = statement.with_for_update(of=Alert)
    alert = db.scalar(statement)
    if alert is None:
        raise NotFound(f"Alert {alert_id} does not exist")
    return alert


def check_assignee(db: Session, username: str | None) -> None:
    if username is not None and not db.scalar(
        select(User.id).where(User.username == username, User.is_active, User.role != "viewer")
    ):
        raise InvalidInput(f"{username} is not an active analyst or administrator")


def update_alert(db: Session, alert_id: int, change: AlertUpdate, actor: str) -> Alert:
    alert = get_alert(db, alert_id, lock=True)
    now = datetime.now(UTC)
    if "assigned_to" in change.model_fields_set and change.assigned_to != alert.assigned_to:
        check_assignee(db, change.assigned_to)
        audit.record(db, actor, "alert.assigned", "alert", alert.id,
                     old=alert.assigned_to, new=change.assigned_to)
        alert.assigned_to = change.assigned_to
    if change.status and change.status != alert.status:
        set_status(db, alert, change.status, actor, change.disposition, change.resolution_reason)
    alert.updated_at = now
    return alert


def set_status(db: Session, alert: Alert, status: str, actor: str,
               disposition: str | None = None, reason: str | None = None) -> None:
    if status not in TRANSITIONS[alert.status]:
        raise Conflict(f"An alert cannot move from {alert.status} to {status}",
                       {"allowed": sorted(TRANSITIONS[alert.status])})
    now, old = datetime.now(UTC), alert.status
    alert.status, alert.updated_at = status, now
    alert.disposition, alert.resolution_reason = disposition, reason
    alert.resolved_at = now if status == "resolved" else None
    if status != "new" and alert.acknowledged_at is None:
        alert.acknowledged_at = now
    try:
        db.flush()
    except IntegrityError as exc:
        # Reopening is impossible while a newer open alert covers the same rule and entity.
        raise Conflict("Another open alert already covers this rule and entity") from exc
    audit.record(db, actor, "alert.status_changed", "alert", alert.id, old=old, new=status,
                 disposition=disposition, reason=reason)


def escalate(db: Session, alert_id: int, actor: str) -> int:
    """Mark as escalated and make sure an incident exists. Returns the incident ID."""
    alert = get_alert(db, alert_id, lock=True)
    if alert.status == "resolved":
        raise Conflict("A resolved alert must be reopened before it can be escalated")
    if alert.status != "escalated":
        set_status(db, alert, "escalated", actor)
    incident = incident_of(db, alert.id)
    if incident is None:
        incident = create_incident(db, actor, alert.title, simulated=alert.is_simulated)
        link(db, incident, alert, actor, None, {"role": "escalated by analyst"})
        refresh(db, incident)
    return incident.id


def add_note(db: Session, alert_id: int, body: str, actor: str) -> AlertNote:
    get_alert(db, alert_id)
    note = AlertNote(alert_id=alert_id, author=actor, body=body)
    db.add(note)
    db.flush()
    audit.record(db, actor, "alert.note_added", "alert", alert_id, note_id=note.id)
    return note


def priority(alert: Alert, asset: Asset | None) -> dict:
    """Queue order. Severity (impact) and confidence (certainty) stay separate inputs."""
    level = SEVERITIES.index(alert.severity)
    reasons = [f"severity {alert.severity}"]
    if asset and asset.criticality in {"high", "critical"}:
        level += 1
        reasons.append(f"asset criticality {asset.criticality}")
    if alert.confidence < 50:
        level -= 1
        reasons.append(f"low confidence ({alert.confidence})")
    label = "P1" if level >= 4 else "P2" if level == 3 else "P3" if level == 2 else "P4"
    return {"level": label, "reasons": reasons}


def indicators_for(db: Session, event_ids) -> list[dict]:  # type: ignore[no-untyped-def]
    rows = db.execute(
        select(ThreatIndicator, IndicatorMatch.field, func.count())
        .join(IndicatorMatch, IndicatorMatch.indicator_id == ThreatIndicator.id)
        .where(IndicatorMatch.event_id.in_(event_ids))
        .group_by(ThreatIndicator.id, IndicatorMatch.field)
        .order_by(ThreatIndicator.confidence.desc())
    )
    return [{"id": i.id, "type": i.indicator_type, "value": i.value, "reputation": i.reputation,
             "confidence": i.confidence, "source": i.source, "field": f, "event_count": n}
            for i, f, n in rows]


def techniques_for(db: Session, mappings: list[dict]) -> list[dict]:
    rows = {t.technique_id: t for t in db.scalars(select(MitreTechnique).where(
        MitreTechnique.technique_id.in_([m["technique"] for m in mappings])))}
    return [{"id": m["technique"], "tactic": m["tactic"], "name": rows[m["technique"]].name,
             "description": rows[m["technique"]].description, "url": rows[m["technique"]].url}
            for m in mappings if m["technique"] in rows]


def evidence_ids(alert_id: int):  # type: ignore[no-untyped-def]
    return select(AlertEvent.event_id).where(AlertEvent.alert_id == alert_id)


def evidence_events(db: Session, alert_id: int, limit: int = EVIDENCE_LIMIT) -> list[SecurityEvent]:
    return list(db.scalars(
        select(SecurityEvent).where(SecurityEvent.id.in_(evidence_ids(alert_id)))
        .order_by(SecurityEvent.timestamp, SecurityEvent.id).limit(limit)
    ))


def context_events(db: Session, alert: Alert) -> list[SecurityEvent]:
    """What the same user and host did up to 30 minutes before and after the evidence."""
    who = []
    if alert.username:
        who.append(SecurityEvent.username == alert.username)
    if alert.hostname:
        who.append(SecurityEvent.hostname == alert.hostname)
    if not who and alert.source_ip:
        who.append(SecurityEvent.source_ip == alert.source_ip)
    if not who:
        return []
    return list(db.scalars(
        select(SecurityEvent).where(
            or_(*who),
            SecurityEvent.timestamp.between(alert.first_event_at - CONTEXT,
                                            alert.last_event_at + CONTEXT),
            SecurityEvent.id.not_in(evidence_ids(alert.id)),
        ).order_by(SecurityEvent.timestamp, SecurityEvent.id).limit(CONTEXT_LIMIT)
    ))


def related_alerts(db: Session, alert: Alert, limit: int = 10) -> list[Alert]:
    same = [getattr(Alert, name) == value for name in ("username", "hostname")
            if (value := getattr(alert, name))]
    if not same:
        return []
    return list(db.scalars(select(Alert).where(and_(Alert.id != alert.id, or_(*same)))
                           .order_by(Alert.last_event_at.desc()).limit(limit)))


def alert_detail(db: Session, alert_id: int) -> AlertDetail:
    alert = get_alert(db, alert_id)
    asset = db.scalar(select(Asset).where(Asset.hostname == alert.hostname))
    version = db.get(RuleVersion, (alert.rule_id, alert.rule_version))
    definition = version.definition if version else alert.rule.definition
    incident = incident_of(db, alert.id)
    linked = db.get(IncidentAlert, (incident.id, alert.id)) if incident else None
    notes = db.scalars(select(AlertNote).where(AlertNote.alert_id == alert.id)
                       .order_by(AlertNote.id))
    return AlertDetail(
        **AlertOut.model_validate(alert).model_dump(),
        explanation=alert.explanation, entities=alert.entities,
        priority=priority(alert, asset), rule=definition,
        techniques=techniques_for(db, definition["mitre"]),
        events=[EventOut.model_validate(e) for e in evidence_events(db, alert.id)],
        context_events=[EventOut.model_validate(e) for e in context_events(db, alert)],
        indicators=indicators_for(db, evidence_ids(alert.id)),
        related_alerts=[AlertOut.model_validate(a) for a in related_alerts(db, alert)],
        incident=IncidentRef(id=incident.id, title=incident.title, status=incident.status,
                             severity=incident.severity, score=linked.score,
                             reasons=linked.reasons) if incident and linked else None,
        asset={"hostname": asset.hostname, "asset_type": asset.asset_type,
               "owner": asset.owner, "criticality": asset.criticality} if asset else None,
        notes=[NoteOut.model_validate(n) for n in notes],
        history=[AuditOut.model_validate(h) for h in audit.history(db, "alert", alert.id)],
    )
