"""Link related alerts into incidents and store why."""

from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.correlation.engine import AlertView, incident_severity, score
from app.models import Alert, Incident, IncidentAlert, ResponseAction
from app.services import audit

CAVEAT = "Correlation shows shared evidence. It does not prove that one alert caused another."

# tactic -> proposed (never executed) response steps
PLAYBOOK: dict[str, list[tuple[str, str, str]]] = {
    "credential-access": [("credential_reset", "username",
                           "Credentials may be known to someone else")],
    "initial-access": [("account_disable_review", "username",
                        "The account may be in use by someone else")],
    "execution": [("host_isolation_review", "hostname", "Suspicious code ran on this host")],
    "persistence": [("log_review", "hostname", "Look for further persistence on this host")],
    "command-and-control": [("network_indicator_review", "destination_ip",
                             "Repeated contact with an external address")],
    "exfiltration": [("escalate", "hostname", "Data may have left the organisation")],
    "lateral-movement": [("host_isolation_review", "hostname",
                          "Activity spread to several hosts")],
    "impact": [("host_isolation_review", "hostname", "Destructive activity may spread"),
               ("escalate", "hostname", "Possible ransomware")],
    "defense-impairment": [("log_review", "hostname", "Local evidence was removed")],
}


def view(alert: Alert) -> AlertView:
    tactics = tuple(dict.fromkeys(m["tactic"] for m in alert.rule.definition["mitre"]))
    return AlertView(alert.id, alert.severity, alert.first_event_at, alert.last_event_at,
                     alert.entities, tactics)


def correlate(db: Session, alerts: Iterable[Alert]) -> list[int]:
    """Attach each unlinked alert to its best match. Returns affected incident IDs."""
    settings = get_settings()
    window = timedelta(minutes=settings.correlation_window_minutes)
    affected: list[int] = []
    for alert in sorted(alerts, key=lambda a: (a.first_event_at, a.id)):
        if db.scalar(select(IncidentAlert.incident_id).where(IncidentAlert.alert_id == alert.id)):
            if incident := incident_of(db, alert.id):
                refresh(db, incident)
                affected.append(incident.id)
            continue
        candidates = db.execute(
            select(Alert, Incident)
            .outerjoin(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .outerjoin(Incident, Incident.id == IncidentAlert.incident_id)
            .where(Alert.id != alert.id,
                   Alert.last_event_at >= alert.first_event_at - window,
                   Alert.first_event_at <= alert.last_event_at + window,
                   # A verdict of "not a threat" removes an alert from correlation.
                   or_(Alert.disposition.is_(None), Alert.disposition == "true_positive"),
                   or_(Incident.id.is_(None), Incident.status != "closed"))
        ).all()
        scored = [(score(view(alert), view(other), window), other, incident)
                  for other, incident in candidates]
        scored = [s for s in scored if s[0].total >= settings.correlation_threshold]
        if not scored:
            continue
        # Prefer an existing incident when scores tie, then the oldest alert.
        scored.sort(key=lambda s: (-s[0].total, s[2] is None, s[1].id))
        best, other, incident = scored[0]
        related = sorted({i.id for _, _, i in scored if i is not None} -
                         ({incident.id} if incident else set()))
        if incident is None:
            incident = create_incident(db, "system", simulated=alert.is_simulated)
            link(db, incident, other, "system", None, {"role": "first alert"})
        link(db, incident, alert, "system", best.total, {
            "matched_alert_id": other.id, "score": best.total, "breakdown": best.reasons,
            "threshold": settings.correlation_threshold, "related_incidents": related,
            "caveat": CAVEAT,
        })
        refresh(db, incident)
        affected.append(incident.id)
    return list(dict.fromkeys(affected))


def incident_of(db: Session, alert_id: int) -> Incident | None:
    return db.scalar(select(Incident).join(IncidentAlert).where(
        IncidentAlert.alert_id == alert_id))


def create_incident(db: Session, actor: str, title: str = "New incident",
                    simulated: bool = False) -> Incident:
    now = datetime.now(UTC)
    incident = Incident(title=title, severity="low", status="open", created_by=actor,
                        created_at=now, updated_at=now, is_simulated=simulated)
    db.add(incident)
    db.flush()
    audit.record(db, actor, "incident.created", "incident", incident.id)
    return incident


def link(db: Session, incident: Incident, alert: Alert, actor: str, points: int | None,
         reasons: dict) -> None:
    db.add(IncidentAlert(incident_id=incident.id, alert_id=alert.id, linked_by=actor,
                         linked_at=datetime.now(UTC), score=points, reasons=reasons))
    db.flush()
    audit.record(db, actor, "incident.alert_linked", "incident", incident.id,
                 alert_id=alert.id, score=points)


def linked_alerts(db: Session, incident_id: int) -> list[Alert]:
    return list(db.scalars(
        select(Alert).join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
        .where(IncidentAlert.incident_id == incident_id).order_by(Alert.first_event_at, Alert.id)
    ))


def refresh(db: Session, incident: Incident) -> None:
    """Recompute severity, time range, title and proposed steps from the linked alerts."""
    alerts = linked_alerts(db, incident.id)
    if not alerts:
        return
    views = [view(a) for a in alerts]
    incident.severity = incident_severity(views)
    incident.first_event_at = min(a.first_event_at for a in alerts)
    incident.last_event_at = max(a.last_event_at for a in alerts)
    incident.updated_at = datetime.now(UTC)
    if incident.created_by == "system":
        incident.title = _title(alerts)
    _propose(db, incident, alerts, views)
    db.flush()


def _title(alerts: list[Alert]) -> str:
    users = Counter(a.username for a in alerts if a.username)
    hosts = Counter(a.hostname for a in alerts if a.hostname)
    parts = [c.most_common(1)[0][0] for c in (users, hosts) if c]
    subject = " on ".join(parts) or "several entities"
    return f"Correlated activity: {subject} ({len(alerts)} alerts)"[:255]


def _propose(db: Session, incident: Incident, alerts: list[Alert], views: list[AlertView]) -> None:
    existing = {(a.action_type, a.target) for a in db.scalars(
        select(ResponseAction).where(ResponseAction.incident_id == incident.id))}
    for alert, item in zip(alerts, views, strict=True):
        for tactic in item.tactics:
            for action, entity, why in PLAYBOOK.get(tactic, []):
                target = getattr(alert, entity)
                if target and (action, target) not in existing:
                    existing.add((action, target))
                    db.add(ResponseAction(incident_id=incident.id, action_type=action,
                                          target=target, rationale=why, state="proposed"))
