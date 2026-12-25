"""Collect the evidence an analysis may refer to. Both engines see exactly this package."""

from dataclasses import dataclass, field
from datetime import timedelta

from sqlalchemy.orm import Session

from app.correlation.service import linked_alerts
from app.knowledge.store import Passage, index
from app.models import Alert, SecurityEvent
from app.services.alerts import (
    context_events,
    evidence_events,
    evidence_ids,
    get_alert,
    indicators_for,
    techniques_for,
)
from app.services.incidents import get_incident

MAX_EVENTS = 40


@dataclass
class EvidencePackage:
    subject_type: str
    subject_id: int
    title: str
    severity: str
    alerts: list[Alert]
    events: list[SecurityEvent]
    context: list[SecurityEvent]
    techniques: list[dict]
    indicators: list[dict]
    passages: list[Passage] = field(default_factory=list)

    @property
    def refs(self) -> dict[str, SecurityEvent]:
        return {f"evt:{e.id}": e for e in [*self.events, *self.context]}


def sample(events: list[SecurityEvent], limit: int) -> list[SecurityEvent]:
    """Keep the start and the end: the first attempts and the outcome matter most."""
    if len(events) <= limit:
        return events
    half = limit // 2
    return [*events[:half], *events[-half:]]


def for_alert(db: Session, alert_id: int) -> EvidencePackage:
    alert = get_alert(db, alert_id)
    techniques = techniques_for(db, alert.rule.definition["mitre"])
    package = EvidencePackage(
        "alert", alert.id, alert.title, alert.severity, [alert],
        sample(evidence_events(db, alert.id, 2000), MAX_EVENTS), context_events(db, alert)[:20],
        techniques, indicators_for(db, evidence_ids(alert.id)))
    package.passages = _passages(db, [alert], techniques)
    return package


def for_incident(db: Session, incident_id: int) -> EvidencePackage:
    incident = get_incident(db, incident_id)
    alerts = linked_alerts(db, incident.id)
    share = max(4, MAX_EVENTS // max(len(alerts), 1))
    events: dict[int, SecurityEvent] = {}
    indicators: dict[tuple, dict] = {}
    mappings: dict[tuple, dict] = {}
    for alert in alerts:
        events.update({e.id: e for e in sample(evidence_events(db, alert.id, 2000), share)})
        indicators.update({(i["id"], i["field"]): i
                           for i in indicators_for(db, evidence_ids(alert.id))})
        mappings.update({(m["tactic"], m["technique"]): m for m in alert.rule.definition["mitre"]})
    techniques = techniques_for(db, list(mappings.values()))
    package = EvidencePackage(
        "incident", incident.id, incident.title, incident.severity, alerts,
        sorted(events.values(), key=lambda e: (e.timestamp, e.id)), [], techniques,
        list(indicators.values()))
    package.passages = _passages(db, alerts, techniques)
    return package


def _passages(db: Session, alerts: list[Alert], techniques: list[dict]) -> list[Passage]:
    names = " ".join(dict.fromkeys(a.rule.name for a in alerts))
    query = f"{names} {' '.join(t['name'] for t in techniques)} investigation response"
    found = index.search(db, query, 3, kinds={"playbook", "guide"})
    ids = " ".join(dict.fromkeys(t["id"] for t in techniques))
    return [*found, *index.search(db, ids, 2, kinds={"attack"})]


def duration_text(span: timedelta) -> str:
    seconds = int(span.total_seconds())
    if seconds < 90:
        return f"{seconds} seconds"
    if seconds < 5400:
        return f"{round(seconds / 60)} minutes"
    return f"{seconds / 3600:.1f} hours"
