"""Run enabled rules for a batch and turn hits into deduplicated alerts."""

import hashlib
import json
import time
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.detection.engine import Event, Hit, evaluate, matches_rule
from app.detection.schema import RuleDefinition
from app.metrics import RULE_HITS, RULE_SECONDS
from app.models import Alert, AlertEvent, DetectionRule, SecurityEvent
from app.repositories.events import batch_events, rule_candidates

ENTITY_FIELDS = ("username", "target_user", "hostname", "source_ip", "destination_ip", "domain",
                 "file_hash", "process_name", "parent_process")
MAX_ENTITIES = 50


def fingerprint(rule_id: str, group: dict) -> str:
    key = json.dumps([rule_id, sorted((k, str(v).lower()) for k, v in group.items())])
    return hashlib.sha256(key.encode()).hexdigest()


def collect_entities(events: Iterable[Event], base: dict | None = None) -> dict[str, list[str]]:
    found: dict[str, dict[str, None]] = {
        name: dict.fromkeys((base or {}).get(name, [])) for name in ENTITY_FIELDS
    }
    for event in events:
        for name in ENTITY_FIELDS:
            value = event.get(name)
            if value is not None and len(found[name]) < MAX_ENTITIES:
                found[name][str(value)] = None
    return {name: list(values) for name, values in found.items() if values}


def _single(entities: dict[str, list[str]], group: dict, name: str) -> str | None:
    """The one value of an entity, preferring the group key; None when there are several."""
    if group.get(name) is not None:
        return str(group[name])
    values = entities.get(name, [])
    return values[0] if len(values) == 1 else None


def run_rules(db: Session, batch_id: int) -> list[Alert]:
    """Evaluate all enabled rules for the batch. Returns alerts created or updated."""
    batch = batch_events(db, batch_id)
    if not batch:
        return []
    new_ids = {e.id for e in batch}
    touched: dict[int, Alert] = {}
    for row in db.scalars(select(DetectionRule).where(DetectionRule.enabled)
                          .order_by(DetectionRule.rule_id)):
        started = time.perf_counter()
        rule = RuleDefinition.model_validate(row.definition)
        for hit in _hits(db, rule, batch, new_ids):
            alert = _upsert(db, rule, hit, new_ids)
            touched[alert.id] = alert
        RULE_SECONDS.labels(rule.rule_id).observe(time.perf_counter() - started)
    return list(touched.values())


def _hits(db: Session, rule: RuleDefinition, batch: list[Event], new_ids: set[int]) -> list[Hit]:
    relevant = [e for e in batch if matches_rule(rule, e)]
    if not relevant:
        return []
    if rule.type == "match":
        return evaluate(rule, relevant, new_ids)
    first = min(e.timestamp for e in relevant)
    last = max(e.timestamp for e in relevant)
    if rule.type == "first_seen":
        start, end = first - timedelta(days=rule.lookback_days), last
    else:
        # Both directions: a late event may complete a window that started after it.
        span = timedelta(seconds=rule.time_window_seconds)
        start, end = first - span, last + span
    events = rule_candidates(db, rule, start, end, near=relevant)
    return evaluate(rule, events, new_ids, _consumed(db, rule.rule_id, start, end))


def _consumed(db: Session, rule_id: str, start: datetime, end: datetime) -> set[int]:
    return set(db.scalars(
        select(AlertEvent.event_id)
        .join(Alert, Alert.id == AlertEvent.alert_id)
        .join(SecurityEvent, SecurityEvent.id == AlertEvent.event_id)
        .where(Alert.rule_id == rule_id, Alert.status == "resolved",
               SecurityEvent.timestamp.between(start, end))
    ))


def _upsert(db: Session, rule: RuleDefinition, hit: Hit, new_ids: set[int]) -> Alert:
    now = datetime.now(UTC)
    key = fingerprint(rule.rule_id, hit.group)
    alert = db.scalar(select(Alert).where(Alert.fingerprint == key, Alert.status != "resolved"))
    entities = collect_entities(hit.events, alert.entities if alert else None)
    if alert is None:
        received, simulated = db.execute(
            select(func.max(SecurityEvent.received_at),
                   func.bool_or(SecurityEvent.simulation_run_id.is_not(None)))
            .where(SecurityEvent.id.in_([e.id for e in hit.events if e.id in new_ids]))
        ).one()
        subject = ", ".join(str(v) for v in hit.group.values())
        alert = Alert(
            rule_id=rule.rule_id, rule_version=rule.version, fingerprint=key,
            title=f"{rule.name}: {subject}"[:255], severity=rule.severity, status="new",
            confidence=hit.confidence, entities=entities, explanation=hit.explanation,
            first_event_at=hit.first_at, last_event_at=hit.last_at, updated_at=now,
            created_at=now, is_simulated=bool(simulated), occurrences=1,
            detection_latency_ms=max(0, int((now - received).total_seconds() * 1000)),
        )
        db.add(alert)
        RULE_HITS.labels(rule.rule_id, "created").inc()
    else:
        alert.occurrences += 1
        alert.confidence = max(alert.confidence, hit.confidence)
        alert.first_event_at = min(alert.first_event_at, hit.first_at)
        alert.last_event_at = max(alert.last_event_at, hit.last_at)
        alert.entities, alert.updated_at = entities, now
        if hit.measured >= alert.explanation.get("measured", {}).get("value", 0):
            alert.explanation = hit.explanation
        RULE_HITS.labels(rule.rule_id, "merged").inc()
    for name in ("username", "hostname", "source_ip", "destination_ip"):
        setattr(alert, name, _single(entities, hit.group, name))
    db.flush()
    db.execute(insert(AlertEvent).on_conflict_do_nothing(),
               [{"alert_id": alert.id, "event_id": e.id} for e in hit.events])
    alert.event_count = db.scalar(
        select(func.count()).select_from(AlertEvent).where(AlertEvent.alert_id == alert.id)
    ) or 0
    db.flush()
    return alert


def backtest(
    db: Session, rule: RuleDefinition, start: datetime, end: datetime, limit: int = 50
) -> dict:
    """Evaluate a definition over stored events without writing anything."""
    history = timedelta(days=rule.lookback_days) if rule.type == "first_seen" else timedelta(
        seconds=rule.time_window_seconds)
    events = rule_candidates(db, rule, start - history, end)
    in_range = {e.id for e in events if start <= e.timestamp <= end}
    hits = evaluate(rule, events, in_range)
    hits.sort(key=lambda h: h.last_at, reverse=True)
    return {
        "events_scanned": len(events), "hit_count": len(hits),
        "hits": [{"group": h.group, "measured": h.measured, "confidence": h.confidence,
                  "event_count": len(h.events), "first_event_at": h.first_at,
                  "last_event_at": h.last_at} for h in hits[:limit]],
    }
