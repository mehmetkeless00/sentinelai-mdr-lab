"""Dashboard metrics. Every number is computed from the database for the chosen period."""

from datetime import datetime, timedelta

from sqlalchemy import Date, cast, func, select
from sqlalchemy.orm import Session

from app.models import (
    Alert,
    Asset,
    DetectionRule,
    Incident,
    IngestionBatch,
    PipelineJob,
    RuleMitreMapping,
    SecurityEvent,
)

DEFINITIONS = {
    "mttd": "Mean time from the first evidence event to alert creation. Simulated and uploaded "
            "logs carry past timestamps, so this mostly measures how old the data was when it "
            "arrived.",
    "detection_latency": "Mean time from receiving the last evidence event to alert creation. "
                         "This measures the platform itself.",
    "mttr": "Mean time from incident creation to the simulated containment step.",
    "time_to_acknowledge": "Mean time from alert creation to the first analyst action.",
    "false_positive_rate": "False positives divided by all resolved alerts. Benign true positives "
                           "are not counted as false.",
}


def _seconds(value: object) -> float | None:
    return None if value is None else round(float(value), 1)  # type: ignore[arg-type]


def overview(db: Session, start: datetime, end: datetime) -> dict:
    events = SecurityEvent.timestamp.between(start, end)
    alerts = Alert.created_at.between(start, end)
    incidents = Incident.created_at.between(start, end)

    def count(model, *where):  # type: ignore[no-untyped-def]
        return db.scalar(select(func.count()).select_from(model).where(*where)) or 0

    def grouped(column, *where):  # type: ignore[no-untyped-def]
        return {k: n for k, n in db.execute(
            select(column, func.count()).where(*where).group_by(column))}

    def top(column, *where):  # type: ignore[no-untyped-def]
        return db.execute(select(column, func.count().label("n")).where(
            *where, column.is_not(None)).group_by(column).order_by(
            func.count().desc(), column).limit(8)).all()

    span = end - start
    bucket = ("5 minutes" if span <= timedelta(hours=6) else "1 hour"
              if span <= timedelta(days=3) else "6 hours" if span <= timedelta(days=14)
              else "1 day")
    width = {"5 minutes": 300, "1 hour": 3600, "6 hours": 21600, "1 day": 86400}[bucket]
    origin = datetime.fromtimestamp(start.timestamp() // width * width, start.tzinfo)

    def series(column, *where):  # type: ignore[no-untyped-def]
        slot = func.date_bin(timedelta(seconds=width), column, origin)
        found = {k: n for k, n in db.execute(
            select(slot, func.count()).where(*where).group_by(slot))}
        out, at = [], origin
        while at <= end:
            out.append({"at": at, "count": found.get(at, 0)})
            at += timedelta(seconds=width)
        return out

    verdicts = grouped(Alert.disposition, alerts, Alert.status == "resolved")
    resolved = sum(verdicts.values())
    names = dict(db.execute(select(DetectionRule.rule_id, DetectionRule.name)).all())  # type: ignore[arg-type]
    age = func.extract("epoch", Alert.created_at - Alert.first_event_at)
    ack = func.extract("epoch", Alert.acknowledged_at - Alert.created_at)
    contain = func.extract("epoch", Incident.contained_at - Incident.created_at)
    criticality = {h: c for h, c in db.execute(select(Asset.hostname, Asset.criticality))}
    covered = db.scalar(select(func.count(func.distinct(RuleMitreMapping.technique_id)))
                        .join(DetectionRule, DetectionRule.rule_id == RuleMitreMapping.rule_id)
                        .where(DetectionRule.enabled)) or 0
    tactics = db.scalar(select(func.count(func.distinct(RuleMitreMapping.tactic)))
                        .join(DetectionRule, DetectionRule.rule_id == RuleMitreMapping.rule_id)
                        .where(DetectionRule.enabled)) or 0
    return {
        "period": {"start": start, "end": end, "bucket": bucket},
        "totals": {
            "events": count(SecurityEvent, events), "alerts": count(Alert, alerts),
            "active_alerts": count(Alert, alerts, Alert.status != "resolved"),
            "critical_alerts": count(Alert, alerts, Alert.status != "resolved",
                                     Alert.severity == "critical"),
            "open_incidents": count(Incident, incidents, Incident.status != "closed"),
            "closed_incidents": count(Incident, incidents, Incident.status == "closed"),
        },
        "events_over_time": series(SecurityEvent.timestamp, events),
        "alerts_over_time": series(Alert.last_event_at, Alert.last_event_at.between(start, end)),
        "alerts_by_severity": grouped(Alert.severity, alerts),
        "alerts_by_status": grouped(Alert.status, alerts),
        "verdicts": verdicts,
        "incidents_by_status": grouped(Incident.status, incidents),
        "incidents_by_classification": grouped(Incident.classification, incidents,
                                               Incident.status == "closed"),
        "top_rules": [{"rule_id": r, "name": names.get(r, r), "count": n}
                      for r, n in top(Alert.rule_id, alerts)],
        "top_assets": [{"hostname": h, "criticality": criticality.get(h), "count": n}
                       for h, n in top(Alert.hostname, alerts)],
        "top_users": [{"username": u, "count": n} for u, n in top(Alert.username, alerts)],
        "false_positive_rate": round(verdicts.get("false_positive", 0) / resolved, 3)
        if resolved else None,
        "resolved_alerts": resolved,
        "attack_coverage": {"techniques": covered, "tactics": tactics},
        "timing": {
            "mttd_seconds": _seconds(db.scalar(select(func.avg(age)).where(
                alerts, Alert.is_simulated.is_(False)))),
            "mttd_simulated_seconds": _seconds(db.scalar(select(func.avg(age)).where(
                alerts, Alert.is_simulated))),
            "detection_latency_seconds": _seconds(db.scalar(select(
                func.avg(Alert.detection_latency_ms) / 1000.0).where(alerts))),
            "mttr_seconds": _seconds(db.scalar(select(func.avg(contain)).where(
                incidents, Incident.contained_at.is_not(None)))),
            "time_to_acknowledge_seconds": _seconds(db.scalar(select(func.avg(ack)).where(
                alerts, Alert.acknowledged_at.is_not(None)))),
        },
        "definitions": DEFINITIONS,
    }


def pipeline_health(db: Session) -> dict:
    states = {s: n for s, n in db.execute(
        select(PipelineJob.state, func.count()).group_by(PipelineJob.state))}
    day = cast(IngestionBatch.created_at, Date)
    recent = db.execute(select(day, func.sum(IngestionBatch.accepted),
                               func.sum(IngestionBatch.duplicates),
                               func.sum(IngestionBatch.rejected))
                        .group_by(day).order_by(day.desc()).limit(14)).all()
    return {"jobs": states, "ingestion_by_day": [
        {"day": d, "accepted": a, "duplicates": dup, "rejected": r} for d, a, dup, r in recent]}
