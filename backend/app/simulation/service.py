"""Run a scenario through the real ingestion pipeline."""

import secrets
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.errors import NotFound
from app.ingestion.readers import records_from_list
from app.ingestion.service import ingest
from app.models import (
    Alert,
    AlertEvent,
    IncidentAlert,
    PipelineJob,
    SecurityEvent,
    SimulationRun,
)
from app.services import audit
from app.simulation.scenarios import SCENARIOS
from app.simulation.telemetry import Telemetry


def start_run(db: Session, scenario_id: str, seed: int | None, actor: str,
              end: datetime | None = None) -> SimulationRun:
    scenario = SCENARIOS.get(scenario_id)
    if scenario is None:
        raise NotFound(f"Unknown scenario: {scenario_id}")
    seed = secrets.randbelow(1_000_000) if seed is None else seed
    telemetry = Telemetry(seed, end or datetime.now(UTC))
    scenario.build(telemetry)
    run = SimulationRun(scenario_id=scenario_id, seed=seed, started_by=actor, batch_ids=[],
                        expected_rules=list(scenario.expected_rules))
    db.add(run)
    db.flush()
    batch, errors = ingest(db, "mixed", records_from_list(telemetry.records),
                           input_format="simulation", submitted_by=actor,
                           simulation_run_id=run.id)
    if errors:
        raise RuntimeError(f"scenario {scenario_id} produced invalid records: {errors[:3]}")
    run.event_count, run.batch_ids = batch.accepted, [batch.id]
    audit.record(db, actor, "simulation.started", "simulation", run.id,
                 scenario=scenario_id, seed=seed)
    return run


def run_result(db: Session, run: SimulationRun) -> dict:
    """Compare what fired on this run's events with what the scenario documents."""
    alerts = list(db.scalars(
        select(Alert).where(Alert.id.in_(
            select(AlertEvent.alert_id)
            .join(SecurityEvent, SecurityEvent.id == AlertEvent.event_id)
            .where(SecurityEvent.simulation_run_id == run.id)
        )).order_by(Alert.first_event_at, Alert.id)
    ))
    states = list(db.scalars(select(PipelineJob.state).where(
        PipelineJob.batch_id.in_(run.batch_ids))))
    fired = {a.rule_id for a in alerts}
    expected = set(run.expected_rules)
    incidents = sorted(set(db.scalars(select(IncidentAlert.incident_id).where(
        IncidentAlert.alert_id.in_([a.id for a in alerts])))))
    state = "failed" if "failed" in states else "processing" if "queued" in states else "done"
    return {
        "state": state, "alerts": alerts, "incident_ids": incidents,
        "missing_rules": sorted(expected - fired), "unexpected_rules": sorted(fired - expected),
        "matches_expectation": state == "done" and fired == expected,
    }
