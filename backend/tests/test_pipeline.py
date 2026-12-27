"""Detection to incident on a real database."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from sqlalchemy import func, select, text

from app.correlation.engine import AlertView, incident_severity, score
from app.db import session_scope
from app.detection.loader import sync_rules
from app.errors import Conflict
from app.ingestion.readers import records_from_list
from app.ingestion.service import ingest
from app.jobs import worker
from app.models import (
    Alert,
    AuditLog,
    DetectionRule,
    Incident,
    IncidentAlert,
    IndicatorMatch,
    PipelineJob,
    ThreatIndicator,
)
from app.services import alerts as alert_service
from app.simulation.scenarios import SCENARIOS
from app.simulation.service import run_result, start_run
from app.simulation.telemetry import Telemetry
from tests.conftest import NOW

WINDOW = timedelta(hours=4)


def feed(records):
    with session_scope() as db:
        ingest(db, "mixed", records_from_list(records), input_format="test", submitted_by="t")
    worker.drain()


def failures(count, start=0.0, user="alice"):
    t = Telemetry(1, NOW)
    for i in range(count):
        t.ssh(NOW + timedelta(seconds=start + i), user, "lnx-app01", "203.0.113.9", False)
    return t.records


def alerts(db):
    return list(db.scalars(select(Alert).order_by(Alert.id)))


@pytest.mark.parametrize("scenario_id", list(SCENARIOS))
def test_scenarios_match_their_documentation(db, scenario_id):
    scenario = SCENARIOS[scenario_id]
    with session_scope() as s:
        run_id = start_run(s, scenario_id, 4242, "t", NOW).id
    worker.drain()
    from app.models import SimulationRun
    result = run_result(db, db.get_one(SimulationRun, run_id))
    assert result["state"] == "done"
    assert (result["missing_rules"], result["unexpected_rules"]) == ([], [])
    assert len(result["incident_ids"]) == int(scenario.expects_incident)


def test_same_seed_gives_same_telemetry():
    for scenario in SCENARIOS.values():
        a, b = Telemetry(7, NOW), Telemetry(7, NOW)
        scenario.build(a)
        scenario.build(b)
        assert a.records == b.records


def test_repeats_update_one_alert(db):
    feed(failures(12))
    feed(failures(12, start=30))
    found = alerts(db)
    assert len(found) == 1
    assert found[0].event_count == 24 and found[0].occurrences == 2


def test_evidence_split_across_batches_and_out_of_order(db):
    records = failures(10)
    feed(records[5:])
    assert alerts(db) == []
    feed(records[:5])  # the earlier half arrives later
    assert [a.event_count for a in alerts(db)] == [10]


def test_parallel_workers_do_every_job_once_and_make_one_alert(db):
    records = failures(48)
    for start in range(0, 48, 4):  # twelve small batches about the same account
        with session_scope() as s:
            ingest(s, "mixed", records_from_list(records[start:start + 4]), input_format="test",
                   submitted_by="t")
    with ThreadPoolExecutor(4) as pool:
        counts = list(pool.map(lambda _: worker.drain(), range(4)))
    assert sum(counts) == 12
    assert set(db.execute(select(PipelineJob.state, PipelineJob.attempts))) == {("done", 1)}
    assert [a.event_count for a in alerts(db)] == [48]


def test_same_records_uploaded_at_once_in_opposite_order(db):
    records = failures(600)

    def upload(rows):
        with session_scope() as s:
            batch, _ = ingest(s, "mixed", records_from_list(rows), input_format="test",
                              submitted_by="t")
            return batch.accepted

    for _ in range(5):
        with session_scope() as s:
            s.execute(text("TRUNCATE security_events CASCADE"))
        with ThreadPoolExecutor(2) as pool:
            assert sum(pool.map(upload, (records, records[::-1]))) == 600


def test_resolved_alert_is_not_reopened_by_its_own_evidence(db):
    feed(failures(12))
    with session_scope() as s:
        alert = s.scalar(select(Alert))
        alert_service.set_status(s, alert, "resolved", "t", "false_positive", "test account")
    feed(failures(3, start=60))
    assert len(alerts(db)) == 1
    feed(failures(12, start=90))
    db.expire_all()
    assert [a.status for a in alerts(db)] == ["resolved", "new"]
    with pytest.raises(Conflict), session_scope() as s:
        alert_service.set_status(s, s.get_one(Alert, 1), "in_progress", "t")


def test_disabled_rule_stays_silent(db):
    with session_scope() as s:
        s.get_one(DetectionRule, "SAI-001").enabled = False
    feed(failures(12))
    assert alerts(db) == []


def test_indicators_match_new_and_old_events(db):
    with session_scope() as s:
        s.add(ThreatIndicator(indicator_type="ip", value="203.0.113.9", reputation="malicious",
                              confidence=90, source="t", tags=[]))
    feed(failures(2))
    assert db.scalar(select(func.count()).select_from(IndicatorMatch)) == 2
    assert db.scalar(select(ThreatIndicator.first_seen)) == NOW


def test_failed_job_is_retried_then_marked(db, monkeypatch):
    def boom(*_):
        raise RuntimeError("boom")

    monkeypatch.setattr(worker, "run_rules", boom)
    feed(failures(12))
    job = db.scalar(select(PipelineJob))
    assert (job.state, job.attempts) == ("failed", worker.MAX_ATTEMPTS)
    assert "boom" in job.last_error and alerts(db) == []


def test_audit_log_is_append_only(db):
    with session_scope() as s:
        s.add(AuditLog(actor="a", action="b", entity_type="c", entity_id="1", details={}))
    for statement in ("UPDATE audit_logs SET actor = 'x'", "DELETE FROM audit_logs"):
        with pytest.raises(Exception, match="append-only"), session_scope() as s:
            s.execute(text(statement))


def test_tuned_rules_survive_a_restart(db):
    from app.services.rules import tune
    with session_scope() as s:
        tune(s, "SAI-001", {"threshold": 20}, "too noisy", "admin")
    with session_scope() as s:
        assert sync_rules(s)["updated"] == 0
        assert s.get_one(DetectionRule, "SAI-001").definition["threshold"] == 20


def test_unrelated_alerts_stay_apart(db):
    t = Telemetry(1, NOW)
    t.process(NOW, "alice", "ws-001", "powershell.exe", "explorer.exe", "powershell -w hidden x")
    t.process(NOW, "bob", "ws-002", "powershell.exe", "explorer.exe", "powershell -w hidden y")
    feed(t.records)
    assert len(alerts(db)) == 2
    assert db.scalar(select(func.count()).select_from(Incident)) == 0


def test_link_reasons_are_stored(db):
    with session_scope() as s:
        start_run(s, "compromised-account", 5, "t", NOW)
    worker.drain()
    rows = list(db.scalars(select(IncidentAlert).where(IncidentAlert.score.is_not(None))))
    assert rows
    for row in rows:
        assert row.score == sum(b["points"] for b in row.reasons["breakdown"]) >= 50
        assert "does not prove" in row.reasons["caveat"]


# --- Scoring ------------------------------------------------------------------------------


def view(minutes=0, tactics=("execution",), severity="medium", **entities):
    at = NOW + timedelta(minutes=minutes)
    return AlertView(1, severity, at, at, entities, tactics)


def test_time_alone_never_links():
    assert score(view(username=["a"]), view(username=["b"]), WINDOW).total == 0


def test_internal_address_is_not_shared_evidence():
    assert score(view(source_ip=["10.0.0.1"]), view(source_ip=["10.0.0.1"]), WINDOW).total == 0


def test_nothing_links_outside_the_window():
    assert score(view(username=["a"]), view(minutes=241, username=["a"]), WINDOW).total == 0


def test_shared_accounts_and_broad_alerts_count_less():
    strong = score(view(username=["a"]), view(username=["a"]), WINDOW).total
    service = score(view(username=["svc-x"]), view(username=["svc-x"]), WINDOW).total
    broad = score(view(username=["a", "b", "c", "d"]), view(username=["a"]), WINDOW).total
    assert strong == 50 and service < strong and broad < strong


def test_order_of_tactics_matters():
    first = view(tactics=("credential-access",), username=["a"])
    later = view(10, tactics=("lateral-movement",), username=["a"])
    kinds = {r["kind"] for r in score(first, later, WINDOW).reasons}
    assert "tactic_progression" in kinds
    back = view(10, tactics=("reconnaissance",), username=["a"])
    assert "tactic_progression" not in {r["kind"] for r in score(first, back, WINDOW).reasons}


def test_score_is_symmetric():
    a, b = view(username=["a"], hostname=["h"]), view(9, ("impact",), hostname=["h"])
    assert score(a, b, WINDOW).total == score(b, a, WINDOW).total


def test_incident_severity():
    assert incident_severity([view(severity="high"), view(severity="low")]) == "high"
    three = [view(tactics=(t,), severity="high") for t in ("a", "b", "c")]
    assert incident_severity(three) == "critical"


def test_alert_explanations_are_plain_json(db):
    feed(failures(12))
    explanation = json.loads(json.dumps(alerts(db)[0].explanation))
    assert explanation["measured"] == {"label": "events in one window", "value": 12,
                                       "threshold": 10.0}
