"""Measure the shipped rules and the correlation on labelled synthetic cases.

    python -m app.simulation.evaluation            # writes docs/EVALUATION.md
    python -m app.simulation.evaluation --check    # exit code 1 if results got worse

Every case runs alone through real ingestion, detection and correlation inside a transaction
that is rolled back. It uses its own database and never touches lab data.
"""

import argparse
import json
import os
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from itertools import combinations
from multiprocessing import get_context
from multiprocessing.queues import Queue
from pathlib import Path

EVAL_DATABASE = "postgresql+psycopg://sentinel@127.0.0.1:5544/sentinel_eval"
ROOT = Path(__file__).resolve().parents[3]
# A fixed Tuesday, so results do not depend on the day of the run.
END = datetime(2026, 12, 22, 10, 0, tzinfo=UTC)
DEVELOPMENT = range(1, 11)
HELD_OUT = range(1001, 1021)
CORRELATION_SEEDS = range(2001, 2031)
# Linux would fork by default. A forked worker inherits the cached settings and engine of the parent
# and would use the parent's database instead of its own copy.
PROCESSES = get_context("spawn")
MIXED = ("multi-stage-intrusion", "compromised-account", "suspicious-endpoint",
         "privileged-access", "suspicious-network", "brute-force", "phishing-link")


def _setup() -> None:
    """Runs before app modules read their settings."""
    os.environ["SENTINEL_DATABASE_URL"] = os.environ.get("SENTINEL_EVAL_DATABASE_URL",
                                                         EVAL_DATABASE)
    os.environ["SENTINEL_ENV"] = "test"
    os.environ["SENTINEL_LLM_PROVIDER"] = "none"
    import structlog
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(40))


def _worker(names: "Queue[str]") -> None:
    """Each process works on its own copy of the prepared database, so that open transactions
    never wait for each other."""
    os.environ["SENTINEL_EVAL_DATABASE_URL"] = names.get()
    _setup()


@contextmanager
def _copies(count: int) -> Iterator["Queue[str]"]:
    from sqlalchemy import create_engine, make_url, text
    main = make_url(os.environ["SENTINEL_DATABASE_URL"])
    names = [f"{main.database}_{i}" for i in range(count)]
    admin = create_engine(main.set(database="postgres"), isolation_level="AUTOCOMMIT")
    queue: Queue[str] = PROCESSES.Queue()
    with admin.connect() as db:
        for name in names:
            db.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
            db.execute(text(f'CREATE DATABASE "{name}" TEMPLATE "{main.database}"'))
            queue.put(main.set(database=name).render_as_string(hide_password=False))
        try:
            yield queue
        finally:
            for name in names:
                db.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))


def _prepare() -> None:
    from alembic import command
    from alembic.config import Config

    from app.cli import bootstrap
    config = Config(str(ROOT / "backend" / "alembic.ini"))
    config.attributes["quiet"] = True
    command.downgrade(config, "base")
    command.upgrade(config, "head")
    bootstrap()


def run_case(job: tuple[str, int]) -> dict:
    """One case with ordinary background activity. Returns the rules that fired."""
    from app.correlation.service import correlate
    from app.db import get_sessionmaker
    from app.detection.service import run_rules
    from app.ingestion.readers import records_from_list
    from app.ingestion.service import ingest
    from app.simulation.cases import CASES
    from app.simulation.telemetry import Telemetry
    name, seed = job
    case = next(c for c in CASES if c.name == name)
    telemetry = Telemetry(seed, END)
    telemetry.background(60)
    case.build(telemetry)
    with get_sessionmaker()() as db:
        batch, errors = ingest(db, "mixed", records_from_list(telemetry.records),
                               input_format="evaluation", submitted_by="evaluation")
        if errors:
            raise RuntimeError(f"{name} produced invalid records: {errors[:2]}")
        alerts = run_rules(db, batch.id)
        correlate(db, alerts)
        result = {"case": name, "seed": seed, "fired": sorted(a.rule_id for a in alerts)}
        db.rollback()
    return result


def run_mixed(seed: int) -> dict:
    """Four unrelated scenarios in the same three hours. Are their alerts grouped correctly?"""
    import random

    from sqlalchemy import select

    from app.correlation.service import correlate
    from app.db import get_sessionmaker
    from app.detection.service import run_rules
    from app.ingestion.readers import records_from_list
    from app.ingestion.service import ingest
    from app.models import AlertEvent, IncidentAlert, SecurityEvent, SimulationRun
    from app.simulation.scenarios import SCENARIOS
    from app.simulation.telemetry import Telemetry
    rng = random.Random(seed)  # noqa: S311 - reproducible test data
    with get_sessionmaker()() as db:
        origin: dict[int, set[int]] = defaultdict(set)
        batches = []
        for i, name in enumerate(rng.sample(MIXED, 4)):
            telemetry = Telemetry(seed * 10 + i, END)
            SCENARIOS[name].build(telemetry)
            run = SimulationRun(scenario_id=name, seed=seed * 10 + i, started_by="evaluation",
                                batch_ids=[], expected_rules=[])
            db.add(run)
            db.flush()
            batches.append(ingest(db, "mixed", records_from_list(telemetry.records),
                                  input_format="evaluation", submitted_by="evaluation",
                                  simulation_run_id=run.id)[0].id)
        for batch in batches:
            correlate(db, run_rules(db, batch))
        for alert_id, run_id in db.execute(
                select(AlertEvent.alert_id, SecurityEvent.simulation_run_id)
                .join(SecurityEvent, SecurityEvent.id == AlertEvent.event_id).distinct()):
            if run_id is not None:
                origin[alert_id].add(run_id)
        incident = {a: i for a, i in db.execute(
            select(IncidentAlert.alert_id, IncidentAlert.incident_id))}
        db.rollback()
    pairs: Counter[str] = Counter()
    for a, b in combinations(sorted(origin), 2):
        same = bool(origin[a] & origin[b])
        joined = a in incident and incident[a] == incident.get(b)
        pairs["tp" if same and joined else "fn" if same else "fp" if joined else "tn"] += 1
    return {"seed": seed, **pairs}


def ratio(part: int, whole: int) -> float | None:
    return part / whole if whole else None


def scores(tp: int, fp: int, fn: int) -> tuple[float | None, float | None, float | None]:
    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None
    return precision, recall, f1


def summarise(results: list[dict]) -> dict:
    from app.simulation.cases import CASES
    cases = {c.name: c for c in CASES}
    rules = sorted({r for c in CASES for r in c.truth})
    table = {}
    for rule in rules:
        n: Counter[str] = Counter()
        kinds: dict[str, Counter[str]] = defaultdict(Counter)
        for result in results:
            case = cases[result["case"]]
            present, fired = rule in case.truth, rule in result["fired"]
            n["tp" if present and fired else "fn" if present else "fp" if fired else "tn"] += 1
            if present:
                kinds[case.kind]["fired" if fired else "missed"] += 1
        precision, recall, f1 = scores(n["tp"], n["fp"], n["fn"])
        table[rule] = {**{k: n[k] for k in ("tp", "fp", "tn", "fn")}, "precision": precision,
                       "recall": recall, "f1": f1,
                       "typical_recall": ratio(kinds["typical"]["fired"],
                                               kinds["typical"].total()),
                       "evasive_recall": ratio(kinds["evasive"]["fired"],
                                               kinds["evasive"].total())}
    benign = [r for r in results if cases[r["case"]].kind == "benign"]
    look_alikes: dict[str, Counter[str]] = defaultdict(Counter)
    for r in benign:
        look_alikes[r["case"]]["runs"] += 1
        look_alikes[r["case"]]["alerted"] += int(bool(r["fired"]))
        for rule in r["fired"]:
            look_alikes[r["case"]][rule] += 1
    total = {k: sum(int(row[k] or 0) for row in table.values()) for k in ("tp", "fp", "tn", "fn")}
    precision, recall, f1 = scores(total["tp"], total["fp"], total["fn"])
    return {"rules": table, "runs": len(results), "benign_runs": len(benign),
            "benign_runs_with_alert": sum(bool(r["fired"]) for r in benign),
            "look_alikes": {k: dict(v) for k, v in look_alikes.items()},
            "micro": {**total, "precision": precision, "recall": recall, "f1": f1}}


def pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.0f}%"


def report(held: dict, dev: dict, mixed: dict, names: dict[str, str], seconds: float) -> str:
    from app.simulation.cases import CASES
    micro = held["micro"]
    pp, pr, pf = scores(mixed["tp"], mixed["fp"], mixed["fn"])
    lines = [
        "# Detection evaluation",
        "",
        "Generated by `make eval`. Do not edit by hand.",
        "",
        "## What was measured",
        "",
        f"{len(CASES)} labelled cases: for each of the 17 rules one typical attack, one evasive "
        "variant and one harmless look-alike, plus an ordinary day. Each case runs alone, mixed "
        "with ordinary background activity, through the real ingestion, detection and correlation "
        "code on PostgreSQL.",
        "",
        "- The label comes from the intent of the behaviour, not from what a rule does.",
        "- Parameters such as the number of attempts vary with the seed, so many cases fall near "
        "a threshold.",
        f"- The held-out seeds ({HELD_OUT.start} to {HELD_OUT.stop - 1}) give the results below. "
        f"Development seeds ({DEVELOPMENT.start} to {DEVELOPMENT.stop - 1}) are listed for "
        "comparison.",
        "- An approved but alert-worthy activity counts as a false positive here, although an "
        "analyst would close it as a benign true positive.",
        "",
        "## Limits of these numbers",
        "",
        "**This is synthetic data, written together with the rules.** It shows how the "
        "rules behave on known patterns. It does not predict accuracy in a real network. "
        "Precision also depends on the mix of cases: attacks are far more common here than in "
        "real logs, so real precision would be lower. True negatives are easy to collect in such "
        "a test, which is why accuracy is not reported.",
        "",
        "Typical and evasive cases give almost all-or-nothing results by design: the first were "
        "written to match a rule and the second to avoid it. The useful information is in the "
        "harmless look-alikes, in the list of blind spots, and in whether a later change makes "
        "these numbers move.",
        "",
        "## Overall result, held-out seeds",
        "",
        f"{held['runs']} runs. {micro['tp']} true positives, {micro['fp']} false positives, "
        f"{micro['fn']} false negatives, {micro['tn']} true negatives (rule and case pairs).",
        "",
        "| Seeds | Precision | Recall | F1 | Recall, typical | Recall, evasive |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for label, data in (("Held-out", held), ("Development", dev)):
        rows = list(data["rules"].values())
        typical = sum(r["typical_recall"] or 0 for r in rows) / len(rows)
        evasive = sum(r["evasive_recall"] or 0 for r in rows) / len(rows)
        m = data["micro"]
        lines.append(f"| {label} | {pct(m['precision'])} | {pct(m['recall'])} | {pct(m['f1'])} "
                     f"| {pct(typical)} | {pct(evasive)} |")
    lines += [
        "",
        f"{held['benign_runs_with_alert']} of {held['benign_runs']} harmless runs raised at "
        "least one alert. These cases were chosen because they resemble attacks.",
        "",
        "## Per rule, held-out seeds",
        "",
        "| Rule | TP | FP | FN | TN | Precision | Recall | F1 | Typical | Evasive |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for rule, r in held["rules"].items():
        lines.append(f"| {rule} {names[rule]} | {r['tp']} | {r['fp']} | {r['fn']} | {r['tn']} | "
                     f"{pct(r['precision'])} | {pct(r['recall'])} | {pct(r['f1'])} | "
                     f"{pct(r['typical_recall'])} | {pct(r['evasive_recall'])} |")
    lines += ["", "## What the rules miss", "",
              "Evasive variants that were missed in at least half of the runs:", ""]
    docs = {c.name: " ".join((c.build.__doc__ or "").split()) for c in CASES}
    for c in CASES:
        if c.kind == "evasive":
            missed = held["rules"][c.truth[0]]["evasive_recall"]
            if missed is not None and missed <= 0.5:
                lines.append(f"- {c.truth[0]} `{c.name}`: {pct(missed)} detected. {docs[c.name]}"
                             .rstrip())
    lines += ["", "A lower threshold would catch some of them and raise more false alarms. "
              "Evasion like this is usually covered by longer baselines, other data sources or "
              "threat hunting.", "", "## Harmless activity that raises alerts", "",
              "| Case | Runs with an alert | Rules |", "|---|---:|---|"]
    for name, n in sorted(held["look_alikes"].items(), key=lambda x: -x[1]["alerted"]):
        fired = ", ".join(k for k in n if k.startswith("SAI")) or "none"
        lines.append(f"| `{name}` | {n['alerted']} of {n['runs']} | {fired} |")
    lines += [
        "", "## Correlation", "",
        f"{len(CORRELATION_SEEDS)} runs with four different scenarios in the same hours. For every "
        "pair of alerts: do they come from the same scenario, and did the engine put them into "
        "the same incident?", "",
        f"- Pairs joined correctly: {mixed['tp']}; joined wrongly: {mixed['fp']}; "
        f"missed: {mixed['fn']}; kept apart correctly: {mixed['tn']}",
        f"- Precision {pct(pp)}, recall {pct(pr)}, F1 {pct(pf)}", "",
        "Scenarios choose users and hosts at random from the same small company, so two of them "
        "can really share a user or host. Joining those is what the engine is designed to do, but "
        "it counts as an error here.", "",
        f"Run time: {seconds:.0f} seconds.", "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="fail when results got worse")
    parser.add_argument("--workers", type=int, default=3)
    args = parser.parse_args()
    _setup()
    _prepare()
    from app.db import get_engine
    from app.detection.loader import load_rule_files
    from app.simulation.cases import CASES
    get_engine().dispose()
    started = time.perf_counter()
    jobs = [(c.name, s) for s in (*DEVELOPMENT, *HELD_OUT) for c in CASES]
    with _copies(args.workers) as names_queue, ProcessPoolExecutor(
            args.workers, mp_context=PROCESSES, initializer=_worker,
            initargs=(names_queue,)) as pool:
        results = list(pool.map(run_case, jobs, chunksize=8))
        mixed_runs = list(pool.map(run_mixed, CORRELATION_SEEDS, chunksize=2))
    mixed: Counter[str] = Counter()
    for r in mixed_runs:
        mixed.update({k: r.get(k, 0) for k in ("tp", "fp", "fn", "tn")})
    dev = summarise([r for r in results if r["seed"] in DEVELOPMENT])
    held = summarise([r for r in results if r["seed"] in HELD_OUT])
    seconds = time.perf_counter() - started
    data = {"held_out": held, "development": dev, "correlation": dict(mixed),
            "correlation_runs": mixed_runs}
    path = ROOT / "docs" / "evaluation-results.json"
    micro = held["micro"]
    print(json.dumps({"micro": micro, "correlation": mixed, "seconds": round(seconds, 1)}))
    if args.check:
        saved = json.loads(path.read_text())["held_out"]["micro"]
        worse = [k for k in ("precision", "recall") if micro[k] < saved[k] - 0.02]
        if worse:
            sys.exit(f"Worse than the saved result: {', '.join(worse)}")
        return
    names = {r.rule_id: r.name for r, _ in load_rule_files()}
    path.write_text(json.dumps(data, indent=1) + "\n")
    (ROOT / "docs" / "EVALUATION.md").write_text(report(held, dev, mixed, names, seconds))


if __name__ == "__main__":
    main()
