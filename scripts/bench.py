"""Performance measurements on this machine. Run with `make bench`.

Uses the evaluation database, never the lab data. Prints JSON and writes docs/benchmark.json.
"""

import json
import os
import platform
import secrets
import statistics
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.simulation import evaluation  # noqa: E402

evaluation._setup()
os.environ |= {"SENTINEL_WORKER_ENABLED": "false", "SENTINEL_COOKIE_SECURE": "false",
               "SENTINEL_LOG_LEVEL": "ERROR"}

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import func, select, text  # noqa: E402

from app.db import get_engine, session_scope  # noqa: E402
from app.ingestion.readers import records_from_list  # noqa: E402
from app.ingestion.service import ingest  # noqa: E402
from app.jobs.worker import run_next_job  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Alert, SecurityEvent, User  # noqa: E402
from app.security.passwords import hash_password  # noqa: E402
from app.simulation.scenarios import SCENARIOS  # noqa: E402
from app.simulation.telemetry import Telemetry  # noqa: E402

BATCH, TOTAL = 10_000, 100_000
NOW = datetime(2026, 12, 22, 10, 0, tzinfo=UTC)


def check(ok: bool) -> None:
    if not ok:
        raise RuntimeError("a benchmark step failed")


def batch(number: int) -> list[dict]:
    """One day of ordinary activity with one intrusion inside."""
    telemetry = Telemetry(9000 + number, NOW - timedelta(days=number))
    SCENARIOS["multi-stage-intrusion"].build(telemetry)
    telemetry.background(BATCH - len(telemetry.records), hours=24)
    return telemetry.records


def load(number: int) -> tuple[float, float]:
    records = batch(number)
    started = time.perf_counter()
    with session_scope() as db:
        result, errors = ingest(db, "mixed", records_from_list(records),
                                input_format="benchmark", submitted_by="benchmark")
        check(result.accepted == BATCH and not errors)
    stored = time.perf_counter()
    check(run_next_job())
    return stored - started, time.perf_counter() - stored


def main() -> None:
    evaluation._prepare()
    times = [load(i) for i in range(TOTAL // BATCH)]
    password = secrets.token_urlsafe(16)
    with session_scope() as db:
        db.add(User(username="bench", display_name="Bench", role="viewer", is_active=True,
                    password_hash=hash_password(password)))
        events, alerts = (db.scalar(select(func.count()).select_from(m))
                          for m in (SecurityEvent, Alert))
    with get_engine().connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.execute(text("ANALYZE"))
        size = conn.scalar(text("SELECT pg_total_relation_size('security_events')"))
    queries = {
        "events, first page": "/events?limit=50",
        "events, host and time range": "/events?hostname=ws-010&start=2026-12-18T00:00:00Z",
        "events, source and severity": "/events?source_type=windows_security&severity=low",
        "events, text search": "/events?q=winword",
        "events, rare text": "/events?q=no-such-text",
        "events, address": "/events?ip=10.10.5.20",
        "alerts, filtered": "/alerts?severity=high&sort=severity",
        "overview, 7 days": "/metrics/overview",
    }
    latency = {}
    with TestClient(create_app(), base_url="http://localhost:3000",
                    headers={"origin": "http://localhost:3000"}) as client:
        check(client.post("/api/v1/auth/login", json={
            "username": "bench", "password": password}).status_code == 200)
        for name, path in queries.items():
            runs = []
            for _ in range(20):
                started = time.perf_counter()
                check(client.get(f"/api/v1{path}").status_code == 200)
                runs.append((time.perf_counter() - started) * 1000)
            latency[name] = {"median_ms": round(statistics.median(runs), 1),
                             "p95_ms": round(statistics.quantiles(runs, n=20)[-1], 1)}
    result = {
        "machine": f"{platform.machine()}, {os.cpu_count()} CPUs, {platform.system()}",
        "first_10000_events": {"store_seconds": round(times[0][0], 2),
                               "detect_seconds": round(times[0][1], 2)},
        "last_10000_events": {"store_seconds": round(times[-1][0], 2),
                              "detect_seconds": round(times[-1][1], 2)},
        "events": events, "alerts": alerts, "events_table_mb": round(size / 1e6),
        "latency": latency,
    }
    (ROOT / "docs" / "benchmark.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
