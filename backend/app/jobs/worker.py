"""Pipeline worker. Claims jobs from PostgreSQL and runs detection and correlation.

The claim, all results and the job's final state share one transaction. If the process dies,
the row lock is released and the job is still `queued`, so nothing is lost or done twice.
"""

import threading
import time
from datetime import UTC, datetime

import structlog
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.correlation.service import correlate
from app.db import get_sessionmaker, session_scope
from app.detection.service import run_rules
from app.enrichment.matching import match_events
from app.metrics import JOB_SECONDS, JOBS, QUEUE_DEPTH
from app.models import PipelineJob

log = structlog.get_logger("worker")
MAX_ATTEMPTS = 3
# Alert deduplication and correlation read, then write. One pipeline transaction at a time
# keeps that correct even if several workers run. To scale out, lock per entity instead.
PIPELINE_LOCK = 0x5E27


def process_batch(db: Session, batch_id: int) -> dict:
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": PIPELINE_LOCK})
    indicators = match_events(db, batch_id=batch_id)
    alerts = run_rules(db, batch_id)
    incidents = correlate(db, alerts)
    return {"indicator_matches": indicators, "alerts": sorted(a.id for a in alerts),
            "incidents": incidents}


def run_next_job() -> bool:
    """Process one job. Returns False when the queue is empty."""
    started = time.perf_counter()
    job_id: int | None = None
    try:
        with session_scope() as db:
            job = db.scalar(
                select(PipelineJob).where(PipelineJob.state == "queued")
                .order_by(PipelineJob.id).limit(1).with_for_update(skip_locked=True)
            )
            if job is None:
                return False
            job_id = job.id
            job.started_at = datetime.now(UTC)
            job.attempts += 1
            job.result = process_batch(db, job.batch_id)
            job.state, job.finished_at = "done", datetime.now(UTC)
            result = job.result
    except Exception as exc:
        if job_id is None:
            raise
        log.exception("job_failed", job_id=job_id)
        with session_scope() as db:
            job = db.get_one(PipelineJob, job_id, with_for_update=True)
            job.attempts += 1
            job.last_error = f"{type(exc).__name__}: {exc}"[:2000]
            job.state = "failed" if job.attempts >= MAX_ATTEMPTS else "queued"
        JOBS.labels("failed").inc()
        return True
    seconds = time.perf_counter() - started
    JOB_SECONDS.observe(seconds)
    JOBS.labels("done").inc()
    log.info("job_done", job_id=job_id, seconds=round(seconds, 3),
             alerts=len(result["alerts"]), incidents=len(result["incidents"]))
    return True


def drain() -> int:
    """Process every queued job now (seeding, tests, evaluation)."""
    count = 0
    while run_next_job():
        count += 1
    return count


class Worker(threading.Thread):
    def __init__(self) -> None:
        super().__init__(name="pipeline-worker", daemon=True)
        self._stopping = threading.Event()
        self.last_beat: float = time.monotonic()

    def run(self) -> None:
        poll = get_settings().worker_poll_seconds
        while not self._stopping.is_set():
            self.last_beat = time.monotonic()
            try:
                busy = run_next_job()
                with get_sessionmaker()() as db:
                    QUEUE_DEPTH.set(db.scalar(
                        select(func.count()).select_from(PipelineJob)
                        .where(PipelineJob.state == "queued")) or 0)
            except Exception:
                log.exception("worker_error")
                busy = False
                self._stopping.wait(2)
            if not busy:
                self._stopping.wait(poll)

    def stop(self) -> None:
        self._stopping.set()
