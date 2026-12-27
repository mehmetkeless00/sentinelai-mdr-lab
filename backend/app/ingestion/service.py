"""Ingestion: raw records -> normalised, enriched, deduplicated rows plus one job."""

import hashlib
import json
import time
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.config import get_settings
from app.errors import InvalidInput, TooLarge
from app.ingestion.enrich import enrich
from app.ingestion.event import NormalizedEvent
from app.ingestion.parsers import PARSERS, summary
from app.ingestion.readers import RawRecord
from app.metrics import EVENTS_INGESTED, INGEST_SECONDS
from app.models import Asset, IngestionBatch, IngestionError, PipelineJob, SecurityEvent

CHUNK = 1000
MAX_STORED_ERRORS = 200
# Sources that run on the machine they name; only these may create assets.
ENDPOINT_SOURCES = {"linux_auth", "windows_security", "sysmon", "edr"}


def dedup_hash(source_type: str, raw: dict[str, Any]) -> str:
    """Identity of a record is its exact content. Two byte-identical records are treated
    as one delivery repeated; sources that need more should send a record ID."""
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(f"{source_type}\n{canonical}".encode()).hexdigest()


def _explain(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        return "; ".join(
            f"{'.'.join(map(str, e['loc'])) or 'record'}: "
            f"{e['msg'].removeprefix('Value error, ')}" for e in exc.errors()[:3]
        )
    return str(exc)


def normalize(source_type: str, raw: dict[str, Any]) -> NormalizedEvent:
    parser = PARSERS.get(source_type)
    if parser is None:
        raise ValueError(f"unknown source_type: {str(source_type)[:40]!r}")
    fields = parser(raw)
    fields["message"] = fields["message"] or summary(fields)
    return enrich(NormalizedEvent(source_type=source_type, **fields))


def _unwrap(source_type: str, raw: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """`mixed` payloads carry {"source_type": ..., "record": {...}} per line."""
    if source_type != "mixed":
        return source_type, raw
    inner = raw.get("record")
    if not isinstance(inner, dict) or not isinstance(raw.get("source_type"), str):
        raise ValueError("mixed records need source_type and record")
    return raw["source_type"], inner


def ingest(
    db: Session, source_type: str, records: Iterable[RawRecord], *, input_format: str,
    submitted_by: str, filename: str | None = None, simulation_run_id: int | None = None,
) -> tuple[IngestionBatch, list[dict]]:
    """Store records in the caller's transaction. Returns the batch and rejected lines."""
    if source_type != "mixed" and source_type not in PARSERS:
        raise InvalidInput(f"Unknown source type: {source_type}",
                           {"supported": ["mixed", *PARSERS]})
    started = time.perf_counter()
    limit = get_settings().max_batch_events
    now = datetime.now(UTC)
    rows: dict[str, dict] = {}
    errors: list[dict] = []
    received = duplicates = 0
    for record in records:
        received += 1
        if received > limit:
            raise TooLarge(f"A batch may contain at most {limit} records")
        if record.data is None:
            errors.append({"line": record.line, "reason": record.error or "unreadable"})
            continue
        try:
            kind, raw = _unwrap(source_type, record.data)
            event = normalize(kind, raw)
        except (ValueError, TypeError, AttributeError) as exc:
            errors.append({"line": record.line, "reason": _explain(exc)[:500]})
            continue
        digest = dedup_hash(kind, raw)
        if digest in rows:
            duplicates += 1
            continue
        rows[digest] = event.model_dump() | {
            "event_id": f"evt_{digest[:24]}", "dedup_hash": digest, "received_at": now,
            "raw_event": raw, "simulation_run_id": simulation_run_id,
        }

    batch = IngestionBatch(source_type=source_type, input_format=input_format,
                           filename=(filename or "")[:255] or None, submitted_by=submitted_by,
                           received=received, rejected=len(errors))
    db.add(batch)
    db.flush()
    accepted = 0
    # One fixed order for everybody. Two uploads with the same records in a different order would
    # otherwise wait for each other's unique keys and end in a deadlock.
    values = [rows[digest] | {"batch_id": batch.id} for digest in sorted(rows)]
    for start in range(0, len(values), CHUNK):
        statement = (
            insert(SecurityEvent).on_conflict_do_nothing(index_elements=["dedup_hash"])
            .returning(SecurityEvent.id)
        )
        accepted += len(db.scalars(statement, values[start:start + CHUNK]).all())
    batch.accepted = accepted
    batch.duplicates = duplicates + len(values) - accepted
    db.add_all(IngestionError(batch_id=batch.id, **e) for e in errors[:MAX_STORED_ERRORS])
    if accepted:
        _touch_assets(db, batch.id)
        # Same transaction as the events: an event can never be stored without its job.
        db.add(PipelineJob(batch_id=batch.id))
    batch.duration_ms = int((time.perf_counter() - started) * 1000)
    db.flush()
    EVENTS_INGESTED.labels(source_type, "accepted").inc(accepted)
    EVENTS_INGESTED.labels(source_type, "duplicate").inc(batch.duplicates)
    EVENTS_INGESTED.labels(source_type, "rejected").inc(len(errors))
    INGEST_SECONDS.observe(time.perf_counter() - started)
    return batch, errors


def _touch_assets(db: Session, batch_id: int) -> None:
    seen = (
        select(SecurityEvent.hostname, func.min(SecurityEvent.timestamp),
               func.max(SecurityEvent.timestamp))
        .where(SecurityEvent.batch_id == batch_id, SecurityEvent.hostname.is_not(None),
               SecurityEvent.source_type.in_(ENDPOINT_SOURCES))
        .group_by(SecurityEvent.hostname).order_by(SecurityEvent.hostname)
    )
    values = [{"hostname": h, "first_seen": a, "last_seen": b, "asset_type": "unknown",
               "criticality": "medium"} for h, a, b in db.execute(seen)]
    if values:
        statement = insert(Asset).values(values)
        db.execute(statement.on_conflict_do_update(
            index_elements=["hostname"],
            set_={"first_seen": func.least(Asset.first_seen, statement.excluded.first_seen),
                  "last_seen": func.greatest(Asset.last_seen, statement.excluded.last_seen)},
        ))
