from pathlib import PurePath
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from sqlalchemy import select

from app.api.deps import Db, Viewer, ingest_actor
from app.config import get_settings
from app.errors import InvalidInput, TooLarge
from app.ingestion.parsers import PARSERS
from app.ingestion.readers import read_payload, records_from_list
from app.ingestion.service import ingest
from app.models import IngestionBatch
from app.schemas.common import UtcDatetime
from app.schemas.events import (
    BatchOut,
    EventDetail,
    EventPage,
    IngestIn,
    IngestOut,
    RejectedLine,
)
from app.security.ratelimit import limiter
from app.services import events as service

router = APIRouter(prefix="/events", tags=["events"])
Actor = Annotated[str, Depends(ingest_actor)]
SUFFIXES = {".json": "json", ".ndjson": "ndjson", ".jsonl": "ndjson", ".csv": "csv",
            ".log": "text", ".txt": "text"}
SHOWN_ERRORS = 50


def _result(batch: IngestionBatch, errors: list[dict]) -> IngestOut:
    return IngestOut(batch_id=batch.id, received=batch.received, accepted=batch.accepted,
                     duplicates=batch.duplicates, rejected=batch.rejected,
                     duration_ms=batch.duration_ms,
                     errors=[RejectedLine(**e) for e in errors[:SHOWN_ERRORS]])


@router.get("", response_model=EventPage)
def list_events(
    _: Viewer, db: Db,
    q: Annotated[str | None, Query(max_length=200, pattern=r"^[^\x00]*$")] = None,
    start: UtcDatetime | None = None, end: UtcDatetime | None = None,
    source_type: Annotated[list[str] | None, Query()] = None,
    event_category: Annotated[list[str] | None, Query()] = None,
    event_action: str | None = None, event_outcome: str | None = None,
    severity: Annotated[list[str] | None, Query()] = None,
    username: str | None = None, hostname: str | None = None, ip: str | None = None,
    simulation_run_id: int | None = None, cursor: Annotated[str | None, Query(max_length=200)]
    = None, limit: Annotated[int, Query(ge=1, le=200)] = 50,
    order: Literal["asc", "desc"] = "desc",
) -> EventPage:
    filters = service.EventFilter(q, start, end, source_type, event_category, event_action,
                                  event_outcome, severity, username, hostname, ip,
                                  simulation_run_id)
    return service.search(db, filters, cursor, limit, order == "desc")


@router.get("/sources")
def sources(_: Viewer) -> dict:
    s = get_settings()
    return {"source_types": ["mixed", *PARSERS], "formats": sorted(set(SUFFIXES.values())),
            "text_sources": ["linux_auth", "web_access"], "max_upload_bytes": s.max_upload_bytes,
            "max_batch_events": s.max_batch_events}


@router.get("/batches", response_model=list[BatchOut])
def batches(_: Viewer, db: Db, limit: Annotated[int, Query(ge=1, le=100)] = 20):  # type: ignore[no-untyped-def]
    return db.scalars(select(IngestionBatch).order_by(IngestionBatch.id.desc()).limit(limit))


@router.get("/{event_id}", response_model=EventDetail)
def get_event(event_id: int, _: Viewer, db: Db) -> EventDetail:
    return service.detail(db, event_id)


@router.post("/ingest", response_model=IngestOut, status_code=202)
def ingest_events(body: IngestIn, actor: Actor, db: Db) -> IngestOut:
    """Accept raw records of one source, or `mixed` records that name their source."""
    limiter.check(f"ingest:{actor}", get_settings().ingest_rate_per_minute)
    return _result(*ingest(db, body.source_type, records_from_list(body.events),
                           input_format="api", submitted_by=actor))


@router.post("/upload", response_model=IngestOut, status_code=202)
def upload(actor: Actor, db: Db, file: Annotated[UploadFile, File()],
           source_type: Annotated[str, Form()]) -> IngestOut:
    settings = get_settings()
    limiter.check(f"ingest:{actor}", settings.ingest_rate_per_minute)
    # Only the final name is kept, and only for display. The file is never written to disk.
    name = PurePath((file.filename or "").replace("\\", "/").replace("\x00", "")).name
    input_format = SUFFIXES.get(PurePath(name).suffix.lower())
    if input_format is None:
        raise InvalidInput(f"Unsupported file type. Use one of {', '.join(SUFFIXES)}")
    data = file.file.read(settings.max_upload_bytes + 1)
    if len(data) > settings.max_upload_bytes:
        raise TooLarge(f"The file is larger than {settings.max_upload_bytes // 1024**2} MB")
    if not data.strip():
        raise InvalidInput("The file is empty")
    return _result(*ingest(db, source_type, read_payload(data, input_format, source_type),
                           input_format=input_format, submitted_by=actor, filename=name))
