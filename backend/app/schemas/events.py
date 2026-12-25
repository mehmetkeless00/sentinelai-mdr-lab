from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.schemas.common import In, Out


class EventOut(Out):
    id: int
    event_id: str
    timestamp: datetime
    received_at: datetime
    source_type: str
    event_category: str
    event_action: str
    event_outcome: str
    severity: str
    source_ip: str | None
    source_port: int | None
    destination_ip: str | None
    destination_port: int | None
    hostname: str | None
    username: str | None
    process_name: str | None
    parent_process: str | None
    command_line: str | None
    file_hash: str | None
    domain: str | None
    url: str | None
    network_protocol: str | None
    bytes_out: int | None
    message: str
    attributes: dict
    simulation_run_id: int | None


class EventDetail(EventOut):
    raw_event: dict
    alert_ids: list[int] = []
    indicators: list[dict] = []


class EventPage(BaseModel):
    items: list[EventOut]
    next_cursor: str | None
    total: int = Field(description="Matching events, counted up to 10,000")
    total_capped: bool


class IngestIn(In):
    source_type: str
    events: list[Any] = Field(min_length=1)


class RejectedLine(BaseModel):
    line: int
    reason: str


class IngestOut(BaseModel):
    batch_id: int
    received: int
    accepted: int
    duplicates: int
    rejected: int
    duration_ms: int
    errors: list[RejectedLine]


class BatchOut(Out):
    id: int
    source_type: str
    input_format: str
    filename: str | None
    submitted_by: str
    received: int
    accepted: int
    duplicates: int
    rejected: int
    duration_ms: int
    created_at: datetime
