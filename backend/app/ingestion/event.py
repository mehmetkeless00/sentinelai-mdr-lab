"""The common event schema every source is normalised into."""

from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.ingestion.netinfo import parse_ip

Severity = Literal["informational", "low", "medium", "high", "critical"]
MAX_FUTURE = timedelta(hours=24)


def parse_timestamp(value: Any) -> datetime:
    """Accept ISO 8601 or epoch seconds/milliseconds. A missing offset is read as UTC."""
    if isinstance(value, bool) or value is None:
        raise ValueError("timestamp is missing")
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, int | float) or (isinstance(value, str) and value.strip().isdigit()):
        seconds = float(value)
        if seconds > 1e11:  # milliseconds
            seconds /= 1000
        try:
            parsed = datetime.fromtimestamp(seconds, UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError("timestamp is out of range") from exc
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.strip())
        except ValueError as exc:
            raise ValueError(f"timestamp is not ISO 8601 or epoch: {value[:40]!r}") from exc
    else:
        raise ValueError("timestamp has an unsupported type")
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timestamp: datetime
    source_type: str
    event_category: str = Field(max_length=32)
    event_action: str = Field(max_length=64)
    event_outcome: Literal["success", "failure", "unknown"] = "unknown"
    severity: Severity = "informational"
    source_ip: str | None = None
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_ip: str | None = None
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    hostname: str | None = Field(default=None, max_length=255)
    username: str | None = Field(default=None, max_length=255)
    process_name: str | None = Field(default=None, max_length=255)
    parent_process: str | None = Field(default=None, max_length=255)
    command_line: str | None = Field(default=None, max_length=8192)
    file_hash: str | None = Field(default=None, max_length=128)
    domain: str | None = Field(default=None, max_length=255)
    url: str | None = Field(default=None, max_length=4096)
    network_protocol: str | None = Field(default=None, max_length=16)
    bytes_out: int | None = Field(default=None, ge=0, le=2**62)
    message: str = Field(default="", max_length=8192)
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp", mode="before")
    @classmethod
    def _timestamp(cls, value: Any) -> datetime:
        parsed = parse_timestamp(value)
        if parsed > datetime.now(UTC) + MAX_FUTURE:
            raise ValueError("timestamp is more than 24 hours in the future")
        return parsed

    @field_validator("source_ip", "destination_ip", mode="before")
    @classmethod
    def _ip(cls, value: Any) -> str | None:
        if value in (None, "", "-"):
            return None
        ip = parse_ip(str(value))
        if ip is None:
            raise ValueError(f"not an IP address: {str(value)[:45]!r}")
        return str(ip)
