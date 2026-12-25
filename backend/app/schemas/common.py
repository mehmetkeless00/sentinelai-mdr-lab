from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, StringConstraints

Severity = Literal["informational", "low", "medium", "high", "critical"]


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


UtcDatetime = Annotated[datetime, AfterValidator(_utc)]
# PostgreSQL cannot store NUL characters; reject them as invalid input instead of failing.
Line = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255,
                                        pattern=r"^[^\x00]+$")]
Prose = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=5000,
                                         pattern=r"^[^\x00]+$")]


class In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page[T](BaseModel):
    items: list[T]
    total: int
    page: int
    page_size: int


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: Any = None


class ErrorResponse(BaseModel):
    error: ErrorDetail


class NoteIn(In):
    body: Prose


class NoteOut(Out):
    id: int
    author: str
    body: str
    created_at: datetime


class AuditOut(Out):
    id: int
    actor: str
    action: str
    entity_type: str
    entity_id: str
    details: dict
    created_at: datetime
