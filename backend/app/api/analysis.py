from datetime import datetime
from typing import Literal

from fastapi import APIRouter
from pydantic import Field

from app.analysis import llm, service
from app.api.deps import Analyst, Db, Viewer
from app.config import get_settings
from app.knowledge.store import stats
from app.schemas.common import In, Out
from app.security.ratelimit import limiter

router = APIRouter(prefix="/ai", tags=["analysis"])
Subject = Literal["alert", "incident"]


class AnalysisOut(Out):
    id: int
    subject_type: str
    subject_id: int
    engine: str
    model: str | None
    requested_by: str
    output: dict
    validation: dict
    duration_ms: int
    created_at: datetime


class AnalyseIn(In):
    subject_type: Subject
    subject_id: int
    use_llm: bool = False


class AskIn(In):
    question: str = Field(min_length=3, max_length=500, pattern=r"^[^\x00]+$")
    use_llm: bool = False


@router.get("/status")
def status(_: Viewer, db: Db) -> dict:
    provider = llm.get_provider()
    return {
        "provider": provider.name if provider else "none",
        "model": provider.model if provider else None,
        "available": provider.available() if provider else False,
        "retrieval": "bm25+embeddings" if get_settings().semantic_search else "bm25",
        "knowledge": stats(db),
    }


@router.post("/analyses", response_model=list[AnalysisOut], status_code=201)
def analyse(body: AnalyseIn, user: Analyst, db: Db):  # type: ignore[no-untyped-def]
    limiter.check(f"ai:{user.username}", 30)
    return service.analyse(db, body.subject_type, body.subject_id, body.use_llm, user.username)


@router.get("/analyses/{subject_type}/{subject_id}", response_model=list[AnalysisOut])
def latest(subject_type: Subject, subject_id: int, _: Viewer, db: Db):  # type: ignore[no-untyped-def]
    return service.latest(db, subject_type, subject_id)


@router.post("/ask")
def ask(body: AskIn, user: Viewer, db: Db) -> dict:
    limiter.check(f"ai:{user.username}", 30)
    return service.ask(db, body.question, body.use_llm)
