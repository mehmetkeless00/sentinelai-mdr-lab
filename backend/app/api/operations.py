"""Simulations, reports, metrics, audit trail, settings and health."""

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field
from sqlalchemy import func, select, text

from app.api.deps import Admin, Analyst, Db, Paging, Period, Viewer
from app.config import get_settings
from app.errors import NotFound
from app.models import AuditLog, SimulationRun
from app.schemas.alerts import AlertOut
from app.schemas.common import AuditOut, In, Out, Page
from app.security.ratelimit import limiter
from app.services import reports
from app.services.overview import overview, pipeline_health
from app.simulation.scenarios import SCENARIOS
from app.simulation.service import run_result, start_run

router = APIRouter()
TimeRange = Annotated[Period, Depends()]


class RunIn(In):
    scenario_id: str
    seed: int | None = Field(default=None, ge=0, le=2_000_000_000)


class RunOut(Out):
    id: int
    scenario_id: str
    seed: int
    started_by: str
    event_count: int
    expected_rules: list[str]
    created_at: datetime


class RunDetail(RunOut):
    state: str
    alerts: list[AlertOut]
    incident_ids: list[int]
    missing_rules: list[str]
    unexpected_rules: list[str]
    matches_expectation: bool


class ScenarioOut(BaseModel):
    id: str
    name: str
    category: str
    description: str
    expected_rules: list[str]
    expects_incident: bool
    expected_outcome: str
    suggested_verdict: str


@router.get("/simulations/scenarios", tags=["simulations"], response_model=list[ScenarioOut])
def scenarios(_: Viewer) -> list[ScenarioOut]:
    return [ScenarioOut(**{k: getattr(s, k) for k in ScenarioOut.model_fields})
            for s in SCENARIOS.values()]


@router.post("/simulations", tags=["simulations"], response_model=RunOut, status_code=202)
def run_simulation(body: RunIn, user: Analyst, db: Db) -> SimulationRun:
    limiter.check(f"simulate:{user.username}", 20)
    return start_run(db, body.scenario_id, body.seed, user.username)


@router.get("/simulations", tags=["simulations"], response_model=list[RunOut])
def runs(_: Viewer, db: Db, limit: Annotated[int, Query(ge=1, le=100)] = 20):  # type: ignore[no-untyped-def]
    return db.scalars(select(SimulationRun).order_by(SimulationRun.id.desc()).limit(limit))


@router.get("/simulations/{run_id}", tags=["simulations"], response_model=RunDetail)
def get_run(run_id: int, _: Viewer, db: Db) -> RunDetail:
    run = db.get(SimulationRun, run_id)
    if run is None:
        raise NotFound("The simulation run does not exist")
    result = run_result(db, run)
    result["alerts"] = [AlertOut.model_validate(a) for a in result["alerts"]]
    return RunDetail(**RunOut.model_validate(run).model_dump(), **result)


@router.get("/metrics/overview", tags=["metrics"])
def metrics_overview(_: Viewer, db: Db, period: TimeRange) -> dict:
    return overview(db, period.start, period.end)


@router.get("/metrics/pipeline", tags=["metrics"])
def metrics_pipeline(_: Viewer, db: Db) -> dict:
    return pipeline_health(db)


internal = APIRouter()


@internal.get("/internal/metrics", include_in_schema=False)
def metrics_prometheus() -> Response:
    """For a scraper on the internal network. It has no login, so it lives outside /api: the UI
    proxy forwards /api only and cannot be tricked into serving it."""
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@router.get("/reports/summary.md", tags=["reports"])
def summary_report(_: Viewer, db: Db, period: TimeRange) -> Response:
    return Response(reports.period_markdown(db, period.start, period.end),
                    media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="summary.md"'})


@router.get("/audit", tags=["audit"], response_model=Page[AuditOut])
def audit_trail(_: Admin, db: Db, paging: Annotated[Paging, Depends()],
                actor: str | None = None, action: str | None = None) -> Page[AuditOut]:
    query = select(AuditLog)
    if actor:
        query = query.where(AuditLog.actor == actor)
    if action:
        query = query.where(AuditLog.action.startswith(action, autoescape=True))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(query.order_by(AuditLog.id.desc()).offset(paging.offset)
                      .limit(paging.page_size))
    return Page(items=[AuditOut.model_validate(r) for r in rows], total=total,
                page=paging.page, page_size=paging.page_size)


@router.get("/settings", tags=["settings"])
def settings_view(_: Viewer) -> dict:
    """Effective, non-secret settings. They are changed through the environment."""
    s = get_settings()
    return {k: getattr(s, k) for k in (
        "env", "session_hours", "max_upload_bytes", "max_batch_events", "login_rate_per_minute",
        "ingest_rate_per_minute", "business_timezone", "business_start_hour",
        "business_end_hour", "correlation_window_minutes", "correlation_threshold",
        "llm_provider", "ollama_model", "semantic_search")}


@router.get("/health/live", tags=["health"])
def live() -> dict:
    return {"status": "ok"}


@router.get("/health", tags=["health"])
def ready(request: Request, response: Response, db: Db) -> dict:
    db.execute(text("SELECT 1"))
    worker = getattr(request.app.state, "worker", None)
    alive = worker is None or worker.is_alive()
    if not alive:
        response.status_code = 503
    return {"status": "ok" if alive else "degraded", "database": "ok",
            "worker": "disabled" if worker is None else "ok" if alive else "stopped"}
