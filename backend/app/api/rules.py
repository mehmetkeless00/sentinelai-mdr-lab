from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends
from pydantic import Field
from sqlalchemy import func, select

from app.api.deps import Admin, Analyst, Db, Period, Viewer
from app.detection.service import backtest
from app.models import Alert, DetectionRule, RuleVersion
from app.schemas.common import In, Out, Severity
from app.services import rules as service
from app.services.alerts import techniques_for

router = APIRouter(prefix="/rules", tags=["rules"])


class RuleOut(Out):
    rule_id: str
    name: str
    rule_type: str
    severity: str
    confidence: int
    enabled: bool
    version: int
    updated_at: datetime
    definition: dict


class RuleRow(RuleOut):
    alert_count: int
    false_positives: int
    resolved: int


class VersionOut(Out):
    version: int
    changed_by: str
    change_note: str
    created_at: datetime


class RuleDetail(RuleRow):
    techniques: list[dict]
    versions: list[VersionOut]


class RuleChanges(In):
    enabled: bool | None = None
    severity: Severity | None = None
    confidence: int | None = Field(default=None, ge=0, le=100)
    threshold: float | None = Field(default=None, gt=0, le=1e15)
    time_window_seconds: int | None = Field(default=None, ge=10, le=86_400)
    exclusions: list[dict[str, Any]] | None = Field(default=None, max_length=50)

    def values(self) -> dict:
        return {k: getattr(self, k) for k in self.model_fields_set
                if k != "note" and getattr(self, k) is not None}


class RuleTune(RuleChanges):
    note: str = Field(min_length=3, max_length=500, pattern=r"^[^\x00]+$")


def _stats(db: Db, rule_id: str | None = None) -> dict[str, tuple[int, int, int]]:
    query = select(Alert.rule_id, func.count(),
                   func.count().filter(Alert.disposition == "false_positive"),
                   func.count().filter(Alert.status == "resolved")).group_by(Alert.rule_id)
    if rule_id:
        query = query.where(Alert.rule_id == rule_id)
    return {r: (n, fp, done) for r, n, fp, done in db.execute(query)}


def _row(rule: DetectionRule, stats: dict) -> dict:
    n, fp, done = stats.get(rule.rule_id, (0, 0, 0))
    return {**RuleOut.model_validate(rule).model_dump(), "alert_count": n,
            "false_positives": fp, "resolved": done}


@router.get("", response_model=list[RuleRow])
def list_rules(_: Viewer, db: Db) -> list[dict]:
    stats = _stats(db)
    return [_row(r, stats) for r in db.scalars(select(DetectionRule).order_by(
        DetectionRule.rule_id))]


@router.get("/{rule_id}", response_model=RuleDetail)
def get_rule(rule_id: str, _: Viewer, db: Db) -> dict:
    rule = service.get_rule(db, rule_id)
    versions = db.scalars(select(RuleVersion).where(RuleVersion.rule_id == rule_id)
                          .order_by(RuleVersion.version.desc()))
    return {**_row(rule, _stats(db, rule_id)),
            "techniques": techniques_for(db, rule.definition["mitre"]), "versions": list(versions)}


@router.patch("/{rule_id}", response_model=RuleOut)
def tune(rule_id: str, body: RuleTune, user: Admin, db: Db) -> DetectionRule:
    """Change tunable fields. Every change creates a new version with a reason."""
    return service.tune(db, rule_id, body.values(), body.note, user.username)


@router.post("/{rule_id}/backtest")
def run_backtest(rule_id: str, body: RuleChanges, _: Analyst, db: Db,
                 period: Annotated[Period, Depends()]) -> dict:
    """Compare the current rule with proposed changes over stored events. Writes nothing."""
    row = service.get_rule(db, rule_id)
    changes = {k: v for k, v in body.values().items() if k != "enabled"}
    current = backtest(db, service.merged(row, {}), period.start, period.end)
    proposed = backtest(db, service.merged(row, changes), period.start, period.end)
    return {"start": period.start, "end": period.end, "current": current, "proposed": proposed}
