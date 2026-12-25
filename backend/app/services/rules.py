"""Rule tuning with version history."""

from datetime import UTC, datetime

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.loader import apply_definition
from app.detection.schema import RuleDefinition
from app.errors import InvalidInput, NotFound
from app.models import DetectionRule, RuleVersion
from app.services import audit

TUNABLE = ("enabled", "severity", "confidence", "threshold", "time_window_seconds",
           "exclusions")


def get_rule(db: Session, rule_id: str, *, lock: bool = False) -> DetectionRule:
    statement = select(DetectionRule).where(DetectionRule.rule_id == rule_id)
    row = db.scalar(statement.with_for_update() if lock else statement)
    if row is None:
        raise NotFound(f"Rule {rule_id} does not exist")
    return row


def merged(row: DetectionRule, changes: dict) -> RuleDefinition:
    """The current definition with tunable fields replaced, fully validated again."""
    try:
        rule = RuleDefinition.model_validate({**row.definition, **changes})
    except ValidationError as exc:
        raise InvalidInput("The rule would be invalid", [
            {"field": ".".join(map(str, e["loc"])), "message": e["msg"]} for e in exc.errors()
        ]) from exc
    if "threshold" in changes and rule.type in {"sequence", "first_seen"}:
        raise InvalidInput(f"A {rule.type} rule has no tunable threshold")
    return rule


def tune(db: Session, rule_id: str, changes: dict, note: str, actor: str) -> DetectionRule:
    row = get_rule(db, rule_id, lock=True)
    before = dict(row.definition)
    rule = merged(row, changes)
    diff = {k: {"old": before.get(k), "new": v}
            for k, v in rule.model_dump(mode="json").items()
            if k in TUNABLE and before.get(k) != v}
    if not diff:
        return row
    rule = rule.model_copy(update={"version": row.version + 1})
    apply_definition(row, rule, datetime.now(UTC))
    db.add(RuleVersion(rule_id=rule_id, version=rule.version, changed_by=actor,
                       definition=rule.model_dump(mode="json"), change_note=note))
    audit.record(db, actor, "rule.tuned", "rule", rule_id, changes=diff, note=note,
                 version=rule.version)
    db.flush()
    return row
