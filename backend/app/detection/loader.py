"""Load shipped YAML rules and validate them against the ATT&CK snapshot."""

import hashlib
import json
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import ValidationError
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.config import get_settings
from app.detection.schema import RuleDefinition
from app.ingestion.parsers import PARSERS
from app.models import DetectionRule, MitreTechnique, RuleMitreMapping, RuleVersion


@lru_cache
def attack_snapshot() -> dict:
    path = get_settings().data_dir / "mitre/enterprise-attack-snapshot.json"
    return json.loads(path.read_text())


def attack_problems(rule: RuleDefinition) -> list[str]:
    """Unknown, revoked or misfiled technique IDs. Used at load time and in CI."""
    snapshot = attack_snapshot()
    active = {t["id"]: t for t in snapshot["techniques"]}
    retired = {t["id"]: t for t in snapshot["retired"]}
    problems = []
    for item in rule.mitre:
        if item.technique in retired:
            new = retired[item.technique]["replaced_by"]
            problems.append(f"{item.technique} was retired; use {new or 'another technique'}")
        elif item.technique not in active:
            problems.append(f"{item.technique} does not exist in ATT&CK {snapshot['version']}")
        elif item.tactic not in active[item.technique]["tactics"]:
            problems.append(f"{item.technique} does not belong to tactic {item.tactic}")
    return problems


def parse_rule(text: str) -> RuleDefinition:
    rule = RuleDefinition.model_validate(yaml.safe_load(text))
    if unknown := set(rule.event_source) - set(PARSERS):
        raise ValueError(f"{rule.rule_id}: unknown event sources {sorted(unknown)}")
    if problems := attack_problems(rule):
        raise ValueError(f"{rule.rule_id}: {'; '.join(problems)}")
    return rule


def load_rule_files(directory: Path | None = None) -> list[tuple[RuleDefinition, str]]:
    loaded: list[tuple[RuleDefinition, str]] = []
    for path in sorted((directory or get_settings().rules_dir).glob("*.yaml")):
        text = path.read_text()
        try:
            rule = parse_rule(text)
        except ValidationError as exc:
            details = "; ".join(f"{'.'.join(map(str, e['loc'])) or 'rule'}: {e['msg']}"
                                for e in exc.errors())
            raise ValueError(f"{path.name}: {details}") from exc
        except (ValueError, yaml.YAMLError) as exc:
            raise ValueError(f"{path.name}: {exc}") from exc
        loaded.append((rule, hashlib.sha256(text.encode()).hexdigest()))
    ids = [r.rule_id for r, _ in loaded]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate rule_id in rule files")
    return loaded


def sync_attack(db: Session) -> int:
    snapshot = attack_snapshot()
    rows = [{"technique_id": t["id"], "name": t["name"], "tactics": t["tactics"],
             "is_subtechnique": t["is_subtechnique"], "description": t["description"],
             "url": t["url"], "attack_version": snapshot["version"]}
            for t in snapshot["techniques"]]
    statement = insert(MitreTechnique).values(rows)
    db.execute(statement.on_conflict_do_update(index_elements=["technique_id"], set_={
        c: statement.excluded[c] for c in rows[0] if c != "technique_id"
    }))
    return len(rows)


def write_mappings(db: Session, rule: RuleDefinition) -> None:
    db.execute(delete(RuleMitreMapping).where(RuleMitreMapping.rule_id == rule.rule_id))
    db.add_all(RuleMitreMapping(rule_id=rule.rule_id, technique_id=m.technique, tactic=m.tactic)
               for m in rule.mitre)


def sync_rules(db: Session) -> dict[str, int]:
    """Install shipped rules. A rule changed by an analyst (version above the shipped one)
    is kept: its definition is updated only when the YAML file itself changes."""
    result = {"created": 0, "updated": 0, "unchanged": 0}
    existing = {r.rule_id: r for r in db.scalars(select(DetectionRule))}
    now = datetime.now(UTC)
    for rule, digest in load_rule_files():
        row = existing.get(rule.rule_id)
        if row is not None and row.source_hash == digest:
            result["unchanged"] += 1
            continue
        version = rule.version if row is None else row.version + 1
        rule = rule.model_copy(update={"version": version})
        if row is None:
            row = DetectionRule(rule_id=rule.rule_id)
            db.add(row)
            result["created"] += 1
        else:
            result["updated"] += 1
        apply_definition(row, rule, now)
        row.source_hash = digest
        db.flush()
        db.add(RuleVersion(rule_id=rule.rule_id, version=version, changed_by="system",
                           definition=rule.model_dump(mode="json"), change_note="Shipped rule"))
        write_mappings(db, rule)
    return result


def apply_definition(row: DetectionRule, rule: RuleDefinition, now: datetime) -> None:
    row.name, row.rule_type = rule.name, rule.type
    row.severity, row.confidence = rule.severity, rule.confidence
    row.enabled, row.version = rule.enabled, rule.version
    row.definition = rule.model_dump(mode="json")
    row.updated_at = now
