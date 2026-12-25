from fastapi import APIRouter
from sqlalchemy import func, select

from app.api.deps import Db, Viewer
from app.detection.loader import attack_snapshot
from app.errors import NotFound
from app.models import (
    Alert,
    DetectionRule,
    Incident,
    IncidentAlert,
    MitreTechnique,
    RuleMitreMapping,
)

router = APIRouter(prefix="/mitre", tags=["mitre"])
DISCLAIMER = ("A mapped rule means that at least one behaviour of a technique can raise an alert. "
              "It does not mean that every way of performing the technique is detected.")


@router.get("/matrix")
def matrix(_: Viewer, db: Db) -> dict:
    snapshot = attack_snapshot()
    alerts = {r: n for r, n in db.execute(select(Alert.rule_id, func.count())
                                          .group_by(Alert.rule_id))}
    cells: dict[tuple[str, str], dict] = {}
    for mapping, technique, rule in db.execute(
        select(RuleMitreMapping, MitreTechnique, DetectionRule)
        .join(MitreTechnique, MitreTechnique.technique_id == RuleMitreMapping.technique_id)
        .join(DetectionRule, DetectionRule.rule_id == RuleMitreMapping.rule_id)
        .order_by(MitreTechnique.technique_id, DetectionRule.rule_id)
    ):
        cell = cells.setdefault((mapping.tactic, technique.technique_id), {
            "id": technique.technique_id, "name": technique.name, "url": technique.url,
            "rules": [], "alert_count": 0, "enabled_rules": 0})
        cell["rules"].append({"rule_id": rule.rule_id, "name": rule.name,
                              "enabled": rule.enabled})
        cell["alert_count"] += alerts.get(rule.rule_id, 0)
        cell["enabled_rules"] += rule.enabled
    totals = {t["shortname"]: 0 for t in snapshot["tactics"]}
    for technique in snapshot["techniques"]:
        for name in technique["tactics"]:
            totals[name] += 1
    covered = {t for (_, t), c in cells.items() if c["enabled_rules"]}
    return {
        "attack": {k: snapshot[k] for k in ("version", "source_url", "source_sha256",
                                            "source_modified", "retrieved_at", "notice",
                                            "terms_url")},
        "disclaimer": DISCLAIMER,
        "summary": {"covered_techniques": len(covered),
                    "total_techniques": len(snapshot["techniques"]),
                    "covered_tactics": len({t for (t, _), c in cells.items()
                                            if c["enabled_rules"]}),
                    "total_tactics": len(snapshot["tactics"])},
        "tactics": [{**t, "technique_total": totals[t["shortname"]],
                     "techniques": [c for (name, _), c in cells.items()
                                    if name == t["shortname"]]}
                    for t in snapshot["tactics"]],
    }


@router.get("/techniques/{technique_id}")
def technique(technique_id: str, _: Viewer, db: Db) -> dict:
    row = db.get(MitreTechnique, technique_id)
    if row is None:
        retired = {t["id"]: t for t in attack_snapshot()["retired"]}
        if old := retired.get(technique_id):
            raise NotFound(f"{technique_id} was retired from ATT&CK",
                           {"replaced_by": old["replaced_by"]})
        raise NotFound(f"Technique {technique_id} does not exist")
    rules = list(db.scalars(select(DetectionRule).join(RuleMitreMapping).where(
        RuleMitreMapping.technique_id == technique_id).distinct().order_by(
        DetectionRule.rule_id)))
    ids = [r.rule_id for r in rules]
    alerts = db.scalars(select(Alert).where(Alert.rule_id.in_(ids))
                        .order_by(Alert.created_at.desc()).limit(10))
    incidents = db.scalars(select(Incident).where(Incident.id.in_(
        select(IncidentAlert.incident_id).join(Alert, Alert.id == IncidentAlert.alert_id)
        .where(Alert.rule_id.in_(ids)))).order_by(Incident.created_at.desc()).limit(10))
    return {
        "id": row.technique_id, "name": row.name, "tactics": row.tactics, "url": row.url,
        "description": row.description, "is_subtechnique": row.is_subtechnique,
        "attack_version": row.attack_version,
        "rules": [{"rule_id": r.rule_id, "name": r.name, "enabled": r.enabled} for r in rules],
        "alerts": [{"id": a.id, "title": a.title, "severity": a.severity, "status": a.status}
                   for a in alerts],
        "incidents": [{"id": i.id, "title": i.title, "severity": i.severity, "status": i.status}
                      for i in incidents],
    }
