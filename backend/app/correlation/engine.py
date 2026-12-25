"""Pure correlation scoring between two alerts.

The score adds up shared evidence. Time proximity alone can never link two alerts: at least
one shared entity is required. A score is a reason to look at alerts together, not proof
that one caused the other.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from app.detection.loader import attack_snapshot
from app.ingestion.netinfo import is_internal

WEIGHTS = {"username": 35, "hostname": 30, "external_ip": 25, "process": 20, "artifact": 15,
           "tactic_progression": 15, "time_proximity": 15}
# Names shared by many people or machines say little about who acted.
SHARED_ACCOUNTS = {"root", "system", "administrator", "admin", "local service",
                   "network service"}
SHARED_FACTOR = 0.4
# An alert naming many users or hosts (for example password spraying) is weak evidence for
# any single one of them.
SPECIFIC_LIMIT = 3
BROAD_FACTOR = 0.5
ORDER = ["informational", "low", "medium", "high", "critical"]


@dataclass(frozen=True)
class AlertView:
    id: int
    severity: str
    first_at: datetime
    last_at: datetime
    entities: dict[str, list[str]]
    tactics: tuple[str, ...]


@dataclass
class Score:
    total: int = 0
    reasons: list[dict] = field(default_factory=list)
    shared_entity: bool = False

    def add(self, kind: str, points: float, detail: str, *, entity: bool = False) -> None:
        value = int(points)
        if value > 0:
            self.total += value
            self.reasons.append({"kind": kind, "points": value, "detail": detail})
            self.shared_entity = self.shared_entity or entity


def _values(alert: AlertView, *names: str) -> set[str]:
    return {v.lower() for n in names for v in alert.entities.get(n, [])}


def _is_shared_account(name: str) -> bool:
    return name in SHARED_ACCOUNTS or name.startswith("svc-") or name.endswith("$")


def _factor(a: set[str], b: set[str]) -> float:
    return BROAD_FACTOR if max(len(a), len(b)) > SPECIFIC_LIMIT else 1.0


def _names(values: set[str]) -> str:
    listed = sorted(values)
    return ", ".join(listed[:3]) + (f" and {len(listed) - 3} more" if len(listed) > 3 else "")


def _tactic_order() -> dict[str, int]:
    return {t["shortname"]: t["order"] for t in attack_snapshot()["tactics"]}


def score(a: AlertView, b: AlertView, window: timedelta) -> Score:
    result = Score()
    gap = max(a.first_at, b.first_at) - min(a.last_at, b.last_at)
    gap = max(gap, timedelta(0))
    if gap > window:
        return result

    users_a, users_b = _values(a, "username", "target_user"), _values(b, "username", "target_user")
    if users := users_a & users_b:
        factor = _factor(users_a, users_b)
        note = "" if factor == 1 else " (reduced: one alert covers many accounts)"
        if all(_is_shared_account(u) for u in users):
            factor *= SHARED_FACTOR
            note = " (reduced: shared or service account)"
        result.add("username", WEIGHTS["username"] * factor,
                   f"Same account: {_names(users)}{note}", entity=True)

    hosts_a, hosts_b = _values(a, "hostname"), _values(b, "hostname")
    hosts = hosts_a & hosts_b
    if hosts:
        factor = _factor(hosts_a, hosts_b)
        note = "" if factor == 1 else " (reduced: one alert covers many hosts)"
        result.add("hostname", WEIGHTS["hostname"] * factor,
                   f"Same host: {_names(hosts)}{note}", entity=True)

    ips = {ip for ip in _values(a, "source_ip", "destination_ip")
           & _values(b, "source_ip", "destination_ip") if not is_internal(ip)}
    if ips:
        result.add("external_ip", WEIGHTS["external_ip"], f"Same external address: {_names(ips)}",
                   entity=True)

    artifacts = (_values(a, "domain") & _values(b, "domain")) | (
        _values(a, "file_hash") & _values(b, "file_hash"))
    if artifacts:
        result.add("artifact", WEIGHTS["artifact"], f"Same domain or file: {_names(artifacts)}",
                   entity=True)

    if hosts:
        linked = (_values(a, "process_name") & _values(b, "parent_process", "process_name")) | (
            _values(b, "process_name") & _values(a, "parent_process"))
        if linked:
            result.add("process", WEIGHTS["process"],
                       f"Related process on the same host: {_names(linked)}")

    if not result.shared_entity:
        return Score()

    earlier, later = (a, b) if a.first_at <= b.first_at else (b, a)
    order = _tactic_order()
    before = [order[t] for t in earlier.tactics if t in order]
    after = [order[t] for t in later.tactics if t in order]
    if before and after and max(after) > min(before) and set(before) != set(after):
        result.add("tactic_progression", WEIGHTS["tactic_progression"],
                   f"Tactics advance: {' / '.join(earlier.tactics)} then "
                   f"{' / '.join(later.tactics)}")
    closeness = 1 - gap / window
    minutes = int(gap.total_seconds() // 60)
    result.add("time_proximity", WEIGHTS["time_proximity"] * closeness,
               "Overlapping in time" if not gap else f"{minutes} minutes apart")
    return result


def incident_severity(alerts: list[AlertView]) -> str:
    """Highest alert severity, one level more when three or more tactics are involved."""
    level = max(ORDER.index(a.severity) for a in alerts)
    if len({t for a in alerts for t in a.tactics}) >= 3:
        level = min(level + 1, len(ORDER) - 1)
    return ORDER[level]
