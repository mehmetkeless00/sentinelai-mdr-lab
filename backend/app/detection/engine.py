"""Pure detection engine: (rule, events) -> hits. No database and no AI.

Evaluation uses event time, not arrival time. The caller passes every event in the affected
window and marks which ones are new; a hit is reported only if it contains a new event.
"""

import ipaddress
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from app.detection.schema import COLUMN_FIELDS, Condition, RuleDefinition, Selection
from app.ingestion.netinfo import parse_ip


@dataclass(frozen=True, slots=True)
class Event:
    id: int
    timestamp: datetime
    fields: dict[str, Any]

    def get(self, name: str) -> Any:
        if name in COLUMN_FIELDS:
            return self.fields.get(name)
        return (self.fields.get("attributes") or {}).get(name)


@dataclass
class Hit:
    group: dict[str, Any]
    events: list[Event]
    measured: float
    explanation: dict[str, Any]
    confidence: int
    first_at: datetime = field(init=False)
    last_at: datetime = field(init=False)

    def __post_init__(self) -> None:
        self.first_at = min(e.timestamp for e in self.events)
        self.last_at = max(e.timestamp for e in self.events)


# --- Conditions ---------------------------------------------------------------------------


def _same(actual: Any, expected: Any) -> bool:
    if isinstance(actual, str) and isinstance(expected, str):
        return actual.lower() == expected.lower()
    if isinstance(actual, bool) != isinstance(expected, bool):
        return False
    return actual == expected


def _in_network(actual: Any, network: str) -> bool:
    ip = parse_ip(str(actual))
    net = ipaddress.ip_network(network)
    return ip is not None and ip.version == net.version and ip in net


_TEXT: dict[str, Callable[[str, str], bool]] = {
    "contains": lambda a, b: b in a,
    "startswith": lambda a, b: a.startswith(b),
    "endswith": lambda a, b: a.endswith(b),
}
_ORDER: dict[str, Callable[[float, float], bool]] = {
    "gt": lambda a, b: a > b, "gte": lambda a, b: a >= b,
    "lt": lambda a, b: a < b, "lte": lambda a, b: a <= b,
}


def check(condition: Condition, event: Event) -> bool:
    """A missing field satisfies only `exists: false`, `neq` and `not_in`."""
    actual, op, expected = event.get(condition.field), condition.op, condition.value
    if op == "exists":
        return (actual is not None) == expected
    if actual is None:
        return op in {"neq", "not_in"}
    if op == "eq":
        return _same(actual, expected)
    if op == "neq":
        return not _same(actual, expected)
    if op in {"in", "not_in"}:
        return any(_same(actual, v) for v in expected) == (op == "in")
    if op == "contains_any":
        return any(str(v).lower() in str(actual).lower() for v in expected)
    if op == "cidr":
        return _in_network(actual, expected)
    if op in _TEXT:
        return _TEXT[op](str(actual).lower(), expected.lower())
    if isinstance(actual, bool) or not isinstance(actual, int | float):
        return False
    return _ORDER[op](actual, expected)


def selects(selection: Selection, event: Event) -> bool:
    return all(check(c, event) for c in selection.all) and (
        not selection.any or any(check(c, event) for c in selection.any)
    )


def matches_rule(rule: RuleDefinition, event: Event) -> bool:
    return any(selects(s, event) for s in rule.selections) and not any(
        check(c, event) for c in rule.exclusions
    )


# --- Grouping and windows -----------------------------------------------------------------


def group_key(rule: RuleDefinition, event: Event) -> tuple | None:
    """None when a grouping field is missing: such events cannot be attributed."""
    key = tuple(event.get(name) for name in rule.grouping_fields)
    return None if any(v is None for v in key) else key


def _episodes(rule: RuleDefinition, events: list[Event]) -> list[tuple[list[Event], float]]:
    """Slide the window over time-ordered events. Overlapping qualifying windows merge into
    one episode, reported with the highest value measured in any single window."""
    span = timedelta(seconds=rule.time_window_seconds)
    out: list[tuple[int, int, float]] = []  # start index, end index, best value
    left = 0
    counts: dict[str, int] = defaultdict(int)
    total = 0.0
    for right, event in enumerate(events):
        value = event.get(rule.value_field) if rule.value_field else None
        if rule.type == "value_count" and value is not None:
            counts[str(value).lower()] += 1
        elif rule.type == "value_sum" and isinstance(value, int | float):
            total += value
        while event.timestamp - events[left].timestamp > span:
            old = events[left].get(rule.value_field) if rule.value_field else None
            if rule.type == "value_count" and old is not None:
                counts[str(old).lower()] -= 1
                if not counts[str(old).lower()]:
                    del counts[str(old).lower()]
            elif rule.type == "value_sum" and isinstance(old, int | float):
                total -= old
            left += 1
        measured = {"value_count": len(counts), "value_sum": total}.get(
            rule.type, right - left + 1
        )
        if measured >= rule.threshold:
            if out and left <= out[-1][1]:
                start, _, best = out[-1]
                out[-1] = (start, right, max(best, measured))
            else:
                out.append((left, right, measured))
    return [(events[a:b + 1], best) for a, b, best in out]


def _sequences(rule: RuleDefinition, events: list[Event]) -> list[tuple[list[Event], float]]:
    """Find completions of the last step preceded, inside the window, by enough events of
    each earlier step in order. Greedy from the end; one hit per completing event cluster."""
    span = timedelta(seconds=rule.time_window_seconds)
    first, *middle, last = rule.steps
    earlier = [first, *middle]
    found: list[tuple[list[Event], float]] = []
    used_until: datetime | None = None
    for final in events:
        if not selects(last.selection, final):
            continue
        if used_until is not None and final.timestamp <= used_until:
            continue
        start = final.timestamp - span
        boundary, evidence, ok = final.timestamp, [final], True
        first_count = 0
        for step in reversed(earlier):
            # "Before" is strict on time, or on ID when two events share a timestamp.
            prior = [e for e in events
                     if start <= e.timestamp <= boundary and e.id != final.id
                     and (e.timestamp < boundary or e.id < final.id)
                     and selects(step.selection, e)]
            if len(prior) < step.min_count:
                ok = False
                break
            evidence = prior + evidence
            # The step is satisfied by its last `min_count` events; earlier steps must
            # come before those.
            boundary = prior[-step.min_count].timestamp
            first_count = len(prior)
        if ok:
            # Repeated completions (for example a form submitted after the page was opened)
            # belong to the same finding.
            evidence += [e for e in events
                         if final.timestamp <= e.timestamp <= final.timestamp + span
                         and e.id != final.id and selects(last.selection, e)]
            unique = {e.id: e for e in evidence}
            found.append((sorted(unique.values(), key=lambda e: (e.timestamp, e.id)),
                          first_count))
            used_until = final.timestamp + span
    return found


# --- Explanation --------------------------------------------------------------------------


def _show(value: Any) -> Any:
    return value if not isinstance(value, str) or len(value) <= 300 else value[:300] + "..."


def _condition_report(selection: Selection, event: Event, step: str | None) -> list[dict]:
    met = [c for c in selection.any if check(c, event)]
    return [
        {"field": c.field, "op": c.op, "expected": c.value, "observed": _show(event.get(c.field)),
         "step": step, "group": "any" if c in met else "all"}
        for c in [*selection.all, *met]
    ]


_LABELS = {
    "match": "matching events", "event_count": "events in one window",
    "sequence": "events of the first step before completion",
}


def _build_hit(rule: RuleDefinition, key: tuple, events: list[Event], measured: float,
               extra: dict | None = None) -> Hit:
    group = dict(zip(rule.grouping_fields, key, strict=True))
    if rule.type == "sequence":
        conditions = []
        for step in rule.steps:
            sample = next(e for e in reversed(events) if selects(step.selection, e))
            conditions += _condition_report(step.selection, sample, step.name)
        threshold: float = rule.steps[0].min_count
    else:
        assert rule.selection  # noqa: S101 - guaranteed by RuleDefinition validation
        conditions = _condition_report(rule.selection, events[-1], None)
        threshold = rule.threshold
    label = _LABELS.get(rule.type) or {
        "value_count": f"distinct {rule.value_field} values in one window",
        "value_sum": f"sum of {rule.value_field} in one window",
        "first_seen": f"new {rule.value_field} value",
    }[rule.type]
    applied = [m for m in rule.modifiers if any(check(m.when, e) for e in events)]
    confidence = max(0, min(100, rule.confidence + sum(m.confidence for m in applied)))
    explanation = {
        "rule_type": rule.type, "group": group, "conditions": conditions,
        "measured": {"label": label, "value": measured, "threshold": threshold},
        "window_seconds": rule.time_window_seconds or None,
        "steps": [{"name": s.name, "min_count": s.min_count} for s in rule.steps],
        "base_confidence": rule.confidence,
        "confidence_modifiers": [
            {"reason": m.reason, "change": m.confidence} for m in applied
        ],
        **(extra or {}),
    }
    return Hit(group, events, measured, explanation, confidence)


# --- Entry point --------------------------------------------------------------------------


def evaluate(
    rule: RuleDefinition,
    events: Iterable[Event],
    new_ids: set[int] | None = None,
    consumed_ids: frozenset[int] | set[int] = frozenset(),
) -> list[Hit]:
    """Evaluate one rule.

    new_ids: report only hits containing one of these events (None = all, for backtests).
    consumed_ids: events already linked to a resolved alert of this rule; a closed verdict
    must not be reopened by the evidence it was based on.
    """
    groups: dict[tuple, list[Event]] = defaultdict(list)
    for event in events:
        if event.id not in consumed_ids and matches_rule(rule, event) and (
            key := group_key(rule, event)
        ):
            groups[key].append(event)

    hits: list[Hit] = []
    for key, members in groups.items():
        members.sort(key=lambda e: (e.timestamp, e.id))
        if rule.type == "first_seen":
            hits += _first_seen(rule, key, members, new_ids)
            continue
        if rule.type == "match":
            fresh = [e for e in members if new_ids is None or e.id in new_ids]
            found = [(fresh, float(len(fresh)))] if len(fresh) >= rule.threshold else []
        elif rule.type == "sequence":
            found = _sequences(rule, members)
        else:
            found = _episodes(rule, members)
        hits += [
            _build_hit(rule, key, evidence, measured) for evidence, measured in found
            if new_ids is None or any(e.id in new_ids for e in evidence)
        ]
    return hits


def _first_seen(
    rule: RuleDefinition, key: tuple, members: list[Event], new_ids: set[int] | None
) -> list[Hit]:
    """A value never observed for this group during the lookback. Groups with fewer than
    `min_history` earlier events are still being learned and do not alert."""
    lookback = timedelta(days=rule.lookback_days)
    last_seen: dict[str, datetime] = {}
    times: list[datetime] = []
    hits = []
    for event in members:
        if (value := event.get(rule.value_field)) is None:  # type: ignore[arg-type]
            continue
        name = str(value).lower()
        known = name in last_seen and event.timestamp - last_seen[name] <= lookback
        history = sum(1 for t in times if event.timestamp - t <= lookback)
        if not known and history >= rule.min_history and (
            new_ids is None or event.id in new_ids
        ):
            baseline = sorted(n for n, t in last_seen.items() if event.timestamp - t <= lookback)
            hits.append(_build_hit(rule, key, [event], 1, {
                "baseline": {"field": rule.value_field, "new_value": value,
                             "known_values": baseline[:10], "history_events": history,
                             "lookback_days": rule.lookback_days},
            }))
        last_seen[name] = event.timestamp
        times.append(event.timestamp)
    return hits
