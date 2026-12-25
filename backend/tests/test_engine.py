"""Engine behaviour: operators, windows, sequences, history. No database access."""

import pytest
from pydantic import ValidationError

from app.config import REPO_ROOT
from app.detection.engine import check, evaluate
from app.detection.loader import attack_problems, load_rule_files
from app.detection.schema import Condition, RuleDefinition

BASE = {
    "rule_id": "SAI-900", "name": "n", "description": "d", "severity": "low", "confidence": 50,
    "event_source": ["dns"], "grouping_fields": ["username"],
    "selection": {"all": [{"field": "event_action", "value": "logon"}]},
    "mitre": [{"tactic": "execution", "technique": "T1059.001"}],
    "investigation_guidance": ["g"], "false_positives": ["f"],
}


def rule(**changes):
    return RuleDefinition.model_validate({**BASE, "type": "match", **changes})


@pytest.mark.parametrize(("op", "value", "actual", "expected"), [
    ("eq", "ALICE", "alice", True), ("neq", "bob", "alice", True), ("neq", "bob", None, True),
    ("eq", "x", None, False), ("in", ["a", "ALICE"], "alice", True),
    ("not_in", ["alice"], "alice", False), ("contains", "LIC", "alice", True),
    ("contains_any", ["zz", "ice"], "alice", True), ("startswith", "al", "alice", True),
    ("endswith", "ce", "alice", True), ("exists", False, None, True),
    ("exists", True, "alice", True),
])
def test_text_operators(ev, op, value, actual, expected):
    assert check(Condition(field="username", op=op, value=value), ev(username=actual)) is expected


def test_number_and_network_operators(ev):
    e = ev(bytes_out=10, source_ip="10.1.2.3", off_hours=True)
    assert check(Condition(field="bytes_out", op="gte", value=10), e)
    assert not check(Condition(field="bytes_out", op="gt", value=10), e)
    assert not check(Condition(field="username", op="gt", value=1), ev(username="5"))
    assert check(Condition(field="source_ip", op="cidr", value="10.0.0.0/8"), e)
    assert not check(Condition(field="off_hours", op="eq", value=1), e)  # True is not 1


@pytest.mark.parametrize("change", [
    {"selection": {"all": [{"field": "__class__", "value": "x"}]}},
    {"selection": {"all": [{"field": "username", "op": "regex", "value": "(a+)+$"}]}},
    {"selection": {"all": [{"field": "username", "op": "in", "value": []}]}},
    {"selection": {"all": [{"field": "source_ip", "op": "cidr", "value": "nope"}]}},
    {"selection": {"all": []}}, {"type": "event_count"}, {"type": "value_sum"},
    {"type": "sequence"}, {"grouping_fields": ["raw_event"]}, {"python": "import os"},
])
def test_unsafe_or_incomplete_rules_are_rejected(change):
    with pytest.raises(ValidationError):
        rule(**change)


def counting(**kw):
    return rule(type="event_count", threshold=3, time_window_seconds=60, **kw)


def test_threshold_boundary(ev):
    two = [ev(i, event_action="logon", username="a") for i in (0, 30)]
    assert evaluate(counting(), two) == []
    third = ev(60, event_action="logon", username="a")  # exactly on the window edge
    hits = evaluate(counting(), [*two, third])
    assert len(hits) == 1 and hits[0].measured == 3
    late = ev(61, event_action="logon", username="a")
    assert evaluate(counting(), [*two, late]) == []


def test_groups_do_not_mix_and_missing_keys_are_skipped(ev):
    events = [ev(i, event_action="logon", username=u) for i, u in enumerate(["a", "b", None] * 2)]
    assert evaluate(counting(), events) == []


def test_burst_is_one_episode_and_separate_bursts_are_two(ev):
    burst = [ev(i, event_action="logon", username="a") for i in range(50)]
    again = [ev(5000 + i, event_action="logon", username="a") for i in range(4)]
    hits = evaluate(counting(), [*burst, *again])
    assert [h.measured for h in hits] == [50, 4]


def test_order_of_arrival_does_not_matter(ev):
    events = [ev(i * 20, event_action="logon", username="a") for i in range(3)]
    assert len(evaluate(counting(), reversed(events), new_ids={1})) == 1


def test_hits_need_a_new_event_and_skip_consumed_ones(ev):
    events = [ev(i, event_action="logon", username="a") for i in range(4)]
    assert evaluate(counting(), events, new_ids=set()) == []
    assert len(evaluate(counting(), events, new_ids={4})) == 1
    assert evaluate(counting(), events, new_ids={4}, consumed_ids={1, 2}) == []


def test_distinct_values_and_sum(ev):
    distinct = rule(type="value_count", threshold=3, time_window_seconds=60,
                    value_field="hostname")
    events = [ev(i, event_action="logon", username="a", hostname=h)
              for i, h in enumerate(["x", "X", "y", "z"])]
    assert evaluate(distinct, events[:3]) == []
    assert evaluate(distinct, events)[0].measured == 3
    total = rule(type="value_sum", threshold=100, time_window_seconds=60, value_field="bytes_out")
    sizes = [ev(i * 40, event_action="logon", username="a", bytes_out=n)
             for i, n in enumerate([60, 30, 80])]
    hits = evaluate(total, sizes)
    assert hits[0].measured == 110  # 60 left the window before 80 arrived


def sequence(minimum=2):
    def step(name, outcome, count):
        return {"name": name, "min_count": count, "selection": {"all": [
            {"field": "event_action", "value": "logon"},
            {"field": "event_outcome", "value": outcome}]}}
    return rule(type="sequence", selection=None, time_window_seconds=60,
                steps=[step("fail", "failure", minimum), step("ok", "success", 1)])


def logons(ev, *items):
    return [ev(at, event_action="logon", username="a", event_outcome=o) for at, o in items]


def test_sequence_needs_order_count_and_window(ev):
    f, s = "failure", "success"
    assert len(evaluate(sequence(), logons(ev, (0, f), (10, f), (20, s)))) == 1
    assert evaluate(sequence(), logons(ev, (0, s), (10, f), (20, f))) == []
    assert evaluate(sequence(), logons(ev, (0, f), (20, s), (30, f))) == []
    assert evaluate(sequence(), logons(ev, (0, f), (10, f), (71, s))) == []


def test_first_seen_needs_history_and_novelty(ev):
    r = rule(type="first_seen", value_field="src_country", min_history=3, lookback_days=2)

    def at(hours, country):
        return ev(hours * 3600, event_action="logon", username="a", src_country=country)

    assert evaluate(r, [at(0, "TR"), at(1, "TR"), at(2, "BR")]) == []  # still learning
    history = [at(h, "TR") for h in range(4)]
    hits = evaluate(r, [*history, at(5, "BR")])
    assert len(hits) == 1
    assert hits[0].explanation["baseline"]["known_values"] == ["tr"]
    assert evaluate(r, [*history, at(5, "TR")]) == []
    # Forgotten after the lookback.
    old = [at(0, "BR"), *[at(h, "TR") for h in (40, 41, 42)], at(60, "BR")]
    assert len(evaluate(r, old)) == 1


def test_modifiers_and_exclusions(ev):
    r = rule(exclusions=[{"field": "hostname", "value": "ok"}],
             modifiers=[{"when": {"field": "off_hours", "value": True}, "confidence": 45,
                         "reason": "late"},
                        {"when": {"field": "off_hours", "value": True}, "confidence": 45,
                         "reason": "later"}])
    assert evaluate(r, [ev(event_action="logon", username="a", hostname="ok")]) == []
    hit = evaluate(r, [ev(event_action="logon", username="a", off_hours=True)])[0]
    assert hit.confidence == 100  # capped
    assert [m["change"] for m in hit.explanation["confidence_modifiers"]] == [45, 45]


def test_shipped_rules_are_valid_and_use_current_attack_ids():
    rules = [r for r, _ in load_rule_files()]
    assert len(rules) >= 17 and all(r.spl for r in rules)


@pytest.mark.parametrize(("tactic", "technique", "text"), [
    ("defense-impairment", "T1070.001", "use T1685.005"),
    ("execution", "T9999", "does not exist"),
    ("impact", "T1059.001", "does not belong"),
])
def test_wrong_attack_mappings_are_found(tactic, technique, text):
    problems = attack_problems(rule(mitre=[{"tactic": tactic, "technique": technique}]))
    assert text in problems[0]


def test_a_faulty_rule_file_is_reported_with_file_and_field(tmp_path):
    good = (REPO_ROOT / "backend/rules/sai-002-password-spraying.yaml").read_text()
    (tmp_path / "mine.yaml").write_text(good.replace("value_field:", "count_field:"))
    with pytest.raises(ValueError, match="mine.yaml: count_field: Extra inputs"):
        load_rule_files(tmp_path)
