"""The evaluation must stay honest: labels complete, no rule result used as a label."""

from collections import defaultdict

from sqlalchemy import select

from app.db import session_scope
from app.detection.loader import load_rule_files
from app.ingestion.service import normalize
from app.models import DetectionRule
from app.simulation.cases import CASES
from app.simulation.evaluation import scores
from app.simulation.telemetry import Telemetry
from tests.conftest import NOW


def test_every_rule_has_a_typical_and_an_evasive_case():
    kinds = defaultdict(set)
    for case in CASES:
        for rule in case.truth:
            kinds[rule].add(case.kind)
        assert bool(case.truth) == (case.kind != "benign")
    with session_scope() as db:
        rules = set(db.scalars(select(DetectionRule.rule_id)))
    assert rules == {r.rule_id for r, _ in load_rule_files()} == set(kinds)
    assert all(k == {"typical", "evasive"} for k in kinds.values())


def test_cases_are_reproducible_and_valid():
    for case in CASES:
        first, second = Telemetry(7, NOW), Telemetry(7, NOW)
        case.build(first)
        case.build(second)
        assert first.records == second.records, case.name
        for record in first.records:
            normalize(record["source_type"], record["record"])


def test_scores():
    assert scores(8, 2, 8) == (0.8, 0.5, 16 / 26)
    assert scores(0, 0, 0) == (None, None, None)
