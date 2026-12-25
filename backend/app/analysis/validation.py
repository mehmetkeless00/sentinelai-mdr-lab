"""Checks applied to language model output before anyone sees it.

They catch invented references and entities. They cannot prove that the reasoning is right.
"""

import re

from app.analysis.evidence import EvidencePackage
from app.analysis.schema import Analysis

_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_HASH = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_EVENT = re.compile(r"\bevt:\d+\b")
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|example|local|info|biz)\b", re.I)


def _all_text(analysis: Analysis) -> str:
    parts = [analysis.summary, analysis.executive_summary, analysis.severity_assessment,
             analysis.confidence_assessment, *analysis.investigation_steps,
             *analysis.response_recommendations, *analysis.false_positive_considerations,
             *analysis.missing_evidence, *analysis.limitations]
    parts += [s.text for s in [*analysis.observed_facts, *analysis.hypotheses]]
    parts += [t.relevance for t in analysis.mitre_techniques]
    return "\n".join(parts)


def problems(analysis: Analysis, package: EvidencePackage, prompt: str) -> list[str]:
    """Empty list = acceptable. `prompt` is everything the model was shown."""
    found = []
    allowed = {t["id"] for t in package.techniques}
    text = _all_text(analysis)
    used = {t.id for t in analysis.mitre_techniques} | set(_TECHNIQUE.findall(text))
    if extra := sorted(used - allowed):
        found.append(f"technique IDs not supported by the evidence: {', '.join(extra)}")
    refs = {r for s in [*analysis.observed_facts, *analysis.hypotheses] for r in s.evidence}
    if unknown := sorted((refs | set(_EVENT.findall(text))) - set(package.refs)):
        found.append(f"evidence references that do not exist: {', '.join(unknown[:5])}")
    if not analysis.observed_facts:
        found.append("no observed facts were given")
    if bare := sum(1 for s in analysis.observed_facts if not s.evidence):
        found.append(f"{bare} observed fact(s) without an evidence reference")
    shown = prompt.lower()
    for label, pattern in (("IP address", _IP), ("file hash", _HASH), ("domain", _DOMAIN)):
        invented = sorted({v for v in pattern.findall(text) if v.lower() not in shown})
        if invented:
            found.append(f"{label} not present in the evidence: {', '.join(invented[:3])}")
    return found
