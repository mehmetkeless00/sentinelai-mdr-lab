"""Exports. Reports are built from stored data; the text is not written by a model."""

import csv
import io
import re
from collections.abc import Iterable
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from app.analysis import deterministic, evidence
from app.models import Alert
from app.services.incidents import incident_detail
from app.services.overview import overview

ALERT_COLUMNS = ("id", "created_at", "rule_id", "title", "severity", "confidence", "status",
                 "disposition", "resolution_reason", "username", "hostname", "source_ip",
                 "event_count", "assigned_to")


def safe_cell(value: object) -> object:
    """Log content can start with =, +, - or @, which spreadsheets run as a formula."""
    if isinstance(value, str) and value.lstrip()[:1] in {"=", "+", "-", "@"}:
        return "'" + value
    if isinstance(value, str) and value[:1] in {"\t", "\r", "\n"}:
        return "'" + value
    return value


def alerts_csv(alerts: Iterable[Alert]) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(ALERT_COLUMNS)
    for alert in alerts:
        writer.writerow([safe_cell(v.isoformat() if isinstance(
            v := getattr(alert, c), datetime) else v) for c in ALERT_COLUMNS])
    return out.getvalue()


def md(value: object) -> str:
    """Escape log content for Markdown: no HTML, links, tables or line breaks."""
    text = re.sub(r"\s+", " ", str(value if value is not None else "-"))
    return re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", text)


def _when(value: datetime | None) -> str:
    return f"{value.astimezone(UTC):%Y-%m-%d %H:%M:%S} UTC" if value else "-"


def incident_markdown(db: Session, incident_id: int) -> str:
    d = incident_detail(db, incident_id)
    analysis = deterministic.analyse(evidence.for_incident(db, incident_id))
    lines = [
        f"# Incident {d.id}: {md(d.title)}", "",
        "> SentinelAI MDR Lab. Synthetic data. Response actions are simulated.", "",
        f"- Severity: {d.severity}", f"- Status: {d.status.replace('_', ' ')}",
        f"- Classification: {(d.classification or 'not set').replace('_', ' ')}",
        f"- Assigned to: {md(d.assigned_to)}", f"- Opened: {_when(d.created_at)}",
        f"- Contained (simulated): {_when(d.contained_at)}", f"- Closed: {_when(d.closed_at)}",
        "", "## Executive summary", "", md(analysis.executive_summary), "",
        "## Technical summary", "", md(analysis.summary), "", "### Observed facts", "",
        *[f"- {md(f.text)}" + (f" ({', '.join(f.evidence)})" if f.evidence else "")
          for f in analysis.observed_facts],
        "", "### Missing evidence", "", *[f"- {md(x)}" for x in analysis.missing_evidence],
        "", "## Alerts", "", "| ID | Rule | Severity | Confidence | Verdict | Link score |",
        "|---|---|---|---|---|---|",
        *[f"| {a.id} | {a.rule_id} {md(a.title)} | {a.severity} | {a.confidence} | "
          f"{(a.disposition or 'open').replace('_', ' ')} | {a.link_score or '-'} |"
          for a in d.alerts],
        "", f"_{d.caveat}_", "", "## Affected entities", "",
        f"- Hosts: {md(', '.join(a['hostname'] for a in d.affected_assets) or '-')}",
        f"- Accounts: {md(', '.join(d.affected_identities) or '-')}",
        "", "## ATT&CK techniques", "",
        *[f"- {t['id']} {md(t['name'])} ({t['tactic']})" for t in d.techniques],
        "", "## Timeline", "",
        *[f"- {_when(i.at)} [{i.kind}] {md(i.title)}: {md(i.detail)}" for i in d.timeline],
        "", "## Response actions (simulated)", "",
        *([f"- {a.action_type.replace('_', ' ')} on {md(a.target)}: {a.state}"
           for a in d.actions] or ["- None"]),
        "", "## Evidence collected", "",
        *([f"- {md(e.title)}: {md(e.description)} (added by {md(e.added_by)})"
           for e in d.evidence] or ["- None"]),
        "", "## Analyst notes", "",
        *([f"- {_when(n.created_at)} {md(n.author)}: {md(n.body)}" for n in d.notes]
          or ["- None"]),
        "", "## Resolution", "", md(d.resolution_summary), "",
    ]
    return "\n".join(lines)


def period_markdown(db: Session, start: datetime, end: datetime) -> str:
    o = overview(db, start, end)
    t, timing = o["totals"], o["timing"]

    def seconds(value: float | None) -> str:
        return "no data" if value is None else f"{value:,.1f} s"

    rate = o["false_positive_rate"]
    return "\n".join([
        "# Security operations summary", "",
        "> SentinelAI MDR Lab. Synthetic data.", "", f"Period: {_when(start)} to {_when(end)}",
        "", "## Volume", "", f"- Events: {t['events']:,}", f"- Alerts: {t['alerts']}",
        f"- Alerts still open: {t['active_alerts']}", f"- Open incidents: {t['open_incidents']}",
        f"- Closed incidents: {t['closed_incidents']}", "", "## Quality", "",
        f"- Resolved alerts: {o['resolved_alerts']}",
        f"- False positive rate: {'no resolved alerts' if rate is None else f'{rate:.1%}'}",
        f"- Detection latency: {seconds(timing['detection_latency_seconds'])}",
        f"- Mean time to respond: {seconds(timing['mttr_seconds'])}",
        f"- Mean time to acknowledge: {seconds(timing['time_to_acknowledge_seconds'])}", "",
        "## Alerts by severity", "",
        *[f"- {k}: {v}" for k, v in o["alerts_by_severity"].items()], "", "## Top rules", "",
        *[f"- {r['rule_id']} {md(r['name'])}: {r['count']}" for r in o["top_rules"]], "",
        "## Top assets", "", *[f"- {md(a['hostname'])}: {a['count']}" for a in o["top_assets"]],
        "", "## Definitions", "", *[f"- {k}: {v}" for k, v in o["definitions"].items()], "",
    ])
