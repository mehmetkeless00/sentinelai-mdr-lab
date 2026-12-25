"""Rule-based analysis. Every sentence is a template filled from stored evidence, so it is
always available, repeatable and never presented as model output."""

from app.analysis.evidence import EvidencePackage, duration_text
from app.analysis.schema import Analysis, Statement, TechniqueRef
from app.models import Alert, SecurityEvent

ACTIONS = {
    "credential-access": "Evaluate resetting the affected credentials and revoking sessions.",
    "initial-access": "Evaluate disabling the account until its owner confirms the activity.",
    "execution": "Evaluate isolating the host to stop further execution.",
    "persistence": "Review and, if unauthorised, remove the new task, account or membership.",
    "lateral-movement": "Check every destination host and evaluate isolating the source host.",
    "command-and-control": "Review the external address and evaluate blocking it.",
    "exfiltration": "Escalate. Determine what data was sent and who owns it.",
    "impact": "Escalate immediately. Evaluate isolating the host, but do not power it off.",
    "defense-impairment": "Preserve the forwarded copies of the logs that were removed.",
    "reconnaissance": "Review which requests succeeded and evaluate blocking the source.",
    "privilege-escalation": "Verify the privileged session against change records.",
    "stealth": "Decode and read the hidden command without running it.",
}
LIMITS = [
    "Generated from fixed templates and stored evidence. No language model was used.",
    "Only logs received by this platform were considered.",
    "Shared entities and close timing do not prove that one event caused another.",
]


def _ref(event: SecurityEvent) -> str:
    return f"evt:{event.id}"


def _band(confidence: int) -> str:
    return "high" if confidence >= 75 else "moderate" if confidence >= 50 else "low"


def _number(value: float) -> str:
    return f"{int(value):,}" if float(value).is_integer() else f"{value:,.2f}"


def _alert_fact(alert: Alert, events: list[SecurityEvent]) -> Statement:
    m = alert.explanation["measured"]
    group = ", ".join(f"{k.replace('_', ' ')} {v}"
                      for k, v in alert.explanation["group"].items())
    text = f"{alert.rule.name}: "
    if alert.explanation["rule_type"] in {"match", "first_seen"}:
        text += f"{alert.event_count} matching event(s) for {group}."
    else:
        text += (f"{_number(m['value'])} {m['label'].replace('_', ' ')} for {group}, threshold "
                 f"{_number(m['threshold'])}.")
    if baseline := alert.explanation.get("baseline"):
        known = ", ".join(baseline["known_values"]) or "none"
        text += (f" New value {baseline['new_value']}; known values in the last "
                 f"{baseline['lookback_days']} days: {known}.")
    return Statement(text=text, evidence=[_ref(e) for e in events[:6]])


def _missing(package: EvidencePackage) -> list[str]:
    everything = [*package.events, *package.context]
    sources = {e.source_type for e in everything}
    out = []
    if not sources & {"sysmon", "edr"}:
        out.append("No endpoint telemetry (Sysmon or EDR) was found, so activity on the host "
                   "cannot be confirmed or excluded.")
    if not sources & {"firewall", "proxy", "dns"}:
        out.append("No network telemetry was found for the same user or host in this period.")
    if any(e.event_action == "logon" for e in everything) and not any(
        e.attributes.get("mfa") for e in everything
    ):
        out.append("The logs do not show whether multi-factor authentication was used.")
    if not package.indicators:
        out.append("No local indicator matched. That is not evidence that the addresses are safe.")
    out.append("There is no confirmation from the account owner or the system owner.")
    return out


def analyse(package: EvidencePackage) -> Analysis:
    alerts, events = package.alerts, package.events
    first = min(a.first_event_at for a in alerts)
    last = max(a.last_event_at for a in alerts)
    span = duration_text(last - first)
    tactics = list(dict.fromkeys(m["tactic"] for a in alerts for m in a.rule.definition["mitre"]))
    users = sorted({a.username for a in alerts if a.username})
    hosts = sorted({a.hostname for a in alerts if a.hostname})
    subject = " and ".join(filter(None, [
        f"account {', '.join(users)}" if users else "",
        f"host {', '.join(hosts)}" if hosts else ""])) or "several entities"

    facts = []
    for alert in alerts:
        names = set(alert.explanation["group"].values())
        own = [e for e in events if len(alerts) == 1 or names & {
            e.username, e.hostname, e.source_ip, e.destination_ip, e.domain, e.process_name}]
        facts.append(_alert_fact(alert, own or events))
    for item in package.indicators:
        facts.append(Statement(text=(
            f"{item['value']} is listed as {item['reputation']} in the local indicator database "
            f"(source: {item['source']}, confidence {item['confidence']}).")))
    successes = [e for e in events if e.event_action == "logon" and e.event_outcome == "success"]
    if successes and any(e.event_outcome == "failure" for e in events):
        facts.append(Statement(text=f"At least one logon succeeded at "
                                    f"{successes[0].timestamp:%Y-%m-%d %H:%M:%S} UTC.",
                               evidence=[_ref(e) for e in successes[:3]]))

    if len(alerts) == 1:
        alert = alerts[0]
        summary = (f"{alert.title}. {alert.event_count} evidence event(s) over {span}. "
                   f"{alert.rule.definition['description'].strip()}")
        confidence = alert.confidence
    else:
        summary = (f"{len(alerts)} related alerts for {subject} over {span}, covering "
                   f"{', '.join(t.replace('-', ' ') for t in tactics)}.")
        confidence = max(a.confidence for a in alerts)
    executive = (f"Monitoring raised {len(alerts)} alert(s) about {subject}. The rated severity is "
                 f"{package.severity}. The activity needs verification with the owner before it "
                 "is treated as a confirmed incident.")
    hypotheses = [Statement(text=f"The activity may be malicious: {t['name']} ({t['id']}) is "
                                 "consistent with the observed events.",
                            evidence=[_ref(e) for e in events[:3]])
                  for t in package.techniques[:3]]
    first_fp = [fp for a in alerts for fp in a.rule.definition["false_positives"]]
    hypotheses.append(Statement(text=f"The activity may be legitimate. Example: {first_fp[0]}"))
    modifiers = [m["reason"] for a in alerts for m in a.explanation["confidence_modifiers"]]
    steps = list(dict.fromkeys(s for a in alerts
                               for s in a.rule.definition["investigation_guidance"]))
    return Analysis(
        summary=summary, executive_summary=executive,
        severity_assessment=f"Severity {package.severity} describes the possible impact. It comes "
                            "from the rule definitions"
                            + (" and rises when three or more tactics are combined."
                               if len(alerts) > 1 else "."),
        confidence_assessment=f"Confidence is {_band(confidence)} ({confidence}/100) and describes "
                              "how certain the detection is."
                              + (f" It was adjusted because: {'; '.join(dict.fromkeys(modifiers))}."
                                 if modifiers else ""),
        observed_facts=facts[:20], hypotheses=hypotheses,
        mitre_techniques=[TechniqueRef(id=t["id"], relevance=f"Mapped by the triggered rule to "
                                                             f"{t['tactic'].replace('-', ' ')}.")
                          for t in {t["id"]: t for t in package.techniques}.values()][:12],
        investigation_steps=steps[:12],
        response_recommendations=[ACTIONS[t] for t in tactics if t in ACTIONS],
        false_positive_considerations=list(dict.fromkeys(first_fp))[:10],
        missing_evidence=_missing(package), limitations=LIMITS,
    )
