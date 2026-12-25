"""Simulation Lab scenarios. Each documents what it represents and what should happen."""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta

from app.simulation.telemetry import SERVERS, Telemetry

MIN = timedelta(minutes=1)
SEC = timedelta(seconds=1)


@dataclass(frozen=True)
class Scenario:
    id: str
    name: str
    category: str
    description: str
    expected_rules: tuple[str, ...]
    expects_incident: bool
    expected_outcome: str
    suggested_verdict: str
    build: Callable[[Telemetry], None] = field(repr=False)


def normal(t: Telemetry) -> None:
    t.background(220)
    user, host = t.user(), t.workstation()
    # Three mistakes, then success: ordinary behaviour that must stay below every threshold.
    start = t.ago(minutes=40)
    t.failures(start, 3, 50, user, host, t.internal_ip(host))
    t.logon(start + MIN, user, host, t.internal_ip(host), kind=2)


def brute_force(t: Telemetry) -> None:
    t.background(80)
    user, ip = t.user(), t.external_ip()
    last = t.failures(t.ago(minutes=20), t.rng.randint(25, 60), 240, user, "lnx-bastion", ip,
                      "ssh")
    t.windows(last + 5 * SEC, 4740, "srv-dc01", TargetUserName=user)


def compromised_account(t: Telemetry) -> None:
    t.background(80)
    user, ip = t.user(), t.external_ip()
    t.logon_history(user)
    last = t.failures(t.ago(minutes=30), t.rng.randint(14, 25), 200, user, "", ip, "cloud")
    t.cloud_logon(last + 20 * SEC, user, ip, mfa="not_used")


def suspicious_endpoint(t: Telemetry) -> None:
    t.background(80)
    user, host, ip = t.user(), t.workstation(), t.external_ip()
    start = t.ago(minutes=50)
    t.process(start, user, host, "winword.exe", "explorer.exe", 'winword.exe "invoice.docm"')
    command = "powershell.exe -w hidden -enc " + t.encoded("Write-Output 'simulated payload'")
    t.process(start + 4 * SEC, user, host, "powershell.exe", "winword.exe", command)
    for i in range(t.rng.randint(14, 22)):
        jitter = t.rng.uniform(-4, 4)
        t.connection(start + timedelta(seconds=60 + 60 * i + jitter), user, host,
                     "powershell.exe", ip, 443)


def privileged_access(t: Telemetry) -> None:
    t.background(80)
    admin, usual = "adm.lindt", ["srv-app01", "srv-app02"]
    for day in range(1, 11):
        t.privileged(t.ago(days=day, minutes=t.rng.uniform(0, 200)), admin, t.rng.choice(usual))
    start = t.ago(minutes=35)
    t.logon(start, admin, "srv-hr01", t.internal_ip(t.workstation()), kind=10)
    t.privileged(start + SEC, admin, "srv-hr01")
    t.group_add(start + 6 * MIN, admin, "h.koc", "Domain Admins", "srv-hr01")
    t.windows(start + 14 * MIN, 1102, "srv-hr01", SubjectUserName=admin)


def multi_stage(t: Telemetry) -> None:
    """Flagship demo: password guessing, access, execution, persistence, spread."""
    t.background(120)
    user, host, ip = t.user(), t.workstation(), t.external_ip()
    start = t.ago(minutes=75)
    last = t.failures(start, t.rng.randint(18, 35), 220, user, host, ip)
    entry = last + 15 * SEC
    t.logon(entry, user, host, ip, kind=10)
    command = "powershell.exe -nop -w hidden -enc " + t.encoded("Get-Date # simulated")
    t.process(entry + 4 * MIN, user, host, "powershell.exe", "explorer.exe", command)
    t.task(entry + 9 * MIN, user, host, "\\UpdaterDaily",
           f"C:\\Users\\{user}\\AppData\\Roaming\\upd.ps1 via powershell.exe")
    t.group_add(entry + 16 * MIN, user, user, "Domain Admins", host)
    targets = t.rng.sample(SERVERS, 6)
    for i, server in enumerate(targets):
        t.logon(entry + 22 * MIN + i * 70 * SEC, user, server, t.internal_ip(host), kind=3)


def false_positive(t: Telemetry) -> None:
    t.background(120)
    admin, host = "adm.toprak", t.workstation()
    # Inventory script pushed by an administrator: hidden window, but harmless and approved.
    t.process(t.ago(minutes=45), admin, host, "powershell.exe", "services.exe",
              "powershell.exe -WindowStyle Hidden -File \\\\srv-file01\\it\\inventory.ps1")
    # The authorised internal scanner is excluded by the web rule and must stay silent.
    for i in range(80):
        t.web(t.ago(minutes=30) + i * SEC, "10.20.0.50", f"/check/{i}", 404, "AuthorisedScanner")


def suspicious_network(t: Telemetry) -> None:
    t.background(80)
    host, user = t.workstation(), t.user()
    start = t.ago(minutes=58)
    t.logon(start - MIN, user, host, t.internal_ip(host), kind=2)
    for i in range(t.rng.randint(30, 60)):
        name = f"{t.random_label(t.rng.randint(32, 48))}.sync-relay.example"
        t.dns(start + i * 5 * SEC, host, name, "TXT")
    for i in range(12):
        t.firewall(start + 12 * MIN + i * 2 * MIN, host, "203.0.113.77", 443,
                   t.rng.randint(60_000_000, 95_000_000))


def phishing(t: Telemetry) -> None:
    t.background(80)
    victim, host = t.user(), t.workstation()
    url = "https://login.micros0ft-support.example/verify"
    start = t.ago(minutes=55)
    others = t.rng.sample([u for u in ("a.demir", "k.brown", "m.rossi", "s.tanaka", "y.aksoy")
                           if u != victim], 3)
    for i, name in enumerate([victim, *others]):
        t.mail(start + i * SEC, name, "it-support@micros0ft-support.example",
               "Your password expires today", url, "fail")
    t.visit(start + 11 * MIN, victim, host, url, ip="203.0.113.45")
    t.visit(start + 12 * MIN, victim, host, url, "POST", ip="203.0.113.45", sent=1400)


SCENARIOS: dict[str, Scenario] = {s.id: s for s in [
    Scenario("multi-stage-intrusion", "Multi-stage intrusion", "Correlated alerts",
             "Password guessing succeeds, encoded PowerShell runs, a scheduled task and a group "
             "change keep access, then the account logs on to several servers.",
             ("SAI-001", "SAI-003", "SAI-005", "SAI-007", "SAI-011", "SAI-012"), True,
             "Six alerts joined into one incident covering five or more tactics.",
             "True positive. Escalate and propose containment.", multi_stage),
    Scenario("phishing-link", "Phishing link visited", "Phishing",
             "Four employees receive a message that fails DMARC. One opens the link and submits "
             "a form.", ("SAI-017",), False,
             "One alert for the employee who visited the site; none for the other recipients.",
             "True positive. Propose a password reset for the visitor.", phishing),
    Scenario("compromised-account", "Compromised account indicators", "Identity",
             "Repeated failures and then a successful cloud logon without MFA, from a country the "
             "user has never used.", ("SAI-001", "SAI-003", "SAI-004"), True,
             "Three alerts about one account joined into one incident.",
             "True positive unless the user confirms the logon.", compromised_account),
    Scenario("suspicious-endpoint", "Suspicious endpoint activity", "Endpoint",
             "A document starts PowerShell with an encoded command, followed by regular outbound "
             "connections.", ("SAI-005", "SAI-008", "SAI-014"), True,
             "Three alerts on one host joined into one incident.",
             "True positive. Evaluate host isolation.", suspicious_endpoint),
    Scenario("privileged-access", "Unusual privileged access", "Privilege",
             "An administrator uses a server for the first time, extends a privileged group and "
             "clears the Security log.", ("SAI-006", "SAI-012", "SAI-016"), True,
             "Three alerts joined into one incident.",
             "Escalate. Verify against change records.", privileged_access),
    Scenario("suspicious-network", "Suspicious network indicators", "Network",
             "Long random DNS names under one domain, then a large upload to an address listed in "
             "the local indicator database.", ("SAI-009", "SAI-013"), True,
             "Two alerts on one host, joined because tactics advance from command and control to "
             "exfiltration, plus an indicator match.", "True positive. Escalate.",
             suspicious_network),
    Scenario("brute-force", "Brute force detection", "Authentication",
             "Dozens of failed SSH logons against one account from one external address, without "
             "success.", ("SAI-001",), False,
             "One alert, not dozens: repeated evidence is grouped.",
             "True positive, attempt blocked.", brute_force),
    Scenario("false-positive", "False positive investigation", "Triage practice",
             "An approved inventory script hides its window, and the authorised scanner requests "
             "80 missing pages.", ("SAI-005",), False,
             "One PowerShell alert to investigate. The scanner stays silent thanks to a rule "
             "exclusion.", "Benign true positive. The rule is right, the activity is approved.",
             false_positive),
    Scenario("normal-activity", "Normal authentication activity", "Baseline",
             "Everyday logons, browsing and file access, including a user who mistypes a password "
             "three times.", (), False, "No alerts.", "Nothing to triage.", normal),
]}
