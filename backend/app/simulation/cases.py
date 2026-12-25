"""Labelled cases for the evaluation.

The label comes from the intent of the behaviour, never from what a rule does with it. Every
rule has three kinds of cases:

* typical:  the attack the rule was written for
* evasive:  the same goal reached in a way that avoids the rule; many are expected to be missed
* benign:   harmless activity that resembles the attack

A benign case that raises an alert counts as a false positive here, even where an analyst would
close it as a "benign true positive". This keeps the numbers strict and simple.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta

from app.simulation.telemetry import SERVERS, USERS, Telemetry

SEC, MIN, HOUR = timedelta(seconds=1), timedelta(minutes=1), timedelta(hours=1)


@dataclass(frozen=True)
class Case:
    name: str
    kind: str  # typical | evasive | benign
    truth: tuple[str, ...]  # rules whose target behaviour is really present
    build: Callable[[Telemetry], None] = field(repr=False)


CASES: list[Case] = []


def case(kind: str, *truth: str) -> Callable[[Callable[[Telemetry], None]],
                                             Callable[[Telemetry], None]]:
    def register(build: Callable[[Telemetry], None]) -> Callable[[Telemetry], None]:
        CASES.append(Case(build.__name__, kind, truth, build))
        return build
    return register


# --- SAI-001 brute force ------------------------------------------------------------------


@case("typical", "SAI-001")
def brute_force_burst(t: Telemetry) -> None:
    t.failures(t.ago(minutes=20), t.rng.randint(12, 60), 280, t.user(), "lnx-bastion",
               t.external_ip(), "ssh")


@case("evasive", "SAI-001")
def brute_force_slow(t: Telemetry) -> None:
    """One guess every 40 to 70 seconds for 40 minutes."""
    user, ip, at = t.user(), t.external_ip(), t.ago(minutes=50)
    for _ in range(40):
        t.ssh(at, user, "lnx-bastion", ip, False)
        at += t.rng.uniform(40, 70) * SEC


@case("benign")
def service_with_old_password(t: Telemetry) -> None:
    """A scheduled job keeps an expired password and retries."""
    host = t.rng.choice(SERVERS)
    every = t.rng.uniform(20, 90)
    for i in range(int(1800 / every)):
        t.logon(t.ago(minutes=40) + i * every * SEC, "svc-report", host, t.internal_ip(host),
                False)


# --- SAI-002 password spraying ------------------------------------------------------------


@case("typical", "SAI-002")
def password_spray(t: Telemetry) -> None:
    ip = t.external_ip()
    for user in t.rng.sample(USERS, t.rng.randint(10, 20)):
        t.cloud_logon(t.ago(minutes=30) + t.rng.uniform(0, 500) * SEC, user, ip, False)


@case("evasive", "SAI-002")
def password_spray_distributed(t: Telemetry) -> None:
    """Twenty accounts, but each address tries only two."""
    accounts = t.rng.sample(USERS, 20)
    for i in range(0, 20, 2):
        ip = t.external_ip()
        for user in accounts[i:i + 2]:
            t.cloud_logon(t.ago(minutes=30) + t.rng.uniform(0, 900) * SEC, user, ip, False)


@case("benign")
def office_after_password_change(t: Telemetry) -> None:
    """Employees behind one office address mistype their new passwords on Monday morning."""
    ip = t.home_ip()
    for user in t.rng.sample(USERS, t.rng.randint(4, 10)):
        at = t.ago(minutes=30) + t.rng.uniform(0, 600) * SEC
        t.cloud_logon(at, user, ip, False)
        t.cloud_logon(at + 20 * SEC, user, ip)


# --- SAI-003 success after failures -------------------------------------------------------


@case("typical", "SAI-001", "SAI-003")
def guessed_password(t: Telemetry) -> None:
    user, host, ip = t.user(), t.workstation(), t.external_ip()
    last = t.failures(t.ago(minutes=30), t.rng.randint(12, 30), 250, user, host, ip)
    t.logon(last + 10 * SEC, user, host, ip, kind=10)


@case("evasive", "SAI-003")
def guessed_in_few_tries(t: Telemetry) -> None:
    """The attacker knows an old password and needs two to five tries."""
    user, host, ip = t.user(), t.workstation(), t.external_ip()
    last = t.failures(t.ago(minutes=30), t.rng.randint(2, 5), 90, user, host, ip)
    t.logon(last + 10 * SEC, user, host, ip, kind=10)


@case("benign")
def forgetful_user(t: Telemetry) -> None:
    user, host = t.user(), t.workstation()
    ip = t.internal_ip(host)
    last = t.failures(t.ago(minutes=30), t.rng.randint(2, 8), 200, user, host, ip)
    t.logon(last + 30 * SEC, user, host, ip, kind=2)


# --- SAI-004 new country ------------------------------------------------------------------


@case("typical", "SAI-004")
def stolen_session_abroad(t: Telemetry) -> None:
    user = t.user()
    t.logon_history(user)
    t.cloud_logon(t.ago(minutes=20), user, t.external_ip(), mfa="not_used")


@case("evasive", "SAI-004")
def stolen_session_home_proxy(t: Telemetry) -> None:
    """The attacker uses a residential proxy in the victim's country."""
    user = t.user()
    t.logon_history(user)
    t.cloud_logon(t.ago(minutes=20), user, t.home_ip(), mfa="not_used")


@case("benign")
def business_trip(t: Telemetry) -> None:
    user, ip = t.user(), t.external_ip()
    t.logon_history(user)
    for hours in (6, 3, 1):
        t.cloud_logon(t.ago(hours=hours), user, ip)


# --- SAI-005 suspicious PowerShell --------------------------------------------------------


@case("typical", "SAI-005")
def encoded_powershell(t: Telemetry) -> None:
    flag = t.rng.choice(["-enc", "-EncodedCommand", "-w hidden -enc"])
    t.process(t.ago(minutes=20), t.user(), t.workstation(), "powershell.exe", "explorer.exe",
              f"powershell.exe {flag} {t.encoded('Write-Output simulated')}")


@case("evasive", "SAI-005")
def powershell_from_script_file(t: Telemetry) -> None:
    """The same code saved as a script with a harmless name, without suspicious flags."""
    t.process(t.ago(minutes=20), t.user(), t.workstation(), "powershell.exe", "explorer.exe",
              "powershell.exe -File C:\\Users\\Public\\report.ps1")


@case("benign")
def administrator_scripts(t: Telemetry) -> None:
    """Half of the administrators' jobs hide the window, the others do not."""
    hidden = "-WindowStyle Hidden " if t.rng.random() < 0.5 else ""
    t.process(t.ago(minutes=20), "adm.toprak", t.workstation(), "powershell.exe",
              "services.exe", f"powershell.exe {hidden}-File \\\\srv-file01\\it\\audit.ps1")


# --- SAI-006 unusual privileged logon -----------------------------------------------------


def _admin_history(t: Telemetry, hosts: list[str]) -> None:
    # Hosts alternate, so both belong to the baseline before the rule has enough history.
    for day in range(1, 13):
        t.privileged(t.ago(days=day, minutes=t.rng.uniform(0, 200)), "adm.costa",
                     hosts[day % len(hosts)])


@case("typical", "SAI-006")
def stolen_admin_new_host(t: Telemetry) -> None:
    _admin_history(t, ["srv-app01", "srv-app02"])
    t.privileged(t.ago(minutes=20), "adm.costa", t.rng.choice(["srv-dc01", "srv-hr01"]))


@case("evasive", "SAI-006")
def stolen_admin_usual_host(t: Telemetry) -> None:
    """The attacker stays on a server the administrator uses every day."""
    _admin_history(t, ["srv-app01", "srv-app02"])
    t.privileged(t.ago(minutes=20), "adm.costa", "srv-app01")


@case("benign")
def administrator_new_server(t: Telemetry) -> None:
    """Planned maintenance on a server the administrator has not used before."""
    _admin_history(t, ["srv-app01", "srv-app02"])
    t.privileged(t.ago(minutes=20), "adm.costa", "srv-print01")


# --- SAI-007 scheduled task ---------------------------------------------------------------


@case("typical", "SAI-007")
def persistence_task(t: Telemetry) -> None:
    user = t.user()
    content = t.rng.choice([
        f"powershell.exe -File C:\\Users\\{user}\\AppData\\Roaming\\sync.ps1",
        "C:\\Users\\Public\\helper.exe", "C:\\Windows\\Temp\\svc.exe"])
    t.task(t.ago(minutes=20), user, t.workstation(), "\\Sync", content)


@case("evasive", "SAI-007")
def persistence_task_trusted_path(t: Telemetry) -> None:
    """The task starts a program from Program Files under a vendor name."""
    t.task(t.ago(minutes=20), t.user(), t.workstation(), "\\VendorUpdate",
           "C:\\Program Files\\Vendor\\update.exe")


@case("benign")
def software_installs_task(t: Telemetry) -> None:
    """Updaters: most run from Program Files, some from the user profile."""
    user = t.user()
    path = (f"C:\\Users\\{user}\\AppData\\Local\\Chat\\update.exe" if t.rng.random() < 0.4
            else "C:\\Program Files\\Browser\\update.exe")
    t.task(t.ago(minutes=20), user, t.workstation(), "\\AppUpdate", path)


# --- SAI-008 suspicious outbound ----------------------------------------------------------


@case("typical", "SAI-008")
def beacon(t: Telemetry) -> None:
    user, host, ip = t.user(), t.workstation(), t.external_ip()
    image = t.rng.choice(["powershell.exe", "rundll32.exe"])
    for i in range(t.rng.randint(12, 28)):
        t.connection(t.ago(minutes=50) + (60 * i + t.rng.uniform(-5, 5)) * SEC, user, host,
                     image, ip, 443)


@case("evasive", "SAI-008")
def beacon_long_sleep(t: Telemetry) -> None:
    """One connection every 8 to 14 minutes."""
    user, host, ip, at = t.user(), t.workstation(), t.external_ip(), t.ago(hours=5)
    for _ in range(24):
        t.connection(at, user, host, "powershell.exe", ip, 443)
        at += t.rng.uniform(8, 14) * MIN


@case("benign")
def monitoring_agent(t: Telemetry) -> None:
    """An agent and a chat client keep connections to their vendors."""
    host = t.workstation()
    for i in range(30):
        at = t.ago(minutes=50) + i * 90 * SEC
        t.connection(at, "svc-monitor", host, "agent.exe", "198.51.100.200",
                     t.rng.choice([443, 8443]))
        t.connection(at, t.user(), host, "teams.exe", "198.51.100.201", 443)


# --- SAI-009 DNS anomaly ------------------------------------------------------------------


@case("typical", "SAI-009")
def dns_tunnel(t: Telemetry) -> None:
    host = t.workstation()
    for i in range(t.rng.randint(25, 70)):
        t.dns(t.ago(minutes=40) + i * 6 * SEC, host,
              f"{t.random_label(t.rng.randint(30, 50))}.relay.example", "TXT")


@case("evasive", "SAI-009")
def dns_tunnel_slow_short(t: Telemetry) -> None:
    """Short labels, one query per minute."""
    host = t.workstation()
    for i in range(50):
        t.dns(t.ago(minutes=55) + i * MIN, host, f"{t.random_label(10)}.relay.example")


@case("benign")
def hashed_cdn_names(t: Telemetry) -> None:
    """A content network that uses hashes as host names."""
    host = t.workstation()
    for i in range(t.rng.randint(5, 25)):
        t.dns(t.ago(minutes=30) + i * 15 * SEC, host,
              f"{t.rng.getrandbits(128):032x}.assets.example")


# --- SAI-010 mass file activity -----------------------------------------------------------


def _files(t: Telemetry, image: str, count: int, seconds: float) -> None:
    host, user = t.workstation(), t.user()
    for i in range(count):
        t.file_change(t.ago(minutes=20) + i * seconds / count * SEC, host, user, image,
                      f"C:\\Users\\{user}\\Documents\\file{i:04d}.docx")


@case("typical", "SAI-010")
def ransomware(t: Telemetry) -> None:
    _files(t, "invoice_viewer.exe", t.rng.randint(140, 300), 100)


@case("evasive", "SAI-010")
def ransomware_throttled(t: Telemetry) -> None:
    """Half a file per second."""
    _files(t, "invoice_viewer.exe", 300, 600)


@case("benign")
def photo_export(t: Telemetry) -> None:
    _files(t, "photos.exe", t.rng.randint(40, 160), 110)


# --- SAI-011 lateral movement -------------------------------------------------------------


def _spread(t: Telemetry, user: str, hosts: int, gap: float) -> None:
    ip = t.internal_ip(t.workstation())
    for i, server in enumerate(t.rng.sample(SERVERS, hosts)):
        t.logon(t.ago(minutes=100) + i * gap * SEC, user, server, ip, kind=3)


@case("typical", "SAI-011")
def lateral_movement(t: Telemetry) -> None:
    _spread(t, t.user(), t.rng.randint(5, 8), t.rng.uniform(30, 110))


@case("evasive", "SAI-011")
def lateral_movement_patient(t: Telemetry) -> None:
    """One new server every 12 minutes."""
    _spread(t, t.user(), 7, 720)


@case("benign")
def patch_round(t: Telemetry) -> None:
    """An administrator checks several servers after an update."""
    _spread(t, "adm.lindt", t.rng.randint(3, 7), t.rng.uniform(60, 180))


# --- SAI-012 account changes --------------------------------------------------------------


@case("typical", "SAI-012")
def privileged_group_change(t: Telemetry) -> None:
    user = t.user()
    if t.rng.random() < 0.6:
        t.group_add(t.ago(minutes=20), user, user, "Domain Admins")
    else:
        t.user_created(t.ago(minutes=20), user, "support_tmp")


@case("evasive", "SAI-012")
def custom_group_change(t: Telemetry) -> None:
    """A group with local administrator rights whose name does not say so."""
    user = t.user()
    t.group_add(t.ago(minutes=20), user, user, "Helpdesk Tier2")


@case("benign")
def new_employee(t: Telemetry) -> None:
    t.user_created(t.ago(minutes=20), "adm.toprak", "new.employee")
    t.group_add(t.ago(minutes=18), "adm.toprak", "new.employee", "All Employees")


# --- SAI-013 data exfiltration ------------------------------------------------------------


def _upload(t: Telemetry, ip: str, total_mb: float, parts: int, minutes: float) -> None:
    host = t.workstation()
    for i in range(parts):
        t.firewall(t.ago(hours=11) + i * minutes / parts * MIN, host, ip, 443,
                   int(total_mb * 1_000_000 / parts))


@case("typical", "SAI-013")
def exfiltration(t: Telemetry) -> None:
    _upload(t, t.external_ip(), t.rng.uniform(600, 3000), 12, 40)


@case("evasive", "SAI-013")
def exfiltration_slow(t: Telemetry) -> None:
    """Two gigabytes spread over ten hours."""
    _upload(t, t.external_ip(), 2000, 60, 600)


@case("benign")
def video_upload(t: Telemetry) -> None:
    _upload(t, t.external_ip(), t.rng.uniform(100, 900), 8, 30)


# --- SAI-014 unusual parent process -------------------------------------------------------


@case("typical", "SAI-014")
def document_starts_shell(t: Telemetry) -> None:
    parent = t.rng.choice(["winword.exe", "excel.exe", "outlook.exe"])
    child = t.rng.choice(["cmd.exe", "powershell.exe", "wscript.exe", "mshta.exe"])
    t.process(t.ago(minutes=20), t.user(), t.workstation(), child, parent, f"{child} /c dir")


@case("evasive", "SAI-014")
def document_uses_broker(t: Telemetry) -> None:
    """The document asks a system service to start the shell, which hides the real parent."""
    t.process(t.ago(minutes=20), t.user(), t.workstation(), "cmd.exe", "wmiprvse.exe",
              "cmd.exe /c dir")


@case("benign")
def office_add_in(t: Telemetry) -> None:
    """Office normally opens a browser; a finance macro calls cmd in a few companies."""
    child = "cmd.exe" if t.rng.random() < 0.25 else "chrome.exe"
    t.process(t.ago(minutes=20), t.user(), t.workstation(), child, "excel.exe", f"{child} run")


# --- SAI-015 web attack patterns ----------------------------------------------------------


@case("typical", "SAI-015")
def web_scan(t: Telemetry) -> None:
    ip = t.external_ip()
    for i in range(t.rng.randint(60, 150)):
        path = t.rng.choice(["/admin/", "/backup/", "/old/", "/.git/"]) + t.random_label(6)
        t.web(t.ago(minutes=20) + i * 1.5 * SEC, ip, path, t.rng.choice([403, 404]), "scanner")


@case("evasive", "SAI-015")
def web_scan_slow(t: Telemetry) -> None:
    """Five requests per minute."""
    ip = t.external_ip()
    for i in range(150):
        t.web(t.ago(minutes=40) + i * 12 * SEC, ip, f"/admin/{t.random_label(6)}", 404)


@case("benign")
def crawler_with_dead_links(t: Telemetry) -> None:
    ip = t.home_ip()
    for i in range(t.rng.randint(15, 55)):
        t.web(t.ago(minutes=20) + i * 4 * SEC, ip, f"/news/{i}", 404, "SearchCrawler")


# --- SAI-016 log cleared ------------------------------------------------------------------


@case("typical", "SAI-016")
def log_cleared(t: Telemetry) -> None:
    t.windows(t.ago(minutes=20), 1102, t.rng.choice(SERVERS), SubjectUserName=t.user())


@case("evasive", "SAI-016")
def log_forwarding_stops(t: Telemetry) -> None:
    """The attacker stops the agent. No event says so; only silence remains."""
    host = t.rng.choice(SERVERS)
    for i in range(10):
        t.logon(t.ago(hours=3) + i * MIN, t.user(), host, t.internal_ip(host))


@case("benign")
def server_retired(t: Telemetry) -> None:
    """Half of the retired servers have their log cleared before they are reinstalled."""
    if t.rng.random() < 0.5:
        t.windows(t.ago(minutes=20), 1102, "srv-print01", SubjectUserName="adm.toprak")
    t.logon(t.ago(minutes=25), "adm.toprak", "srv-print01", t.internal_ip("ws-001"), kind=10)


# --- SAI-017 phishing link ----------------------------------------------------------------


@case("typical", "SAI-017")
def phishing_click(t: Telemetry) -> None:
    user, url = t.user(), "https://login.portal-check.example/verify"
    t.mail(t.ago(minutes=50), user, "it@portal-check.example", "Password expires", url, "fail")
    t.visit(t.ago(minutes=t.rng.uniform(5, 45)), user, t.workstation(), url)


@case("evasive", "SAI-017")
def phishing_from_partner(t: Telemetry) -> None:
    """Sent from a compromised partner mailbox, so every sender check passes."""
    user, url = t.user(), "https://files.partner-share.example/doc"
    t.mail(t.ago(minutes=50), user, "sales@partner-share.example", "Contract", url, "pass")
    t.visit(t.ago(minutes=20), user, t.workstation(), url)


@case("benign")
def newsletter_click(t: Telemetry) -> None:
    """Forty percent of the newsletters come from senders with broken authentication."""
    user, url = t.user(), "https://news.vendor.example/december"
    dmarc = "fail" if t.rng.random() < 0.4 else "pass"
    t.mail(t.ago(minutes=50), user, "news@vendor.example", "December news", url, dmarc)
    t.visit(t.ago(minutes=20), user, t.workstation(), url)


# --- No target behaviour at all -----------------------------------------------------------


@case("benign")
def ordinary_day(t: Telemetry) -> None:
    t.background(200)
