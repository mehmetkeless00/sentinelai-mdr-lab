"""Synthetic telemetry builder.

Writes records in each source's own raw format, so simulations exercise the same parsers and
pipeline as uploaded logs. People, hosts and domains are fictional; external addresses come
from the RFC 5737 documentation ranges. Nothing here performs an attack: it only writes the
log lines such behaviour would leave behind.
"""

import base64
import hashlib
import random
import string
from datetime import UTC, datetime, timedelta

USERS = ["a.demir", "b.yilmaz", "c.kaya", "d.arslan", "e.sahin", "f.celik", "g.aydin", "h.koc",
         "i.kurt", "j.miller", "k.brown", "l.garcia", "m.rossi", "n.weber", "o.novak",
         "p.silva", "q.dubois", "r.jensen", "s.tanaka", "t.larsen", "u.eren", "v.polat",
         "w.fischer", "y.aksoy", "z.ozturk"]
ADMINS = ["adm.toprak", "adm.lindt", "adm.costa"]
WORKSTATIONS = [f"ws-{n:03d}" for n in range(1, 41)]
SERVERS = ["srv-dc01", "srv-file01", "srv-file02", "srv-app01", "srv-app02", "srv-sql01",
           "srv-print01", "srv-hr01"]
WEB = "srv-web01"
LINUX = ["lnx-bastion", "lnx-app01", "lnx-db01"]
SCANNER_IP = "10.20.0.50"
HOME_COUNTRY_NET = "192.0.2."  # .0-.63 -> "TR" in the synthetic mapping
SITES = ["intranet.corp.example", "mail.corp.example", "docs.vendor.example",
         "news.portal.example", "crm.partner.example", "cdn.example"]


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


class Telemetry:
    def __init__(self, seed: int, end: datetime) -> None:
        self.rng = random.Random(seed)  # noqa: S311 - reproducible test data, not security
        self.end = end
        self.records: list[dict] = []
        self._last: datetime | None = None

    # --- helpers ---
    def ago(self, **kwargs: float) -> datetime:
        return self.end - timedelta(**kwargs)

    def user(self) -> str:
        return self.rng.choice(USERS)

    def workstation(self) -> str:
        return self.rng.choice(WORKSTATIONS)

    def external_ip(self) -> str:
        """An address outside the fictional home country."""
        net, low, high = self.rng.choice(
            [("198.51.100.", 1, 126), ("198.51.100.", 129, 254), ("203.0.113.", 1, 126),
             ("203.0.113.", 129, 254)]
        )
        return f"{net}{self.rng.randint(low, high)}"

    def home_ip(self) -> str:
        return f"{HOME_COUNTRY_NET}{self.rng.randint(1, 60)}"

    def internal_ip(self, host: str) -> str:
        """Stable address per host name."""
        digest = hashlib.sha256(host.encode()).digest()
        return f"10.10.{digest[0] % 32}.{digest[1] % 250 + 1}"

    def encoded(self, script: str) -> str:
        return base64.b64encode(script.encode("utf-16le")).decode()

    def _add(self, source_type: str, record: dict) -> None:
        record["RecordID"] = self.rng.getrandbits(48)
        self.records.append({"source_type": source_type, "record": record})

    # --- raw records ---
    def windows(self, at: datetime, event_id: int, host: str, **data: object) -> None:
        self._add("windows_security", {
            "TimeCreated": _iso(at), "EventID": event_id, "Computer": f"{host}.corp.example",
            "EventData": data,
        })

    def logon(self, at: datetime, user: str, host: str, ip: str, ok: bool = True,
              kind: int = 3) -> None:
        self.windows(at, 4624 if ok else 4625, host, TargetUserName=user, IpAddress=ip,
                     TargetDomainName="CORP", LogonType=kind,
                     IpPort=self.rng.randint(49152, 65000))

    def ssh(self, at: datetime, user: str, host: str, ip: str, ok: bool) -> None:
        verb = "Accepted" if ok else "Failed"
        self._add("linux_auth", {
            "timestamp": _iso(at), "host": host, "program": "sshd",
            "message": f"{verb} password for {user} from {ip} port "
                       f"{self.rng.randint(1024, 65000)} ssh2",
        })

    def cloud_logon(self, at: datetime, user: str, ip: str, ok: bool = True,
                    mfa: str = "passed") -> None:
        self._add("identity", {
            "timestamp": _iso(at), "user": f"{user}@corp.example", "ip": ip, "event": "logon",
            "app": "mail", "result": "success" if ok else "failure",
            "mfa": mfa if ok else "not_reached",
        })

    def privileged(self, at: datetime, user: str, host: str) -> None:
        self.windows(at, 4672, host, SubjectUserName=user, PrivilegeList="SeDebugPrivilege")

    def process(self, at: datetime, user: str, host: str, image: str, parent: str,
                command: str) -> None:
        self._add("sysmon", {
            "UtcTime": _iso(at), "EventID": 1, "Computer": f"{host}.corp.example",
            "EventData": {
                "User": f"CORP\\{user}", "Image": f"C:\\Windows\\System32\\{image}",
                "ParentImage": f"C:\\Program Files\\App\\{parent}", "CommandLine": command,
                "Hashes": "SHA256=" + hashlib.sha256(f"demo:{image}".encode()).hexdigest(),
            },
        })

    def connection(self, at: datetime, user: str, host: str, image: str, ip: str,
                   port: int) -> None:
        self._add("sysmon", {
            "UtcTime": _iso(at), "EventID": 3, "Computer": f"{host}.corp.example",
            "EventData": {"User": f"CORP\\{user}", "Image": f"C:\\Windows\\System32\\{image}",
                          "SourceIp": self.internal_ip(host), "DestinationIp": ip,
                          "DestinationPort": port, "Protocol": "tcp"},
        })

    def firewall(self, at: datetime, host: str, ip: str, port: int, sent: int,
                 allowed: bool = True) -> None:
        self._add("firewall", {
            "timestamp": _iso(at), "device": "fw-edge01", "src_host": host,
            "src_ip": self.internal_ip(host), "dst_ip": ip, "dst_port": port, "protocol": "tcp",
            "action": "allow" if allowed else "deny", "bytes_out": sent,
        })

    def dns(self, at: datetime, host: str, name: str, qtype: str = "A") -> None:
        self._add("dns", {"timestamp": _iso(at), "client_host": host, "query": name,
                          "client_ip": self.internal_ip(host), "qtype": qtype})

    def web(self, at: datetime, ip: str, path: str, status: int,
            agent: str = "Mozilla/5.0") -> None:
        self._add("web_access", {"timestamp": _iso(at), "client_ip": ip, "server": WEB,
                                 "method": "GET", "path": path, "status": status,
                                 "user_agent": agent})

    def file_change(self, at: datetime, host: str, user: str, image: str, path: str) -> None:
        self._add("edr", {"timestamp": _iso(at), "hostname": host, "user": user,
                          "event_type": "file_modified", "process": image, "file_path": path})

    def mail(self, at: datetime, user: str, sender: str, subject: str, url: str | None,
             dmarc: str) -> None:
        self._add("email", {
            "timestamp": _iso(at), "recipient": f"{user}@corp.example", "sender": sender,
            "subject": subject, "url": url, "dmarc": dmarc, "disposition": "delivered",
            "spf": "pass" if dmarc == "pass" else "fail",
            "dkim": "pass" if dmarc == "pass" else "none",
        })

    def visit(self, at: datetime, user: str, host: str, url: str, method: str = "GET",
              ip: str | None = None, sent: int = 900) -> None:
        self._add("proxy", {"timestamp": _iso(at), "user": user, "hostname": host, "url": url,
                            "client_ip": self.internal_ip(host), "dst_ip": ip or "192.0.2.70",
                            "method": method, "status": 200, "bytes_out": sent})

    def task(self, at: datetime, user: str, host: str, name: str, content: str) -> None:
        self.windows(at, 4698, host, SubjectUserName=user, TaskName=name, TaskContent=content)

    def group_add(self, at: datetime, actor: str, member: str, group: str,
                  host: str = "srv-dc01") -> None:
        self.windows(at, 4728, host, SubjectUserName=actor, GroupName=group, MemberName=member)

    def user_created(self, at: datetime, actor: str, name: str, host: str = "srv-dc01") -> None:
        self.windows(at, 4720, host, SubjectUserName=actor, TargetUserName=name)

    # --- composed behaviour ---
    def failures(self, start: datetime, count: int, seconds: float, user: str, host: str,
                 ip: str, method: str = "windows") -> datetime:
        """Failed logons spread over `seconds`. Returns the time of the last one."""
        offsets = sorted(self.rng.uniform(0, seconds) for _ in range(count))
        for offset in offsets:
            at = start + timedelta(seconds=offset)
            if method == "ssh":
                self.ssh(at, user, host, ip, False)
            elif method == "cloud":
                self.cloud_logon(at, user, ip, False)
            else:
                self.logon(at, user, host, ip, False)
        return start + timedelta(seconds=offsets[-1] if offsets else 0)

    def random_label(self, length: int) -> str:
        return "".join(self.rng.choices(string.ascii_lowercase + string.digits, k=length))

    def logon_history(self, user: str, days: int = 12) -> None:
        """Ordinary cloud logons from the home country, one or two per day."""
        for day in range(1, days + 1):
            for _ in range(self.rng.randint(1, 2)):
                self.cloud_logon(self.ago(days=day, minutes=self.rng.uniform(0, 300)), user,
                                 self.home_ip())

    def background(self, count: int, hours: float = 6) -> None:
        """Everyday activity from many users: mostly successes, with a few mistakes."""
        for _ in range(count):
            at = self.ago(minutes=self.rng.uniform(1, hours * 60))
            user, host = self.user(), self.workstation()
            ip = self.internal_ip(host)
            roll = self.rng.random()
            if roll < 0.28:
                self.logon(at, user, host, ip, ok=self.rng.random() > 0.04, kind=2)
            elif roll < 0.40:
                self.logon(at, user, self.rng.choice(SERVERS[1:3]), ip)
            elif roll < 0.60:
                self.dns(at, host, self.rng.choice(SITES))
            elif roll < 0.76:
                self.visit(at, user, host, f"https://{self.rng.choice(SITES)}/")
            elif roll < 0.86:
                self.firewall(at, host, self.home_ip(), 443, self.rng.randint(500, 400_000))
            elif roll < 0.94:
                image, parent = self.rng.choice(
                    [("excel.exe", "explorer.exe"), ("teams.exe", "explorer.exe"),
                     ("chrome.exe", "explorer.exe"), ("winword.exe", "outlook.exe")])
                self.process(at, user, host, image, parent, image)
            else:
                self.web(at, self.home_ip(), self.rng.choice(["/", "/login", "/products"]),
                         200 if self.rng.random() > 0.05 else 404)
