"""Source-specific parsers: raw record -> NormalizedEvent fields.

Each parser returns a dict for NormalizedEvent. Unknown Windows/Sysmon event IDs are kept
with a generic action, so no telemetry is silently dropped.
"""

import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

Raw = dict[str, Any]


def first(raw: Raw, *names: str) -> Any:
    for name in names:
        if (value := raw.get(name)) not in (None, "", "-"):
            return value
    return None


def text(value: Any) -> str | None:
    return None if value in (None, "", "-") else str(value)


def number(value: Any) -> int | None:
    if value in (None, "", "-"):
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"not a number: {str(value)[:40]!r}") from exc


def short_host(value: Any) -> str | None:
    """WS-014.corp.example -> ws-014, so one machine has one name across sources."""
    name = text(value)
    return name.strip().split(".")[0].lower() if name else None


def split_user(value: Any) -> tuple[str | None, str | None]:
    r"""CORP\Alice and alice@corp.example -> ("alice", "corp" / "corp.example")."""
    name = text(value)
    if not name:
        return None, None
    name = name.strip().lower()
    if "\\" in name:
        domain, user = name.split("\\", 1)
        return user, domain
    if "@" in name:
        user, domain = name.split("@", 1)
        return user, domain
    return name, None


def basename(value: Any) -> str | None:
    path = text(value)
    return re.split(r"[\\/]", path)[-1].lower() if path else None


def host_of(url: Any) -> str | None:
    value = text(url)
    if not value:
        return None
    try:
        return (urlsplit(value if "://" in value else f"//{value}").hostname or "").lower() or None
    except ValueError:
        return None


# --- Linux authentication -----------------------------------------------------------------

_SSH = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>\S+) for (?P<invalid>invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SUDO = re.compile(r"^\s*(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<command>.+)$")
_USERADD = re.compile(r"^new user: name=(?P<user>[^,]+)")


def linux_auth(raw: Raw) -> dict:
    message = str(first(raw, "message", "msg") or "")
    out: dict = {
        "timestamp": first(raw, "timestamp", "@timestamp"),
        "hostname": short_host(first(raw, "host", "hostname")),
        "process_name": text(first(raw, "program", "process")),
        "event_category": "authentication", "event_action": "auth_message",
        "message": message, "attributes": {},
    }
    if m := _SSH.match(message):
        failed = m["result"] == "Failed"
        out |= {
            "event_action": "logon", "event_outcome": "failure" if failed else "success",
            "username": m["user"].lower(), "source_ip": m["ip"], "source_port": int(m["port"]),
            "network_protocol": "ssh", "severity": "low" if failed else "informational",
        }
        out["attributes"] = {"auth_method": m["method"], "invalid_user": bool(m["invalid"]),
                             "logon_kind": "ssh"}
    elif m := _SUDO.match(message):
        out |= {"event_category": "privilege", "event_action": "sudo_command",
                "event_outcome": "success", "username": m["user"].lower(),
                "command_line": m["command"]}
        out["attributes"] = {"target_user": m["target"]}
    elif m := _USERADD.match(message):
        out |= {"event_category": "account", "event_action": "user_created",
                "event_outcome": "success", "severity": "medium",
                # useradd does not name the operator; it can only run as root.
                "username": "root"}
        out["attributes"] = {"target_user": m["user"].lower()}
    return out


# --- Windows Security log -----------------------------------------------------------------

LOGON_KINDS = {2: "interactive", 3: "network", 4: "batch", 5: "service", 7: "unlock",
               10: "remote_interactive", 11: "cached"}
WINDOWS_EVENTS: dict[int, tuple[str, str, str, str]] = {
    # id: (category, action, outcome, severity)
    1102: ("log_management", "log_cleared", "success", "high"),
    4624: ("authentication", "logon", "success", "informational"),
    4625: ("authentication", "logon", "failure", "low"),
    4634: ("authentication", "logoff", "success", "informational"),
    4647: ("authentication", "logoff", "success", "informational"),
    4648: ("authentication", "explicit_credential_logon", "success", "low"),
    4672: ("privilege", "privileged_logon", "success", "low"),
    4688: ("process", "process_start", "success", "informational"),
    4697: ("persistence", "service_installed", "success", "medium"),
    4698: ("persistence", "scheduled_task_created", "success", "medium"),
    4720: ("account", "user_created", "success", "medium"),
    4728: ("account", "group_member_added", "success", "medium"),
    4732: ("account", "group_member_added", "success", "medium"),
    4740: ("account", "account_locked", "success", "medium"),
    4756: ("account", "group_member_added", "success", "medium"),
    7045: ("persistence", "service_installed", "success", "medium"),
}


def windows_security(raw: Raw) -> dict:
    event_id = number(first(raw, "EventID", "EventCode", "event_id_code"))
    if event_id is None:
        raise ValueError("EventID is missing")
    data = raw.get("EventData") or {}
    if not isinstance(data, dict):
        raise ValueError("EventData must be an object")
    category, action, outcome, severity = WINDOWS_EVENTS.get(
        event_id, ("other", f"windows_{event_id}", "unknown", "informational")
    )
    subject, subject_domain = split_user(data.get("SubjectUserName"))
    target, target_domain = split_user(data.get("TargetUserName"))
    # For logons the interesting account is the target; for administrative actions it is
    # the account that performed them.
    logon = action in {"logon", "logoff", "account_locked", "explicit_credential_logon"}
    user, domain = (target, target_domain) if logon else (subject, subject_domain)
    attributes: dict = {"windows_event_id": event_id}
    if domain:
        attributes["user_domain"] = domain
    if not logon and target:
        attributes["target_user"] = target
    if logon and subject and subject != target:
        attributes["subject_user"] = subject
    if (logon_type := number(data.get("LogonType"))) is not None:
        attributes["logon_type"] = logon_type
        attributes["logon_kind"] = LOGON_KINDS.get(logon_type, "other")
    if action == "group_member_added":
        attributes["group_name"] = text(data.get("GroupName") or data.get("TargetUserName"))
        attributes["target_user"] = split_user(data.get("MemberName"))[0]
    if action == "scheduled_task_created":
        attributes["task_name"] = text(data.get("TaskName"))
    if action == "service_installed":
        attributes["service_name"] = text(data.get("ServiceName"))
    return {
        "timestamp": first(raw, "TimeCreated", "timestamp", "@timestamp"),
        "event_category": category, "event_action": action, "event_outcome": outcome,
        "severity": severity, "hostname": short_host(first(raw, "Computer", "hostname")),
        "username": user, "source_ip": data.get("IpAddress"),
        "source_port": number(data.get("IpPort")),
        "process_name": basename(data.get("NewProcessName") or data.get("ProcessName")),
        "parent_process": basename(data.get("ParentProcessName")),
        "command_line": text(data.get("CommandLine") or data.get("TaskContent")),
        "message": text(raw.get("Message")),
        "attributes": attributes,
    }


# --- Sysmon -------------------------------------------------------------------------------

SYSMON_EVENTS = {
    1: ("process", "process_start"), 3: ("network", "network_connection"),
    11: ("file", "file_created"), 22: ("dns", "dns_query"),
}


def sysmon(raw: Raw) -> dict:
    event_id = number(first(raw, "EventID", "EventCode"))
    if event_id is None:
        raise ValueError("EventID is missing")
    data = raw.get("EventData") or {}
    if not isinstance(data, dict):
        raise ValueError("EventData must be an object")
    category, action = SYSMON_EVENTS.get(event_id, ("other", f"sysmon_{event_id}"))
    user, domain = split_user(data.get("User"))
    hashes = dict(
        part.split("=", 1) for part in str(data.get("Hashes") or "").split(",") if "=" in part
    )
    attributes: dict = {"sysmon_event_id": event_id}
    if domain:
        attributes["user_domain"] = domain
    if path := text(data.get("TargetFilename")):
        attributes["file_path"] = path
    query = text(data.get("QueryName"))
    return {
        "timestamp": first(raw, "UtcTime", "timestamp", "@timestamp"),
        "event_category": category, "event_action": action, "event_outcome": "success",
        "hostname": short_host(first(raw, "Computer", "hostname")), "username": user,
        "process_name": basename(data.get("Image")),
        "parent_process": basename(data.get("ParentImage")),
        "command_line": text(data.get("CommandLine")),
        "file_hash": (hashes.get("SHA256") or "").lower() or None,
        "source_ip": data.get("SourceIp"), "source_port": number(data.get("SourcePort")),
        "destination_ip": data.get("DestinationIp"),
        "destination_port": number(data.get("DestinationPort")),
        "network_protocol": text(data.get("Protocol")),
        "domain": query.rstrip(".").lower() if query else None,
        "message": text(raw.get("Message")),
        "attributes": attributes,
    }


# --- Network, web, DNS, identity, endpoint, e-mail ----------------------------------------


def firewall(raw: Raw) -> dict:
    allowed = str(first(raw, "action") or "").lower() in {"allow", "allowed", "accept", "permit"}
    return {
        "timestamp": first(raw, "timestamp", "@timestamp"),
        "event_category": "network", "event_action": "network_connection",
        "event_outcome": "success" if allowed else "failure",
        "source_ip": first(raw, "src_ip", "source_ip"),
        "source_port": number(first(raw, "src_port", "source_port")),
        "destination_ip": first(raw, "dst_ip", "destination_ip"),
        "destination_port": number(first(raw, "dst_port", "destination_port")),
        "network_protocol": text(first(raw, "protocol")),
        "bytes_out": number(first(raw, "bytes_out", "sent_bytes")),
        "hostname": short_host(first(raw, "src_host", "hostname")),
        "username": split_user(first(raw, "user"))[0],
        "message": text(raw.get("message")),
        "attributes": {"device": text(first(raw, "device"))},
    }


def web_access(raw: Raw) -> dict:
    status = number(first(raw, "status", "status_code"))
    if status is None:
        raise ValueError("status is missing")
    path = str(first(raw, "path", "uri") or "/")
    method = str(first(raw, "method") or "GET").upper()
    return {
        "timestamp": first(raw, "timestamp", "@timestamp"),
        "event_category": "web", "event_action": "http_request",
        "event_outcome": "success" if status < 400 else "failure",
        "source_ip": first(raw, "client_ip", "remote_addr", "source_ip"),
        "hostname": short_host(first(raw, "server", "hostname")),
        "username": split_user(first(raw, "user"))[0], "url": path[:4096],
        "domain": text(first(raw, "vhost")), "network_protocol": "http",
        "message": f"{method} {path[:300]} -> {status}",
        "attributes": {"http_status": status, "http_method": method,
                       "user_agent": str(first(raw, "user_agent") or "")[:512]},
    }


def dns(raw: Raw) -> dict:
    query = str(first(raw, "query", "qname") or "").rstrip(".").lower()
    if not query:
        raise ValueError("query is missing")
    rcode = str(first(raw, "rcode") or "NOERROR").upper()
    return {
        "timestamp": first(raw, "timestamp", "@timestamp"),
        "event_category": "dns", "event_action": "dns_query",
        "event_outcome": "success" if rcode == "NOERROR" else "failure",
        "source_ip": first(raw, "client_ip", "source_ip"),
        "hostname": short_host(first(raw, "client_host", "hostname")),
        "domain": query, "network_protocol": "dns", "message": f"DNS query {query}",
        "attributes": {"qtype": str(first(raw, "qtype") or "A").upper(), "rcode": rcode},
    }


def identity(raw: Raw) -> dict:
    user, domain = split_user(first(raw, "user", "username", "upn"))
    action = str(first(raw, "event", "action") or "logon").lower()
    ok = str(first(raw, "result", "outcome") or "").lower() in {"success", "ok", "allowed"}
    category = "authentication" if action in {"logon", "logoff", "mfa_challenge"} else "account"
    return {
        "timestamp": first(raw, "timestamp", "@timestamp"),
        "event_category": category, "event_action": action[:64],
        "event_outcome": "success" if ok else "failure",
        "severity": "informational" if ok else "low", "username": user,
        "source_ip": first(raw, "ip", "client_ip", "source_ip"),
        "hostname": short_host(first(raw, "device")),
        "message": text(raw.get("message")),
        "attributes": {"application": text(first(raw, "app")), "user_domain": domain,
                       "mfa": text(first(raw, "mfa")), "logon_kind": "cloud",
                       "target_user": split_user(first(raw, "target_user"))[0]},
    }


def edr(raw: Raw) -> dict:
    action = str(first(raw, "event_type", "action") or "").lower()
    if not action:
        raise ValueError("event_type is missing")
    category = {"process_start": "process", "network_connection": "network"}.get(
        action, "file" if action.startswith("file_") else "endpoint"
    )
    user, domain = split_user(first(raw, "user", "username"))
    return {
        "timestamp": first(raw, "timestamp", "@timestamp"),
        "event_category": category, "event_action": action[:64], "event_outcome": "success",
        "hostname": short_host(first(raw, "hostname", "host")), "username": user,
        "process_name": basename(first(raw, "process", "process_name")),
        "parent_process": basename(first(raw, "parent", "parent_process")),
        "command_line": text(first(raw, "command_line")),
        "file_hash": (text(first(raw, "sha256")) or "").lower() or None,
        "destination_ip": first(raw, "dst_ip", "destination_ip"),
        "destination_port": number(first(raw, "dst_port", "destination_port")),
        "message": text(raw.get("message")),
        "attributes": {"file_path": text(first(raw, "file_path")), "user_domain": domain},
    }


def email(raw: Raw) -> dict:
    recipient, _ = split_user(first(raw, "recipient"))
    sender = str(first(raw, "sender") or "").lower()
    link = text(first(raw, "url"))
    auth = {k: str(raw.get(k) or "none").lower() for k in ("spf", "dkim", "dmarc")}
    delivered = str(first(raw, "disposition") or "delivered").lower() == "delivered"
    return {
        "timestamp": first(raw, "timestamp", "@timestamp"),
        "event_category": "email",
        "event_action": "email_delivered" if delivered else "email_blocked",
        "event_outcome": "success" if delivered else "failure",
        "username": recipient, "url": link, "domain": host_of(link),
        "message": f"E-mail from {sender}: {str(first(raw, 'subject') or '')[:200]}",
        "attributes": {**auth, "sender": sender,
                       "sender_domain": sender.split("@")[-1] if "@" in sender else None,
                       "subject": str(first(raw, "subject") or "")[:255],
                       "attachment": text(first(raw, "attachment"))},
    }


def proxy(raw: Raw) -> dict:
    link = text(first(raw, "url"))
    if not link:
        raise ValueError("url is missing")
    status = number(first(raw, "status"))
    return {
        "timestamp": first(raw, "timestamp", "@timestamp"),
        "event_category": "web", "event_action": "url_visit",
        "event_outcome": "success" if (status or 200) < 400 else "failure",
        "username": split_user(first(raw, "user"))[0],
        "hostname": short_host(first(raw, "hostname", "device")),
        "source_ip": first(raw, "client_ip"), "destination_ip": first(raw, "dst_ip"),
        "url": link, "domain": host_of(link), "bytes_out": number(first(raw, "bytes_out")),
        "network_protocol": "http",
        "message": f"{str(first(raw, 'method') or 'GET').upper()} {link[:300]}",
        "attributes": {"http_status": status,
                       "http_method": str(first(raw, "method") or "GET").upper()},
    }


PARSERS: dict[str, Callable[[Raw], dict]] = {
    "linux_auth": linux_auth, "windows_security": windows_security, "sysmon": sysmon,
    "firewall": firewall, "web_access": web_access, "dns": dns, "identity": identity,
    "edr": edr, "email": email, "proxy": proxy,
}


def summary(event: dict) -> str:
    """One readable line for records that carry no message of their own."""
    extra = event["attributes"]
    action, process = event["event_action"], event.get("process_name") or "A process"
    ok = event["event_outcome"] == "success"
    peer = event.get("destination_ip") or "an unknown address"
    if port := event.get("destination_port"):
        peer = f"{peer}:{port}"
    target = extra.get("target_user") or "an account"
    kind = extra.get("logon_kind")
    task = extra.get("task_name") or extra.get("service_name") or "unnamed"
    parent = event.get("parent_process")
    match action:
        case "logon":
            line = f"{'Successful' if ok else 'Failed'} logon" + (f" ({kind})" if kind else "")
        case "process_start":
            line = f"{process} started" + (f" by {parent}" if parent else "")
        case "network_connection" if event.get("process_name"):
            line = f"{process} connected to {peer}"
        case "network_connection":
            line = f"{'Allowed' if ok else 'Blocked'} connection to {peer}"
        case "file_created" | "file_modified" | "file_renamed" | "file_deleted":
            path = extra.get("file_path") or "a file"
            line = f"{process} {action.removeprefix('file_')} {path}"
        case "dns_query":
            line = f"DNS query {event.get('domain') or ''}"
        case "group_member_added":
            line = f"{target} added to group {extra.get('group_name') or 'unknown'}"
        case "user_created":
            line = f"Account {target} created"
        case "privileged_logon":
            line = "Special privileges assigned to the logon"
        case "log_cleared":
            line = "Windows Security log cleared"
        case "scheduled_task_created" | "service_installed":
            line = f"{action.replace('_', ' ').capitalize()}: {task}"
        case _:
            line = action.replace("_", " ").capitalize() + ("" if ok else ", failed")
    if code := extra.get("windows_event_id"):
        line += f" [{code}]"
    return line[:1000]
