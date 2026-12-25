"""Every shipped rule: a case that must fire, one just below it, and a benign look-alike."""

import pytest

from app.detection.engine import evaluate
from app.detection.loader import load_rule_files

RULES = {r.rule_id: r for r, _ in load_rule_files()}
EXT, INT = "203.0.113.9", "10.1.1.1"


def logon(ok=False, **kw):
    return {"event_action": "logon", "event_outcome": "success" if ok else "failure",
            "username": "alice", "source_ip": EXT, "src_external": True, **kw}


def many(count, step, make):
    return [(i * step, make(i)) for i in range(count)]


def proc(name="powershell.exe", parent="explorer.exe", **kw):
    return {"event_action": "process_start", "process_name": name, "parent_process": parent,
            "hostname": "ws", "username": "alice", **kw}


def net(**kw):
    return {"event_action": "network_connection", "event_outcome": "success", "hostname": "ws",
            "destination_ip": EXT, "dst_external": True, **kw}


def dns(i, length=30, entropy=4.0, base="evil.example"):
    return {"event_action": "dns_query", "hostname": "ws", "domain": f"n{i}.{base}",
            "registered_domain": base, "dns_label_length": length, "dns_entropy": entropy}


def web(i, status=404, ip=EXT, **kw):
    return {"event_action": "http_request", "source_ip": ip, "hostname": "web",
            "http_status": status, "url": f"/{i}", **kw}


def spread(i, **kw):
    return logon(True, hostname=f"srv{i}", source_ip=INT, src_external=False, logon_type=3, **kw)


def history(count, **kw):
    return many(count, 86_400, lambda i: kw)


MB = 1024 * 1024
MAIL = {"event_action": "email_delivered", "username": "alice", "domain": "bad.example",
        "dmarc": "fail"}
VISIT = {"event_action": "url_visit", "username": "alice", "domain": "bad.example"}
PRIV = {"event_action": "privileged_logon", "username": "adm"}
TASK = {"event_action": "scheduled_task_created", "hostname": "ws", "username": "alice"}
DAY = 86_400

# rule -> (fires, just below the limit, benign look-alike)
CASES = {
    "SAI-001": (many(10, 30, lambda i: logon()), many(9, 30, lambda i: logon()),
                many(10, 60, lambda i: logon())),
    "SAI-002": (many(8, 60, lambda i: logon(username=f"u{i}")),
                many(7, 60, lambda i: logon(username=f"u{i}")),
                many(20, 5, lambda i: logon())),
    "SAI-003": ([*many(6, 10, lambda i: logon()), (70, logon(True))],
                [*many(5, 10, lambda i: logon()), (70, logon(True))],
                [(0, logon(True)), *[(t + 10, e) for t, e in many(6, 10, lambda i: logon())]]),
    "SAI-004": ([*history(5, **logon(True, src_country="TR")),
                 (6 * DAY, logon(True, src_country="BR"))],
                [*history(4, **logon(True, src_country="TR")),
                 (6 * DAY, logon(True, src_country="BR"))],
                [*history(5, **logon(True, src_country="TR")),
                 (6 * DAY, logon(True, src_country="TR"))]),
    "SAI-005": ([(0, proc(cmd_encoded=True))], [(0, proc(cmd_encoded=False))],
                [(0, proc(cmd_hidden=True, parent="ccmexec.exe"))]),
    "SAI-006": ([*history(5, hostname="a", **PRIV), (6 * DAY, {**PRIV, "hostname": "b"})],
                [*history(4, hostname="a", **PRIV), (6 * DAY, {**PRIV, "hostname": "b"})],
                [*history(5, hostname="a", event_action="privileged_logon", username="ws$",
                          machine_account=True),
                 (6 * DAY, {"event_action": "privileged_logon", "username": "ws$",
                            "machine_account": True, "hostname": "b"})]),
    "SAI-007": ([(0, {**TASK, "command_line": "x", "cmd_user_writable_path": True})],
                [(0, {**TASK, "command_line": "c:\\program files\\app\\up.exe"})],
                [(0, {**TASK, "command_line": "powershell x",
                      "task_name": "\\Microsoft\\Windows\\Defrag"})]),
    "SAI-008": (many(10, 60, lambda i: net(process_name="powershell.exe")),
                many(9, 60, lambda i: net(process_name="powershell.exe")),
                many(30, 60, lambda i: net(process_name="chrome.exe", destination_port=443))),
    "SAI-009": (many(15, 5, dns), many(14, 5, dns),
                many(40, 5, lambda i: dns(i, base="cdn.example"))),
    "SAI-010": (many(100, 1, lambda i: {"event_action": "file_modified", "hostname": "ws",
                                        "process_name": "x.exe"}),
                many(99, 1, lambda i: {"event_action": "file_modified", "hostname": "ws",
                                       "process_name": "x.exe"}),
                many(300, 0.1, lambda i: {"event_action": "file_modified", "hostname": "ws",
                                          "process_name": "backupagent.exe"})),
    "SAI-011": (many(5, 60, spread), many(4, 60, spread),
                many(20, 5, lambda i: spread(i, username="svc-vulnscan"))),
    "SAI-012": ([(0, {"event_action": "group_member_added", "username": "bob",
                      "privileged_group": True})],
                [(0, {"event_action": "group_member_added", "username": "bob",
                      "privileged_group": False})],
                [(0, {"event_action": "user_created", "username": "svc-hr-sync"})]),
    "SAI-013": (many(5, 600, lambda i: net(bytes_out=100 * MB)),
                many(4, 600, lambda i: net(bytes_out=100 * MB)),
                many(9, 60, lambda i: net(bytes_out=100 * MB, destination_ip="192.0.2.70"))),
    "SAI-014": ([(0, proc("cmd.exe", "winword.exe"))], [(0, proc("cmd.exe"))],
                [(0, proc("excel.exe", "outlook.exe"))]),
    "SAI-015": (many(40, 5, web), many(39, 5, web),
                many(80, 1, lambda i: web(i, ip="10.20.0.50"))),
    "SAI-016": ([(0, {"event_action": "log_cleared", "hostname": "ws"})],
                [(0, {"event_action": "log_rotated", "hostname": "ws"})], []),
    "SAI-017": ([(0, MAIL), (600, VISIT)], [(0, MAIL), (DAY + 1, VISIT)],
                [(0, {**MAIL, "dmarc": "pass"}), (600, VISIT)]),
}


def test_every_rule_has_cases():
    assert set(CASES) == set(RULES)


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_rule(ev, rule_id):
    fires, below, benign = CASES[rule_id]
    rule = RULES[rule_id]

    def run(items):
        return evaluate(rule, [ev(at, **fields) for at, fields in items])

    hits = run(fires)
    assert len(hits) == 1
    assert hits[0].explanation["conditions"] and hits[0].events
    assert run(below) == []
    assert run(benign) == []
