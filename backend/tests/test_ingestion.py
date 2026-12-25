import json
from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select

from app.config import REPO_ROOT
from app.errors import InvalidInput
from app.ingestion.event import parse_timestamp
from app.ingestion.netinfo import is_internal
from app.ingestion.readers import read_payload, records_from_list
from app.ingestion.service import ingest, normalize
from app.models import Asset, IngestionError, PipelineJob, SecurityEvent

T = "2026-12-16T09:00:00+03:00"


def test_documentation_addresses_are_external():
    # ipaddress.is_private would call these private.
    assert not is_internal("203.0.113.5")
    assert not is_internal("198.51.100.5")
    assert is_internal("10.1.2.3") and is_internal("::ffff:192.168.1.4")
    assert not is_internal("172.32.0.1") and is_internal("172.31.0.1")


@pytest.mark.parametrize(("value", "expected"), [
    ("2026-12-16T12:00:00+03:00", datetime(2026, 12, 16, 9, tzinfo=UTC)),
    ("2026-12-16T09:00:00Z", datetime(2026, 12, 16, 9, tzinfo=UTC)),
    ("2026-12-16 09:00:00", datetime(2026, 12, 16, 9, tzinfo=UTC)),
    (1797411600, datetime.fromtimestamp(1797411600, UTC)),
    ("1797411600000", datetime.fromtimestamp(1797411600, UTC)),
])
def test_timestamps_become_utc(value, expected):
    assert parse_timestamp(value) == expected


@pytest.mark.parametrize("value", [None, "", "yesterday", True, [], 10**30])
def test_bad_timestamps_are_rejected(value):
    with pytest.raises(ValueError):
        parse_timestamp(value)


def test_windows_logon():
    e = normalize("windows_security", {
        "TimeCreated": T, "EventID": "4625", "Computer": "WS-01.corp.example",
        "EventData": {"TargetUserName": "CORP\\Alice", "IpAddress": "::ffff:203.0.113.9",
                      "LogonType": "10"}})
    assert (e.username, e.hostname, e.source_ip) == ("alice", "ws-01", "203.0.113.9")
    assert (e.event_action, e.event_outcome) == ("logon", "failure")
    assert e.attributes["logon_kind"] == "remote_interactive"
    assert e.attributes["src_external"] is True and e.attributes["src_country"] == "SG"
    assert e.timestamp == datetime(2026, 12, 16, 6, tzinfo=UTC)


def test_administrative_events_name_the_acting_account():
    e = normalize("windows_security", {
        "TimeCreated": T, "EventID": 4728, "Computer": "dc",
        "EventData": {"SubjectUserName": "bob", "MemberName": "eve",
                      "GroupName": "Domain Admins"}})
    assert e.username == "bob" and e.attributes["target_user"] == "eve"
    assert e.attributes["privileged_group"] is True


def test_account_lockout_names_the_locked_account():
    e = normalize("windows_security", {
        "TimeCreated": T, "EventID": 4740, "Computer": "dc",
        "EventData": {"SubjectUserName": "DC$", "TargetUserName": "alice"}})
    assert (e.event_action, e.username, e.hostname) == ("account_locked", "alice", "dc")


def test_unknown_windows_event_is_kept():
    e = normalize("windows_security", {"TimeCreated": T, "EventID": 5156, "Computer": "x"})
    assert e.event_action == "windows_5156"


@pytest.mark.parametrize(("message", "action", "outcome", "user"), [
    ("Failed password for invalid user root from 203.0.113.9 port 22 ssh2", "logon",
     "failure", "root"),
    ("Accepted publickey for deploy from 10.0.0.5 port 50022 ssh2: ED25519", "logon",
     "success", "deploy"),
    ("  ops : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls", "sudo_command", "success", "ops"),
    ("new user: name=backdoor, UID=1002, GID=1002", "user_created", "success", "root"),
])
def test_linux_messages(message, action, outcome, user):
    e = normalize("linux_auth", {"timestamp": T, "host": "lnx", "message": message})
    assert (e.event_action, e.event_outcome, e.username) == (action, outcome, user)


@pytest.mark.parametrize(("command", "flags"), [
    ("powershell -enc SQBFAFgAIAAoAE4AZQB3AC0A", {"cmd_encoded"}),
    ("powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0A", {"cmd_encoded"}),
    ("powershell -ExecutionPolicy Bypass -File C:\\it\\inventory-script.ps1", set()),
    ("powershell -W Hidden -c IEX (New-Object Net.WebClient).DownloadString('x')",
     {"cmd_hidden", "cmd_download"}),
])
def test_command_line_flags(command, flags):
    e = normalize("edr", {"timestamp": T, "event_type": "process_start", "hostname": "h",
                          "process": "powershell.exe", "command_line": command})
    found = {k for k in ("cmd_encoded", "cmd_hidden", "cmd_download") if e.attributes[k]}
    assert found == flags


def test_dns_features():
    e = normalize("dns", {"timestamp": T, "query": "a9f3k2l8q0z7x5c1v6b4n2m8a9f3k2.evil.example."})
    assert e.attributes["registered_domain"] == "evil.example"
    assert e.attributes["dns_label_length"] == 30 and e.attributes["dns_entropy"] > 3.3


def test_web_patterns():
    for path, name in [("/p?id=1%27%20OR%201=1", "sql_injection"), ("/../../etc/passwd",
                       "path_traversal"), ("/?q=<script>x</script>", "xss"),
                       ("/p?id=1%2527+or+1=1", "sql_injection"), ("/%2e%2e%2fx", "path_traversal")]:
        e = normalize("web_access", {"timestamp": T, "client_ip": "203.0.113.1", "status": 200,
                                     "path": path})
        assert e.attributes["web_attack_pattern"] == name
    e = normalize("web_access", {"timestamp": T, "status": 200, "path": "/orders?sort=name"})
    assert "web_attack_pattern" not in e.attributes


def _store(db, fmt, source, data):
    return ingest(db, source, read_payload(data, fmt, source), input_format=fmt,
                  submitted_by="t")


def test_bad_lines_are_reported_and_good_ones_kept(db):
    good = {"timestamp": T, "query": "a.example", "client_ip": "10.0.0.1"}
    lines = [json.dumps(good), "{not json", json.dumps({**good, "client_ip": "999.1.1.1"}),
             "[1]", json.dumps({"timestamp": "2999-01-01T00:00:00Z", "query": "x.example"}),
             '{"timestamp": NaN, "query": "x.example"}']
    batch, errors = _store(db, "ndjson", "dns", "\n".join(lines).encode())
    assert (batch.received, batch.accepted, batch.rejected) == (6, 1, 5)
    assert [e["line"] for e in errors] == [2, 3, 4, 5, 6]
    assert "source_ip" in errors[1]["reason"] and "future" in errors[3]["reason"]
    assert db.scalar(select(func.count()).select_from(IngestionError)) == 5


def test_second_delivery_adds_nothing(db):
    data = json.dumps([{"timestamp": T, "query": f"h{i}.example"} for i in range(5)]).encode()
    first, _ = _store(db, "json", "dns", data)
    second, _ = _store(db, "json", "dns", data)
    assert (first.accepted, first.duplicates) == (5, 0)
    assert (second.accepted, second.duplicates) == (0, 5)
    assert db.scalar(select(func.count()).select_from(SecurityEvent)) == 5
    # No new events, so no second job.
    assert db.scalar(select(func.count()).select_from(PipelineJob)) == 1


def test_csv_with_nested_header(db):
    data = (b"TimeCreated,EventID,Computer,EventData.TargetUserName,EventData.IpAddress\n"
            b"2026-12-16T06:00:00Z,4625,WS-1,alice,10.0.0.9\n"
            b"2026-12-16T06:00:01Z,4625\n")
    batch, errors = _store(db, "csv", "windows_security", data)
    assert batch.accepted == 1 and len(errors) == 1
    event = db.scalar(select(SecurityEvent))
    assert event.username == "alice" and event.source_ip == "10.0.0.9"
    assert db.scalar(select(Asset.hostname)) == "ws-1"


def test_native_text_logs(db):
    log = (b"2026-12-16T09:00:00+03:00 lnx sshd[1]: Failed password for bob from 203.0.113.4 "
           b"port 4000 ssh2\nnot syslog\n")
    batch, _ = _store(db, "text", "linux_auth", log)
    assert (batch.accepted, batch.rejected) == (1, 1)
    web = (b'203.0.113.4 - - [16/Dec/2026:09:00:00 +0300] "GET /admin HTTP/1.1" 404 12 "-" '
           b'"curl/8"\n')
    batch, _ = _store(db, "text", "web_access", web)
    assert batch.accepted == 1


def test_hostile_values_do_not_break_storage(db):
    records = [{"timestamp": T, "query": "a.example", "note": "nul\x00byte \ud800"},
               {"timestamp": T, "query": "b.example", "deep": json.loads("[" * 40 + "]" * 40)},
               {"timestamp": T, "query": {"a": 1}}, {"timestamp": T}, None, "text"]
    batch, errors = ingest(db, "dns", records_from_list(records), input_format="api",
                           submitted_by="t")
    assert batch.accepted >= 1 and batch.accepted + len(errors) == 6


def test_whole_file_errors():
    for data, fmt in [(b"{", "json"), (b"\xff\xfe\x00", "json"), (b"3", "json"),
                      (b"[" * 200_000, "json"), (b"", "csv")]:
        with pytest.raises(InvalidInput):
            list(read_payload(data, fmt, "dns"))


SAMPLES = {
    "dns.ndjson": "dns", "edr.ndjson": "edr", "email.ndjson": "email",
    "firewall.csv": "firewall",
    "identity.ndjson": "identity", "linux_auth.log": "linux_auth", "proxy.ndjson": "proxy",
    "sysmon.ndjson": "sysmon", "web_access.ndjson": "web_access",
    "windows_security.ndjson": "windows_security", "mixed_intrusion.ndjson": "mixed",
}
SAMPLE_DIR = REPO_ROOT / "data" / "samples"


@pytest.mark.parametrize("name", SAMPLES)
def test_sample_files_are_accepted_in_full(db, name):
    fmt = {".csv": "csv", ".log": "text"}.get(name[name.rfind("."):], "ndjson")
    data = (SAMPLE_DIR / name).read_bytes()
    batch, errors = ingest(db, SAMPLES[name], read_payload(data, fmt, SAMPLES[name]),
                           input_format=fmt, submitted_by="test")
    assert errors == []
    assert batch.accepted == batch.received > 0


def test_the_faulty_sample_shows_every_kind_of_rejection(db):
    data = (SAMPLE_DIR / "dns_with_errors.ndjson").read_bytes()
    batch, errors = ingest(db, "dns", read_payload(data, "ndjson", "dns"),
                           input_format="ndjson", submitted_by="test")
    assert (batch.accepted, batch.duplicates) == (1, 1)
    assert [e["line"] for e in errors] == [2, 3, 4]
