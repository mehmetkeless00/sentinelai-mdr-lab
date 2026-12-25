import json

import pytest
from sqlalchemy import select

from app.config import Settings
from app.db import session_scope
from app.jobs.worker import drain
from app.models import AuditLog, UserSession
from app.simulation.service import start_run
from tests.conftest import ORIGIN, PASSWORD

V = "/api/v1"


def simulate(scenario="multi-stage-intrusion", seed=11):
    with session_scope() as db:
        run = start_run(db, scenario, seed, "t").id
    drain()
    return run


# --- Sign-in and sessions -----------------------------------------------------------------


def test_everything_needs_a_session(client_for):
    client = client_for()
    public = {"/health", "/health/live", "/metrics/prometheus", "/auth/login", "/auth/logout",
              "/openapi.json", "/docs"}
    checked = 0
    for path, methods in client.get(f"{V}/openapi.json").json()["paths"].items():
        if path.removeprefix(V) in public:
            continue
        url = path
        for name in ("alert_id", "incident_id", "event_id", "user_id", "run_id", "action_id",
                     "indicator_id", "subject_id"):
            url = url.replace(f"{{{name}}}", "1")
        url = url.replace("{rule_id}", "SAI-001").replace("{technique_id}", "T1110").replace(
            "{subject_type}", "alert")
        for method in methods:
            answer = client.request(method.upper(), url)
            assert answer.status_code == 401, (method, url, answer.status_code)
            checked += 1
    assert checked > 35


def test_viewer_cannot_change_anything(client_for):
    simulate()
    viewer = client_for("viewer")
    assert viewer.get(f"{V}/alerts/1").status_code == 200
    calls = [
        ("PATCH", "/alerts/1", {"status": "in_progress"}), ("POST", "/alerts/1/escalate", None),
        ("POST", "/alerts/1/notes", {"body": "x"}),
        ("POST", "/incidents", {"title": "x", "alert_ids": [1]}),
        ("PATCH", "/incidents/1", {"status": "investigating"}),
        ("POST", "/incidents/1/notes", {"body": "x"}),
        ("POST", "/incidents/1/evidence", {"title": "x"}),
        ("POST", "/incidents/1/actions", {"action_type": "escalate", "target": "a",
                                          "rationale": "b"}),
        ("PATCH", "/incidents/1/actions/1", {"state": "approved"}),
        ("DELETE", "/incidents/1/alerts/1", None),
        ("PATCH", "/rules/SAI-001", {"enabled": False, "note": "off"}),
        ("POST", "/rules/SAI-001/backtest", {}),
        ("POST", "/simulations", {"scenario_id": "brute-force"}),
        ("POST", "/events/ingest", {"source_type": "dns", "events": [{}]}),
        ("POST", "/ai/analyses", {"subject_type": "alert", "subject_id": 1}),
        ("GET", "/audit", None),
        ("POST", "/users", {"username": "eve", "display_name": "e", "role": "admin",
                            "password": PASSWORD}),
    ]
    for method, path, body in calls:
        answer = viewer.request(method, V + path, json=body)
        assert answer.status_code == 403, (method, path, answer.text)


def test_analyst_is_not_an_administrator(analyst):
    assert analyst.patch(f"{V}/rules/SAI-001",
                         json={"enabled": False, "note": "off"}).status_code == 403
    assert analyst.get(f"{V}/audit").status_code == 403


def test_login_failures_look_the_same_and_are_limited(client_for):
    client = client_for()
    bodies = [client.post(f"{V}/auth/login", json={"username": u, "password": "wrong"}).json()
              for u in ("admin", "nobody")]
    assert bodies[0] == bodies[1]
    codes = [client.post(f"{V}/auth/login", json={"username": "admin", "password": "wrong"})
             .status_code for _ in range(10)]
    assert codes[-1] == 429
    with session_scope() as db:
        assert db.scalar(select(AuditLog).where(AuditLog.action == "auth.login_failed"))


def test_cookie_flags_logout_and_hashed_token(client_for):
    client = client_for()
    answer = client.post(f"{V}/auth/login", json={"username": "viewer", "password": PASSWORD})
    cookie = answer.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    token = client.cookies["sentinel_session"]
    with session_scope() as db:
        assert token not in list(db.scalars(select(UserSession.token_hash)))
    assert client.post(f"{V}/auth/logout").status_code == 204
    client.cookies.set("sentinel_session", token)
    assert client.get(f"{V}/auth/me").status_code == 401


def test_foreign_or_missing_origin_is_rejected(analyst):
    for origin in ("https://evil.example", "null", ""):
        answer = analyst.post(f"{V}/simulations", json={"scenario_id": "brute-force"},
                              headers={"origin": origin})
        assert answer.status_code == 403


def test_disabling_a_user_ends_the_session(client_for):
    admin, viewer = client_for("admin"), client_for("viewer")
    created = admin.post(f"{V}/users", json={"username": "temp", "display_name": "T",
                                             "role": "viewer", "password": PASSWORD}).json()
    temp = client_for()
    temp.post(f"{V}/auth/login", json={"username": "temp", "password": PASSWORD})
    assert temp.get(f"{V}/auth/me").status_code == 200
    admin.patch(f"{V}/users/{created['id']}", json={"is_active": False})
    assert temp.get(f"{V}/auth/me").status_code == 401
    assert viewer.get(f"{V}/auth/me").status_code == 200
    me = admin.get(f"{V}/auth/me").json()
    assert admin.patch(f"{V}/users/{me['id']}", json={"role": "viewer"}).status_code == 422


def test_production_refuses_demo_settings():
    with pytest.raises(ValueError, match="demo passwords"):
        Settings(env="production", demo_admin_password="x" * 12)
    with pytest.raises(ValueError, match="COOKIE_SECURE"):
        Settings(env="production", cookie_secure=False)


# --- Ingestion ----------------------------------------------------------------------------


def dns_line(i):
    return {"timestamp": "2026-12-16T09:00:00Z", "query": f"h{i}.example"}


def test_ingest_token_can_only_send_events(client_for):
    client = client_for()
    good = {"authorization": "Bearer test-ingest-token-000000000"}
    body = {"source_type": "dns", "events": [dns_line(1)]}
    assert client.post(f"{V}/events/ingest", json=body, headers=good).status_code == 202
    assert client.get(f"{V}/events", headers=good).status_code == 401
    assert client.post(f"{V}/events/ingest", json=body,
                       headers={"authorization": "Bearer nope"}).status_code == 401


def test_upload(analyst):
    def send(name, data, source="dns"):
        return analyst.post(f"{V}/events/upload", files={"file": (name, data)},
                            data={"source_type": source})

    data = "\n".join(json.dumps(dns_line(i)) for i in range(3)) + "\nbroken"
    answer = send("../../etc/dns.ndjson", data).json()
    assert (answer["accepted"], answer["rejected"]) == (3, 1)
    assert answer["errors"][0]["line"] == 4
    assert send("dns.ndjson", data).json()["duplicates"] == 3
    assert analyst.get(f"{V}/events/batches").json()[0]["filename"] == "dns.ndjson"
    assert send("x.exe", b"MZ").status_code == 422
    assert send("x.json", b"").status_code == 422
    assert send("x.json", b"[]", "nope").status_code == 422
    assert send("x.log", b"a", "dns").status_code == 422
    assert send("big.json", b" " * (10 * 1024 * 1024 + 1)).status_code == 413


def test_event_search_and_cursor(analyst):
    records = [{**dns_line(i), "timestamp": f"2026-12-16T09:00:{i % 4:02d}Z"} for i in range(23)]
    analyst.post(f"{V}/events/ingest", json={"source_type": "dns", "events": records})
    for order in ("asc", "desc"):
        seen, cursor = [], None
        while True:
            params = {"limit": 5, "order": order} | ({"cursor": cursor} if cursor else {})
            page = analyst.get(f"{V}/events", params=params).json()
            seen += [e["id"] for e in page["items"]]
            assert page["total"] == 23
            if not (cursor := page["next_cursor"]):
                break
        assert len(seen) == len(set(seen)) == 23
    assert analyst.get(f"{V}/events", params={"q": "h7.example"}).json()["total"] == 1
    assert analyst.get(f"{V}/events", params={"q": "100%_"}).json()["total"] == 0
    assert analyst.get(f"{V}/events", params={"cursor": "zzz"}).status_code == 422


# --- Alerts and incidents -----------------------------------------------------------------


def test_alert_triage(analyst):
    simulate("false-positive")
    listed = analyst.get(f"{V}/alerts", params={"severity": "high", "sort": "severity"}).json()
    assert listed["total"] == 1
    path = f"{V}/alerts/{listed['items'][0]['id']}"
    detail = analyst.get(path).json()
    assert detail["events"] and detail["explanation"]["conditions"]
    assert detail["rule"]["investigation_guidance"] and detail["techniques"]
    assert analyst.patch(path, json={"status": "resolved"}).status_code == 422
    assert analyst.patch(path, json={"disposition": "false_positive"}).status_code == 422
    assert analyst.patch(path, json={"assigned_to": "viewer"}).status_code == 422
    assert analyst.patch(path, json={"assigned_to": "analyst", "status": "in_progress"}).json()[
        "assigned_to"] == "analyst"
    assert analyst.post(f"{path}/notes", json={"body": "  Checked.  "}).json()[
        "body"] == "Checked."
    done = analyst.patch(path, json={"status": "resolved", "disposition": "benign_true_positive",
                                     "resolution_reason": "Approved change"}).json()
    assert done["disposition"] == "benign_true_positive" and done["resolved_at"]
    # The next request sees committed data, and every step is in the audit history.
    history = [h["action"] for h in analyst.get(path).json()["history"]]
    assert history == ["alert.status_changed", "alert.note_added", "alert.status_changed",
                       "alert.assigned"]
    reopened = analyst.patch(path, json={"status": "in_progress"}).json()
    assert reopened["disposition"] is None and reopened["resolved_at"] is None


def test_escalation_creates_one_incident(analyst):
    simulate("brute-force")
    first = analyst.post(f"{V}/alerts/1/escalate").json()
    assert analyst.post(f"{V}/alerts/1/escalate").json() == first
    assert analyst.get(f"{V}/incidents").json()["items"][0]["alert_count"] == 1


def test_incident_life_cycle(analyst):
    simulate()
    path = f"{V}/incidents/1"
    detail = analyst.get(path).json()
    assert len(detail["alerts"]) == 6 and detail["severity"] == "critical"
    assert detail["actions"] and detail["timeline"] and detail["affected_assets"]
    assert [i["at"] for i in detail["timeline"]] == sorted(i["at"] for i in detail["timeline"])

    def move(status, **kw):
        return analyst.patch(path, json={"status": status, **kw})

    assert move("contained").status_code == 409
    assert move("investigating").status_code == 200
    # A real threat cannot skip containment.
    assert move("closed", classification="malware",
                resolution_summary="done").status_code == 409
    action = detail["actions"][0]["id"]
    step = f"{path}/actions/{action}"
    assert analyst.patch(step, json={"state": "simulated"}).status_code == 409
    assert analyst.patch(step, json={"state": "approved"}).status_code == 200
    assert analyst.patch(step, json={"state": "simulated"}).json()["state"] == "simulated"
    for status in ("containment_proposed", "contained", "eradication_proposed", "recovery"):
        assert move(status).status_code == 200
    assert move("closed").status_code == 422
    closed = move("closed", classification="credential_compromise",
                  resolution_summary="Password reset").json()
    assert closed["closed_at"] and closed["contained_at"]
    verdicts = {a["disposition"] for a in analyst.get(path).json()["alerts"]}
    assert verdicts == {"true_positive"}
    assert analyst.post(f"{path}/evidence", json={"title": "x"}).status_code == 409
    assert move("investigating").json()["closed_at"] is None


def test_failed_change_leaves_nothing_behind(analyst):
    simulate()
    path = f"{V}/incidents/1"
    analyst.patch(path, json={"status": "investigating"})
    answer = analyst.patch(path, json={"status": "recovery", "classification": "malware",
                                       "assigned_to": "analyst"})
    assert answer.status_code == 409
    after = analyst.get(path).json()
    assert after["classification"] is None and after["assigned_to"] is None


def test_false_positive_incident_closes_directly(analyst):
    simulate("brute-force")
    analyst.post(f"{V}/alerts/1/escalate")
    path = f"{V}/incidents/1"
    analyst.patch(path, json={"status": "investigating"})
    assert analyst.patch(path, json={"status": "closed", "classification": "false_positive",
                                     "resolution_summary": "Test"}).status_code == 200
    assert analyst.get(f"{V}/alerts/1").json()["disposition"] == "false_positive"


def test_manual_incident_and_links(analyst):
    simulate("brute-force", 1)
    simulate("false-positive", 2)
    made = analyst.post(f"{V}/incidents", json={"title": "Manual", "alert_ids": [1]})
    assert made.status_code == 201
    path = f"{V}/incidents/1"
    assert analyst.post(f"{path}/alerts", json={"alert_id": 2}).status_code == 204
    assert analyst.post(f"{path}/alerts", json={"alert_id": 2}).status_code == 409
    assert analyst.delete(f"{path}/alerts/2").status_code == 204
    assert analyst.delete(f"{path}/alerts/1").status_code == 409
    assert analyst.get(path).json()["title"] == "Manual"


# --- Rules, intelligence, reports ---------------------------------------------------------


def test_rule_tuning_and_backtest(client_for):
    simulate("brute-force")
    admin = client_for("admin")
    path = f"{V}/rules/SAI-001"
    result = admin.post(f"{path}/backtest", json={"threshold": 5000}).json()
    assert result["current"]["hit_count"] == 1 and result["proposed"]["hit_count"] == 0
    bad = [{"threshold": 0}, {"exclusions": [{"field": "nope", "op": "eq", "value": 1}]},
           {"definition": {}}, {"time_window_seconds": 10**9}]
    for change in bad:
        assert admin.patch(path, json={**change, "note": "bad"}).status_code == 422
    exclusion = [{"field": "source_ip", "op": "cidr", "value": "203.0.113.0/24"}]
    changed = admin.patch(path, json={"exclusions": exclusion, "threshold": 12,
                                      "note": "scanner"}).json()
    assert changed["version"] == 2
    detail = admin.get(path).json()
    assert [v["version"] for v in detail["versions"]] == [2, 1]
    assert admin.patch(path, json={"threshold": 12, "note": "same"}).json()["version"] == 2


def test_indicators(analyst):
    def add(kind, value):
        return analyst.post(f"{V}/threat-intelligence", json={
            "indicator_type": kind, "value": value, "reputation": "malicious",
            "confidence": 80, "source": "test"})

    assert add("domain", "Bad[.]Example").json()["value"] == "bad.example"
    assert add("domain", "bad.example").status_code == 409
    assert add("url", "hxxps://bad[.]example/x").json()["value"] == "https://bad.example/x"
    for kind, value in [("ip", "300.1.1.1"), ("domain", "no spaces.com"), ("hash", "abc"),
                        ("url", "javascript:alert(1)")]:
        assert add(kind, value).status_code == 422, value


def test_matrix_and_retired_technique(analyst):
    matrix = analyst.get(f"{V}/mitre/matrix").json()
    assert len(matrix["tactics"]) == 15 and matrix["attack"]["version"] == "20.2"
    names = {t["shortname"] for t in matrix["tactics"]}
    assert "stealth" in names and "defense-evasion" not in names
    answer = analyst.get(f"{V}/mitre/techniques/T1070.001")
    assert answer.status_code == 404
    assert answer.json()["error"]["details"]["replaced_by"] == "T1685.005"


def test_overview_counts_match_the_lists(analyst):
    simulate()
    data = analyst.get(f"{V}/metrics/overview").json()
    assert data["totals"]["alerts"] == analyst.get(f"{V}/alerts").json()["total"] == 6
    assert sum(p["count"] for p in data["events_over_time"]) == data["totals"]["events"]
    assert data["false_positive_rate"] is None
    assert data["timing"]["mttd_seconds"] is None  # only simulated data exists


def test_reports_escape_log_content(analyst):
    analyst.post(f"{V}/events/ingest", json={"source_type": "edr", "events": [{
        "timestamp": "2026-12-16T09:00:00Z", "event_type": "process_start", "hostname": "h",
        "user": "=cmd|'/c calc'!a0", "process": "powershell.exe",
        "command_line": "powershell -w hidden [x](http://evil.example) <img src=x>"}]})
    drain()
    csv = analyst.get(f"{V}/alerts/export.csv").text
    assert "'=cmd|" in csv and ",=cmd|" not in csv
    analyst.post(f"{V}/alerts/1/escalate")
    analyst.post(f"{V}/incidents/1/notes", json={"body": "<script>x</script> [a](b)"})
    report = analyst.get(f"{V}/incidents/1/report.md").text
    assert "<script>" not in report and "[a](b)" not in report
    assert "simulated" in report
    assert analyst.get(f"{V}/reports/summary.md").status_code == 200


# --- Generic behaviour --------------------------------------------------------------------


def test_errors_have_one_shape(analyst):
    for method, path, status in [
        ("GET", "/alerts/999", 404), ("GET", "/alerts/abc", 422), ("GET", "/nope", 404),
        ("GET", "/alerts/99999999999999999999", 422), ("PUT", "/alerts", 405),
        ("GET", "/alerts?page_size=1000", 422), ("GET", "/alerts?q=%00", 422),
        ("GET", "/events?username=%00", 422), ("GET", "/events?ip=%00", 422),
        ("GET", "/rules/SAI-999", 404), ("GET", "/metrics/overview?start=2030-01-01", 422),
        ("GET", "/audit", 403),
    ]:
        answer = analyst.request(method, V + path)
        assert answer.status_code == status, (path, answer.status_code, answer.text)
        assert set(answer.json()["error"]) == {"code", "message", "details"}


def test_validation_errors_do_not_echo_input(client_for):
    answer = client_for().post(f"{V}/auth/login", json={"username": "a", "password": "s3cret" * 99},
                               headers={"origin": ORIGIN})
    assert answer.status_code == 422 and "s3cret" not in answer.text


def test_security_headers(analyst):
    headers = analyst.get(f"{V}/auth/me").headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["cache-control"] == "no-store" and headers["x-request-id"]
    assert "default-src 'none'" in headers["content-security-policy"]
