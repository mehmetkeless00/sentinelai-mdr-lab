# API

Base path `/api/v1`. The interactive reference is at `/api/v1/docs` in the demo environment
(directly on port 8000) and is switched off in production.

## Conventions

- Sign in with `POST /auth/login`. The session is an `HttpOnly` cookie.
- State-changing requests from a browser need an allowed `Origin`.
- Times are ISO 8601 with a time zone and are answered in UTC.
- Errors have one shape: `{"error": {"code": "...", "message": "...", "details": ...}}`.
- Lists use `page` and `page_size`. Events use a `cursor`, because new ones arrive all the time.

| Code | Meaning |
|---|---|
| 401 | Not signed in |
| 403 | Role too low, or origin not allowed |
| 409 | Not possible in the current state, for example closing an incident too early |
| 413 | Upload too large |
| 422 | Input not valid; `details` names the fields |
| 429 | Too many requests |

## Endpoints

| Method and path | Role | Purpose |
|---|---|---|
| `POST /auth/login`, `POST /auth/logout`, `GET /auth/me` | - | Session |
| `GET /users` | viewer | People for assignment |
| `POST /users`, `PATCH /users/{id}` | admin | Accounts |
| `GET /events`, `GET /events/{id}` | viewer | Search, original record |
| `GET /events/sources`, `GET /events/batches` | viewer | Formats, ingestion history |
| `POST /events/ingest`, `POST /events/upload` | analyst or token | Send logs |
| `GET /alerts`, `GET /alerts/{id}`, `GET /alerts/export.csv` | viewer | Triage |
| `PATCH /alerts/{id}`, `POST /alerts/{id}/notes`, `POST /alerts/{id}/escalate` | analyst | Work on an alert |
| `GET /incidents`, `GET /incidents/{id}`, `GET /incidents/{id}/report.md` | viewer | Investigation |
| `POST /incidents`, `PATCH /incidents/{id}` | analyst | Create, move, close |
| `POST /incidents/{id}/alerts`, `DELETE /incidents/{id}/alerts/{alert_id}` | analyst | Correct the correlation |
| `POST /incidents/{id}/notes`, `/evidence`, `/actions` | analyst | Document |
| `PATCH /incidents/{id}/actions/{action_id}` | analyst | Decide on a **simulated** action |
| `GET /rules`, `GET /rules/{id}` | viewer | Rules and versions |
| `POST /rules/{id}/backtest` | analyst | Try changes on stored events |
| `PATCH /rules/{id}` | admin | Save a new version |
| `GET /mitre/matrix`, `GET /mitre/techniques/{id}` | viewer | ATT&CK |
| `GET /threat-intelligence`, `GET /threat-intelligence/{id}` | viewer | Indicators and matches |
| `POST /threat-intelligence`, `DELETE /threat-intelligence/{id}` | analyst | Manage indicators |
| `GET /ai/status`, `GET /ai/analyses/{type}/{id}`, `POST /ai/ask` | viewer | Analysis, knowledge search |
| `POST /ai/analyses` | analyst | New analysis |
| `GET /simulations`, `GET /simulations/{id}`, `GET /simulations/scenarios` | viewer | Runs |
| `POST /simulations` | analyst | Run a scenario |
| `GET /metrics/overview`, `GET /metrics/pipeline`, `GET /reports/summary.md` | viewer | Numbers |
| `GET /settings` | viewer | Configuration without secrets |
| `GET /audit` | admin | Audit trail |
| `GET /health`, `GET /health/live` | - | Health |

## Example: send logs with a token

Set `SENTINEL_INGEST_TOKEN` (24 characters or more), then:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/events/ingest \
  -H "Authorization: Bearer $SENTINEL_INGEST_TOKEN" -H "Content-Type: application/json" \
  -d '{"source_type": "dns", "events": [{"timestamp": "2026-12-25T10:00:00Z",
       "query": "intranet.corp.example", "client_host": "ws-001", "client_ip": "10.10.1.5"}]}'
```

The token can send events and do nothing else. [`data/samples`](../data/samples) has files for each
source.
