# Architecture

SentinelAI MDR Lab is a modular monolith: one API process, one web process and one database.

```mermaid
flowchart LR
    B[Browser] -->|same origin, /api| W[Next.js]
    W -->|forwards /api only| A[FastAPI]
    A --> P[(PostgreSQL 16)]
    subgraph A2[API process]
      I[Ingestion] --> J[Job outbox]
      J --> D[Detection] --> C[Correlation] --> N[Incidents]
      N --> S[Analysis and reports]
    end
    A --- A2
    S -.optional.-> O[Local Ollama model]
```

## The path of one log record

1. **Read.** `ingestion/readers.py` turns JSON, NDJSON, CSV or text into raw records. A bad line
   becomes an error with its line number; the rest of the file continues.
2. **Normalise.** `ingestion/parsers.py` maps ten source formats to one schema.
3. **Enrich.** `ingestion/enrich.py` derives fields that rules need: external source, off-hours,
   encoded command, DNS label length and entropy, sensitive group, synthetic country.
4. **Deduplicate.** A hash of source type and raw record is unique in the database, so sending the
   same file twice adds nothing.
5. **Store the event and a job in one transaction.** An event can never be stored without the job
   that evaluates it.
6. **Detect.** A worker thread claims jobs with `FOR UPDATE SKIP LOCKED`, reads the affected time
   window back from the database and evaluates all enabled rules.
7. **Create or update an alert.** The fingerprint is the rule plus the group (for example user and
   source address). While that alert is open, new evidence updates it.
8. **Correlate.** Each new alert is scored against alerts and incidents within four hours.
9. **Explain.** Alerts store the matched conditions, the measured value and the threshold.
   Links store their score breakdown.

The claim, the results and the final job state share one transaction. If the process dies, the
lock is released and the job is still queued. After three failures it is marked as failed.

## Modules

| Package | Responsibility | Must not |
|---|---|---|
| `ingestion` | Untrusted input to normalised events | know about rules |
| `detection` | Rule schema, pure engine, alert storage | call a language model |
| `correlation` | Pure scoring, incident linking | claim cause and effect |
| `analysis` | Evidence package, rule-based analysis, optional model | change alerts or incidents |
| `knowledge` | Search in ATT&CK, playbooks, guides and rules | answer without a source |
| `services` | Workflows and their rules, audit | contain HTTP details |
| `api` | HTTP, roles, validation | contain business rules |
| `simulation` | Synthetic telemetry, scenarios, evaluation | contact any network |

The engine and the correlation score are pure functions. They are tested without a database.

## Decisions worth discussing

- **Event time, not arrival time.** Logs arrive late and out of order. The engine re-reads the
  window around the new events in both directions, so a late record can complete an earlier pattern.
- **One pipeline transaction at a time.** Alert deduplication and correlation read and then write.
  An advisory lock makes that correct. It limits throughput to one pipeline; scaling out would
  need locks per entity.
- **Sessions in the database, not JWT.** Sign-out and deactivation work at once.
- **No message broker, no search engine.** PostgreSQL is enough for the measured load and fits
  into 8 GB of memory next to a browser.

[DECISIONS.md](DECISIONS.md) lists all decisions with the rejected alternatives.

## Scaling path

This is a design, not something that was built or tested.

| Pressure | Next step |
|---|---|
| More than one worker | Partition the lock by entity, move the rate limiter to a shared store |
| Tens of millions of events | Monthly partitions on `security_events`, retention by dropping partitions |
| Free-text search over large data | OpenSearch or ClickHouse for events; PostgreSQL keeps alerts and incidents |
| Bursts from many shippers | A durable log such as Kafka before ingestion |
| Several customers | Tenant column with row-level security, separate encryption keys, per-tenant limits |
