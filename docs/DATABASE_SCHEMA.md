# Database schema

PostgreSQL 16, 26 tables, managed by Alembic (`backend/migrations`). `alembic check` confirms that
migrations and models match.

```mermaid
erDiagram
    users ||--o{ sessions : has
    ingestion_batches ||--o{ security_events : contains
    ingestion_batches ||--o{ ingestion_errors : rejects
    ingestion_batches ||--o{ pipeline_jobs : queues
    simulation_runs |o--o{ security_events : generated
    detection_rules ||--o{ rule_versions : history
    detection_rules ||--o{ rule_mitre_mappings : maps
    mitre_techniques ||--o{ rule_mitre_mappings : maps
    detection_rules ||--o{ alerts : raises
    alerts ||--o{ alert_events : evidence
    security_events ||--o{ alert_events : evidence
    alerts ||--o{ alert_notes : has
    incidents ||--o{ incident_alerts : groups
    alerts ||--o| incident_alerts : "linked with score"
    incidents ||--o{ incident_notes : has
    incidents ||--o{ investigation_evidence : has
    incidents ||--o{ response_actions : proposes
    threat_indicators ||--o{ indicator_matches : found
    security_events ||--o{ indicator_matches : found
    kb_documents ||--o{ kb_chunks : split
```

`assets`, `audit_logs` and `ai_analyses` refer to other rows by name or number without a foreign
key, because they must outlive what they describe.

## Constraints that carry meaning

| Constraint | Why |
|---|---|
| `security_events.dedup_hash` unique | The same record cannot be stored twice, even by parallel uploads |
| `alerts.fingerprint` unique where the alert is not resolved | One open alert per rule and group; a new one may open after closure |
| Alert status and disposition checked together | A resolved alert always has a verdict and a reason |
| `incident_alerts` one row per alert | An alert belongs to at most one incident |
| Trigger on `audit_logs` | `UPDATE` and `DELETE` fail, for the application as well |

## Indexes on `security_events`

Every index ends with the time, because every question has a time range: `(timestamp, id)` for
listing and cursors, then username, hostname, source address and action, each with the time. The
cursor is the pair of time and ID, so pages stay stable while new events arrive.

## Data that is stored as JSONB

`raw_event` keeps the original record for the analyst. `attributes` holds fields that only some
sources have. `explanation`, `entities` and link `reasons` are written once and shown as a whole.
Fields that are filtered or sorted are real columns.

## Not included

There is no retention job and no partitioning. See the scaling path in
[ARCHITECTURE.md](ARCHITECTURE.md).
