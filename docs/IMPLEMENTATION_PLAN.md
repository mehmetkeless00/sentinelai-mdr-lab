# Implementation Plan

Approved on 2026-12-25. This is the English record of the approved plan. Later changes are
recorded in [DECISIONS.md](DECISIONS.md); live status is in [PROGRESS.md](PROGRESS.md).

## Goal

A working detection and response laboratory that covers the full managed detection and response
(MDR) flow on one 8 GB Apple Silicon laptop:

synthetic logs → normalisation → detection → alert → triage → correlation → incident →
analysis → simulated response → report

It is an educational portfolio project, not a production security product.

## Fixed decisions

1. The end-to-end flow comes first. **Features freeze on 2026-12-29**; after that only bug fixes.
2. Two rules were added to the requested 15: Security log cleared (event 1102) and phishing link
   visited, because both are common first-line analyst work.
3. Alert workflow status and verdict are separate fields. "True positive" and "false positive"
   are verdicts, not workflow steps.

## Constraints

| Constraint | Consequence |
|---|---|
| 8 GB RAM, ARM64 | Modular monolith, no broker, no search cluster; Docker is optional for development |
| Little free disk space | Trimmed ATT&CK snapshot instead of the 53 MB bundle |
| No paid services or API keys | Deterministic analysis by default; optional local model through Ollama |
| Synthetic data only | RFC 5737 addresses, `.example` domains and fictional people |

## Priorities

- **P0:** sign-in and roles, ingestion, 17 rules, alert and incident workflow, correlation,
  nine scenarios, dashboard, ATT&CK matrix, deterministic analysis, tests, Docker.
- **P1:** remaining sources, indicators, retrieval, Ollama, reports, rule tuning and backtesting,
  evaluation, documentation, interview guide.
- **P2 (after the interview):** pgvector, Prometheus and Grafana profile, external intelligence
  providers, hosted model providers, Kubernetes manifests, Sigma import.
- **Out of scope:** real response actions, active scanning, visiting URLs, multi-tenancy.

## Phases

| Phase | Content | Depends on | Acceptance criterion |
|---|---|---|---|
| F1 | Repository, database, schema, sign-in, roles | - | Migration runs both ways; unauthorised calls get 401 or 403 |
| F2 | Parsers, normalisation, deduplication, job queue | F1 | Uploading a file twice adds nothing; bad lines are reported |
| F3 | Engine, 17 rules, ATT&CK data, alerts | F2 | Each rule passes positive, negative and boundary tests |
| F4 | Correlation, incidents, audit | F3 | The flagship scenario gives one incident; unrelated alerts stay apart |
| F5 | Scenarios and core pages | F4 | Scenario to closed incident works in a browser |
| F6 | Analysis, retrieval, indicators, reports, remaining pages | F5 | Works without a model; output with invented IDs is rejected |
| F7 | Evaluation, end-to-end tests, security review, performance | F6 | Results are reproducible by command; failures are listed |
| F8 | Docker, CI, polish, screenshots | F7 | Compose starts from a clean state; memory is measured |
| F9 | Documentation and interview guide | F8 | Every claim is backed by code or a measurement |

## Evaluation rules

- Labels come from the intent of a case, never from rule output.
- Seeds used for tuning are separate from seeds used for the reported result.
- The dataset contains hard negatives and attacks designed to stay below thresholds.
- Performance targets: 10,000 events ingested and evaluated within 60 s; a filtered list over
  100,000 events within 300 ms. Misses are reported as misses.
