# Testing

Results in this file were measured on 25 December 2026 on an Apple M1 with 8 GB of memory.

## Commands

| Command | What runs | Last result |
|---|---|---|
| `make test-backend` | Backend tests on real PostgreSQL | 187 passed, about 15 s |
| `make test-frontend` | Component and helper tests | 24 passed, about 2 s |
| `make e2e` | Browser tests against a production build | 8 passed, about 30 s with the build |
| `make lint` | Ruff, mypy, ESLint, TypeScript, rule validation | No findings, 17 rules valid |
| `make eval` | Detection evaluation | [EVALUATION.md](EVALUATION.md), about 30 s |
| `make bench` | Performance measurements | See below |

`make e2e` needs Google Chrome. It uses its own database, ports 8100 and 3100, and a temporary
browser profile.

## What the tests cover

**Rules.** Each rule has a case that must fire and one just below the limit. All but one also have a
harmless look-alike; the exception is "log cleared", which has no such variant in the unit tests.

**Pipeline.** Repeated uploads, late events, four workers at once, failed jobs, alert updates,
correlation, invalid workflow steps.

**Security.** Roles in the API, wrong origin, sign-in limits, oversized and hostile input, formula
injection in CSV exports, access to internal metrics through path tricks.

**Analysis.** Invented techniques, events and addresses in a model answer are rejected. Instructions
inside log text do not change the result of the rule-based analysis.

**Browser flows.**

1. Sign-in, wrong password, sign-out
2. Scenario, triage, incident, simulated response, closure and report
3. A viewer can read and cannot change anything, in the interface and in the API
4. Upload with bad lines, second upload, HTML in a log line stays text
5. Rule backtest and a new rule version
6. Security headers and hidden metrics
7. Every page on a desktop, with an automatic accessibility check (axe, WCAG A and AA rules)
8. Every page on a phone, without sideways scrolling

**Clean clone.** `make setup` and `make dev` were run in a fresh clone. The interface answered after
21 seconds. The package caches were already filled, so a first installation takes longer.

**Docker.** The Compose stack was built and started, and the main scenario ran in the browser against
it. The incident was ready 1.4 seconds after the click. Memory use is in
[DEPLOYMENT.md](DEPLOYMENT.md).

## Performance

`make bench` loads 100,000 synthetic events. Raw numbers: [benchmark.json](benchmark.json).

| Measurement | Target | Result | |
|---|---:|---:|---|
| Store and evaluate 10,000 events | 60 s | 2.6 s | met |
| Event list, filtered by host and time, median | 300 ms | 4 ms | met |
| Event list, filtered by source and severity, median | 300 ms | 23 ms | met |
| Text search, common word, median | 300 ms | 99 ms | met |
| Text search, rare word, median | 300 ms | **347 ms** | **missed** |
| Overview page data, median | 300 ms | 8 ms | met |

A rare word forces PostgreSQL to scan the table. A trigram index would help, at the cost of slower
writes and more disk space. It was not added.

One client at a time was measured. Many parallel users were not tested.

## Found by CI

The first CI run on GitHub found a problem that macOS had hidden: evaluation workers are forked on
Linux and inherited the database address of the parent, so they shared one database and ended in a
deadlock. They are now spawned. Looking for the same pattern in the product showed that two
parallel uploads of the same records in a different order could deadlock too. Records are now
written in one fixed order, and a test covers it.

## Not tested

- Semantic search with an embedding model.
- Browsers other than Chrome, and screen readers.
- Real logs from real products. All data is synthetic.
- Penetration test or independent review.
