# Decisions

Each entry: decision, reason, rejected alternative.

| # | Decision | Reason | Rejected |
|---|---|---|---|
| 1 | Modular monolith | One person, one machine, clear module borders are enough | Microservices: more memory and operations, no benefit here |
| 2 | PostgreSQL as job queue | Event and job are stored in one transaction | Redis or Kafka: another service and a second place to lose data |
| 3 | PostgreSQL for logs | Fast enough for 100,000 events, see [TESTING.md](TESTING.md) | OpenSearch: needs more memory than the whole lab |
| 4 | Own YAML rules, six types | Explainable, testable, no code execution | Full Sigma support: large scope; an importer can follow |
| 5 | Evaluate by event time and re-read the window | Logs arrive late | A stream with state in memory: loses state at restart |
| 6 | Status and disposition are two fields | "Resolved" says nothing about right or wrong; the false positive rate needs the verdict | One list of six states |
| 7 | Third verdict: benign true positive | A right rule on approved activity is not a false positive | Two verdicts, which hide tuning needs |
| 8 | Two extra rules: log cleared, phishing link | Both are everyday SOC work | Only the original 15 |
| 9 | Additive correlation score with a stored breakdown | An analyst can check it | A trained model: no real data and hard to explain |
| 10 | Time alone never links alerts | Otherwise a busy hour becomes one incident | A pure time window |
| 11 | Rule-based analysis is the default | Works offline, repeatable, invents nothing | Model by default |
| 12 | Model has no tools | Log text is written by attackers | An agent that can close alerts |
| 13 | Sessions in the database | Can be ended at once | JWT |
| 14 | Synchronous SQLAlchemy | One simple model for API and worker thread | Async: more complexity without measured need |
| 15 | ATT&CK snapshot in the repository | Works offline, version is fixed and visible | Download at start |
| 16 | BM25 search first | No model needed, good for exact terms such as T1110 | Vector search only |
| 17 | Evaluation with evasive and harmless cases | A test made only of matching attacks would always show 100% | Reporting scenario results as accuracy |
| 18 | Labels in the evaluation come from intent | Otherwise rules would grade themselves | Labels from rule output |
| 19 | Response actions are simulated | Educational lab; no connection to real systems | Integrations |
| 20 | API address read at run time by the web proxy | One image for all environments | Rewrites fixed at build time |
| 21 | Prometheus endpoint outside `/api` | Not reachable through the proxy by design | A list of blocked paths, which was bypassed in a test |
| 22 | Kubernetes, Prometheus and Grafana stack, cloud models, Sigma import left out | Not needed to show the core; features were frozen before the interview | Half-finished extras |
