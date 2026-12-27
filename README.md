# SentinelAI MDR Lab

A laboratory for practising the daily work of a managed detection and response (MDR) analyst. It
follows a log line all the way to a closed incident, and shows the reason for every step.

![Incident page: six alerts joined into one incident, with the score of each link](docs/screenshots/incident.png)

**Everything here is synthetic:** users, hosts, addresses and attacks. Nothing connects to real
devices, and all response actions are simulated.

## What it does

```
log record → normalise → detect → alert → correlate → incident → analysis → report
```

- **Ten log sources:** Windows Security, Sysmon, Linux authentication, cloud identity, DNS, proxy,
  firewall, web access, e-mail and endpoint (EDR) events. JSON, NDJSON, CSV or text, by upload or API.
- **17 detection rules** in YAML, mapped to MITRE ATT&CK v20.2. Each alert shows the matched
  condition, the measured value, the threshold and the evidence.
- **Correlation with a visible score.** Shared user, host, address, process and tactic order count.
  Time alone never links two alerts.
- **Triage workflow:** verdicts (true positive, false positive, benign true positive), notes,
  seven incident stages, simulated response, an audit log that the application cannot change.
- **Rule tuning:** change a threshold, test it on stored events, save it as a new version.
- **Nine attack scenarios** that go through the same path as uploaded logs.
- **Analysis without AI by default.** A local language model can be added. Its answers are checked,
  marked and never used for a decision.

## Demo in pictures

One synthetic case from start to finish: the account `o.novak` on the workstation `ws-033`.

**1. Run a scenario.** It writes synthetic log records and sends them through the normal pipeline.

![Simulation lab with the list of scenarios and the rules each one should trigger](docs/screenshots/simulation.png)

**2. Read the alert.** 24 failed logons from an external address, then a success. The page shows what
was measured, the limit of the rule and what to check next.

![Alert page: why the rule fired, evidence and triage checklist](docs/screenshots/alert.png)

**3. See the whole story.** Six alerts were joined into one incident. The timeline shows what followed
the logon: PowerShell, a scheduled task, a group change and logons to six servers.

![Incident timeline: failed logons, successful logon, PowerShell, scheduled task](docs/screenshots/incident-timeline.png)

**4. Propose a response.** An analyst approves or rejects each step. Nothing is sent to a real device.

![Response tab: credential reset, account and host isolation reviews waiting for approval](docs/screenshots/incident-response.png)

**5. Decide and explain.** An alert can only be closed with a verdict and a written reason.

![Verdict dialog: true positive, benign true positive or false positive, with a reason](docs/screenshots/verdict.png)

### More pages

| Overview | Rule | ATT&CK matrix |
|---|---|---|
| ![Overview: open alerts, severity, response times](docs/screenshots/overview.png) | ![Rule page: conditions, threshold, false positives and a similar Splunk search](docs/screenshots/rule.png) | ![ATT&CK matrix with the techniques that have a rule](docs/screenshots/mitre.png) |

## Start it

**With Docker** (the three containers use about 270 MB; the build needs more):

```bash
make up        # then open http://localhost:3000
```

**Without Docker** (Python 3.12, uv, Node.js 22, pnpm 12 and PostgreSQL 16 programs):

```bash
make setup
make dev       # then open http://localhost:3000
```

Sign in as `analyst`, `admin` or `viewer`. The passwords are random and were written to `.env` on
your machine. Then open **Simulation lab** and run **Multi-stage intrusion**.

`make help` lists all commands.

## How well does it detect?

Measured with `make eval` on 1,040 runs of 52 labelled synthetic cases:

| | Result |
|---|---:|
| Typical attacks found | 100% |
| Evasive variants found | 0% |
| Precision, on a set full of harmless look-alikes | 67% |
| Alerts on an ordinary day | 0 |
| Alert pairs joined correctly | 99% precision, 100% recall |

The evasive variants were written to stay below a threshold or to avoid a field, so they show the
blind spots by name. **These numbers do not predict accuracy in a real network.** The rules and the
cases were written together, and attacks are far more common here than in real logs. Details:
[Evaluation](docs/EVALUATION.md).

Storing and evaluating 10,000 events takes 2.6 seconds on an Apple M1. Filtered lists over 100,000
events answer in under 100 ms, except a search for a rare word, which takes about 350 ms and misses
the target of 300 ms. Details: [Testing](docs/TESTING.md).

## Limits

- Not for production and not for real logs. There was no independent security review. See
  [Security](docs/SECURITY.md).
- Fixed thresholds miss slow attacks. There is no baseline per user and no check for silent sources.
- One organisation, one worker at a time, one API process.
- The Splunk searches on the rule pages are learning material and were never run in Splunk.
- The small local model can pass all checks and still say something wrong. An example is in
  [AI architecture](docs/AI_ARCHITECTURE.md).

## Documentation

| Topic | |
|---|---|
| How it works | [Architecture](docs/ARCHITECTURE.md), [Database](docs/DATABASE_SCHEMA.md), [API](docs/API.md) |
| Detection | [Detection engine](docs/DETECTION_ENGINE.md), [Correlation](docs/CORRELATION_ENGINE.md), [ATT&CK mapping](docs/MITRE_ATTACK.md), [Evaluation](docs/EVALUATION.md) |
| AI | [AI architecture](docs/AI_ARCHITECTURE.md) |
| Security | [Security](docs/SECURITY.md), [Threat model](docs/THREAT_MODEL.md) |
| Operation | [Deployment](docs/DEPLOYMENT.md), [Testing](docs/TESTING.md) |
| Project | [Decisions](docs/DECISIONS.md), [Plan](docs/IMPLEMENTATION_PLAN.md), [Progress](docs/PROGRESS.md) |

## Built with

Python 3.12, FastAPI, SQLAlchemy, PostgreSQL 16, Next.js 16, TypeScript, Tailwind CSS, Docker.
Most of the code was written with an AI coding assistant.

## License

The code is under the [MIT License](LICENSE). The ATT&CK data in `data/mitre/` is not: it stays under
the terms of The MITRE Corporation.

## ATT&CK notice

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The
MITRE Corporation. This project is not affiliated with or endorsed by MITRE.
