# Threat model

Method: STRIDE on the data flow in [ARCHITECTURE.md](ARCHITECTURE.md).

## What is worth protecting

1. The integrity of alerts, verdicts and the audit trail. Hiding an attack is the most useful thing
   an attacker could do to a detection platform.
2. Accounts and sessions.
3. Log content.

## Who might attack

- **Someone who controls log content.** Any monitored system can be made to write chosen text. This
  is the most realistic attacker, and needs no access to the platform.
- A web page in the analyst's browser that sends requests to the lab.
- A signed-in viewer who wants more rights.
- Another process or user on the same machine or network.

## Threats and answers

| | Threat | Answer | Remaining risk |
|---|---|---|---|
| S | Password guessing | Argon2id, rate limit, audit of failures | No second factor |
| S | Forged log source | Token or analyst role for ingestion | A shipper's identity is not bound to a host; anyone with the token can send any host name |
| T | Script in a log message | React escaping, Content Security Policy, browser test | A new `dangerouslySetInnerHTML` would remove the first layer |
| T | Prompt injection in a log | The model cannot act; output checks | The text can still mislead a reader |
| T | Formula in a CSV export | Prefix for risky cells | None known |
| T | Verdict changed later | Audit table refuses changes | Database superuser |
| R | "I did not close this alert" | Actor and time for each change | Shared accounts would weaken it |
| I | Reading without rights | Roles on every route; a test walks through all routes | Every viewer sees all logs |
| I | Metrics visible outside | Not under `/api`, not published | Visible inside the container network |
| D | Huge or deeply nested upload | Limits before parsing | No quota per day |
| D | Alert flood to hide one alert | Deduplication, priority | An attacker can still create noise on many entities |
| D | Slow patterns | No user regular expressions | None known |
| E | Cross-site request | `SameSite=Strict`, `Origin` check | None known |
| E | Viewer calls an analyst route | Server-side check, tests | None known |
| E | Code in a rule | Fixed operators, `safe_load` | None known |

"None known" means that no weakness was found, not that there is none.

## Detection-specific threats

- **Staying under a threshold.** Rules miss slow attacks. [EVALUATION.md](EVALUATION.md) measures it.
- **Poisoning the baseline.** `first_seen` rules learn from history. An attacker who is already
  active during that period looks normal.
- **Silence.** If an agent stops sending, no rule fires. A heartbeat check per source is the most
  useful next rule type and does not exist yet.
- **Abusing an exclusion.** Excluded service accounts are attractive targets. Exclusions are visible
  on the rule page and versioned.

## Out of scope

Real response actions, active scanning, opening URLs and downloading samples do not exist in the
code, so they cannot be abused.
