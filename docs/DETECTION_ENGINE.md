# Detection engine

Rules are YAML files in `backend/rules`. The rule types follow the ideas of
[Sigma correlation rules](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html),
but the format is not Sigma compatible.

## Rule types

| Type | Question | Example |
|---|---|---|
| `match` | Did one suspicious event happen? | Security log cleared |
| `event_count` | Did it happen often in the window? | Brute force |
| `value_count` | How many different values? | Failed logons on many accounts |
| `value_sum` | How large is the sum? | Bytes sent to one address |
| `sequence` | Did B follow A? | Failures, then a success |
| `first_seen` | Is this value new for this entity? | Logon from a new country |

## The rules

| ID | Rule | Type | ATT&CK |
|---|---|---|---|
| SAI-001 | Brute force against one account | event_count | T1110.001 |
| SAI-002 | Password spraying | value_count | T1110.003 |
| SAI-003 | Success after repeated failures | sequence | T1110, T1078 |
| SAI-004 | Logon from a new country | first_seen | T1078 |
| SAI-005 | Suspicious PowerShell | match | T1059.001, T1027.010 |
| SAI-006 | Privileged logon on a new host | first_seen | T1078.002 |
| SAI-007 | Unexpected scheduled task | match | T1053.005 |
| SAI-008 | Repeated unusual outbound connections | event_count | T1071.001 |
| SAI-009 | DNS anomaly | value_count | T1071.004 |
| SAI-010 | Mass file modification | event_count | T1486 |
| SAI-011 | One account on many hosts | value_count | T1021.001, T1021.002 |
| SAI-012 | Account created or privileged group changed | match | T1098, T1136.001 |
| SAI-013 | Large outbound transfer | value_sum | T1048 |
| SAI-014 | Office or browser starts a script interpreter | match | T1204.002, T1059.001 |
| SAI-015 | Web scanning or injection patterns | event_count | T1595.003, T1190 |
| SAI-016 | Security log cleared | match | T1685.005 |
| SAI-017 | Visit to a link from an unauthenticated e-mail | sequence | T1566.002, T1204.001 |

SAI-016 and SAI-017 were added to the original list of 15, because both are everyday work in a SOC.

## Why a rule cannot run code

- YAML is read with `safe_load` and checked by a strict Pydantic schema. Unknown keys fail.
- Conditions use a fixed list of operators: `eq`, `neq`, `in`, `not_in`, `contains`,
  `contains_any`, `startswith`, `endswith`, `gt`, `gte`, `lt`, `lte`, `exists`, `cidr`.
- Fields come from a fixed list. There is no `eval`, no template and no regular expression from a
  user, so a rule cannot cause catastrophic backtracking either.
- Every technique ID is checked against the official ATT&CK snapshot. Retired IDs are rejected.

## Severity and confidence

Severity answers "how bad would it be?". Confidence answers "how sure are we?". They stay
separate, because a rare but critical signal and a common but harmless one need different
handling. Modifiers change confidence and record their reason: for example +10 because the source
is external. Priority P1 to P4 combines severity, asset criticality and low confidence.

## Late and repeated events

- The engine re-reads the window around new events in both directions, so order of arrival does not
  matter.
- While an alert is open, more evidence updates it. Fifty-eight failed logons are one alert.
- Events that belong to a closed alert are not used again for the same rule. A verdict is not
  reopened by the evidence it was based on.

## Tuning

Administrators can change severity, confidence, threshold, window and exclusions. Each change
needs a reason and creates a version. A backtest runs the saved and the proposed definition over
stored events and writes nothing.

Fewer alerts are not better by themselves. [EVALUATION.md](EVALUATION.md) shows what each rule
misses.

## Add a rule

1. Copy a file in `backend/rules` and give it a new ID.
2. Run `cd backend && .venv/bin/python -m app.cli check-rules`.
3. Add a positive, a negative and a boundary example to `backend/tests/test_rules.py`.
4. Add a typical, an evasive and a harmless case to `backend/app/simulation/cases.py`.
5. Run `make migrate` to load it, then `make eval`.

## SPL

Each rule shows a similar Splunk search for learning. These searches were written by hand and were
**not executed in Splunk**. Field names depend on the installed add-ons.
