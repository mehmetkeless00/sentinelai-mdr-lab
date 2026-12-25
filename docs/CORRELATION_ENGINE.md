# Correlation engine

One attack raises several alerts. The engine puts them into one incident, so that an analyst reads
one story. Code: `backend/app/correlation`.

## Score

Each new alert is compared with alerts and open incidents within 240 minutes.

| Shared evidence | Points |
|---|---:|
| Same account | 35 |
| Same host | 30 |
| Same external address | 25 |
| Related process on the same host | 20 |
| Same domain or file hash | 15 |
| Tactics advance (for example execution, then persistence) | 15 |
| Close in time | 0 to 15 |

The alert joins its best match when the total is at least **50**.

## Rules against wrong links

- **Time never links alerts alone.** Without a shared entity the score is zero.
- **Shared accounts count less.** `root`, `svc-*` and similar names get 40% of the points, because
  many people and jobs use them.
- **Broad alerts count half.** An alert that names more than three accounts or hosts, such as
  password spraying, says little about any single one.
- **Internal addresses are not counted**, since they often belong to proxies or are reused.
- **Closed verdicts matter.** An alert closed as false positive or benign no longer attracts others.

## Example

A PowerShell alert after a guessed password on the same workstation:

```
Same account: o.novak          35
Same host: ws-033              30
Tactics advance                15
4 minutes apart                14
Total                          94   (needs 50)
```

The breakdown is stored and shown on the incident page.

## Severity of an incident

The highest alert severity, raised by one level when three or more tactics are involved.

## Limits

- **Correlation is not causation.** The interface repeats this next to every link.
- The weights are assumptions, checked only with synthetic data. The current measurement is in
  [EVALUATION.md](EVALUATION.md).
- An attacker who changes account, host and address between two steps is not linked.
- Two unrelated attacks on the same user or host in the same hours are joined. An analyst can
  remove an alert from an incident.
- If an alert fits two incidents, it joins the best one and the other is listed as related.
  Incidents are never merged automatically.
