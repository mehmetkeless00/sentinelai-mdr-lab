---
title: "Guide: alert triage in seven steps"
source: SentinelAI playbooks
kind: guide
licence: Project content
---
## The seven steps
1. Read the alert: which rule, which user, which host, when, and what the rule was written to catch. 2. Collect context: what the same user and host did 30 minutes before and after, and whether similar alerts exist. 3. Check indicators: addresses, domains and hashes against threat intelligence. 4. Decide: true positive, false positive or benign true positive. 5. Prioritise: asset criticality, spread and possible data loss. 6. Act and escalate according to the procedure. 7. Document what was seen, what was checked and why the decision was made.
## Verdicts
A true positive is real malicious or unauthorised activity. A false positive means that the rule matched something it was not meant to catch. A benign true positive means that the rule worked correctly but the activity was authorised, for example a planned scan. A false negative is an attack that raised no alert.
## Severity and confidence
Severity describes the possible impact if the alert is true. Confidence describes how certain the detection is. A mass encryption alert can have critical severity with moderate confidence.
## Measuring the team
Mean time to detect (MTTD) runs from the start of the activity to the alert. Mean time to respond (MTTR) runs from the start of handling to containment; definitions vary, so state which one is used. Many false positives cause alert fatigue and hide real threats.
