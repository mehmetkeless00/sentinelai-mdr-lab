---
title: "Playbook: lateral movement and privileged access"
source: SentinelAI playbooks
kind: playbook
licence: Project content
---
## Triage
List the hosts reached and the logon types. Type 3 is a network logon, for example a file share. Type 10 is remote desktop. Decide whether the account normally administers these hosts.
## Trace back
Find the first host in the chain and how the account was used there. Look for credential theft, a preceding phishing visit or a success after repeated failures.
## Scope
On every destination look for new services (7045), scheduled tasks (4698), new accounts (4720) and group changes (4728, 4732, 4756). A cleared Security log (1102) removes local evidence, so rely on forwarded copies.
## Response options
Evaluate isolating the source host and disabling the account. Propose resetting credentials that were used on affected hosts. Verify administrators against change records before treating the activity as malicious.
