---
title: "Playbook: brute force, password spraying and account compromise"
source: SentinelAI playbooks
kind: playbook
licence: Project content
---
## Triage
Count the failed logons, the targeted accounts and the time between attempts. Many attempts on one account indicate brute force. Few attempts on many accounts indicate password spraying. Windows records failures as event 4625, successes as 4624 and lockouts as 4740. Linux writes "Failed password" and "Accepted password" to the authentication log.
## Key question: did a logon succeed?
Search for a successful logon from the same source or for the same account after the failures. Read the logon type: 2 is interactive, 3 is network, 10 is remote desktop. A success after many failures raises the priority because the password may be known.
## Scope
List every account the source tried and every host the account reached after the success. Look for new processes, privileges, scheduled tasks and group changes.
## Response options
Propose a password reset, session revocation and multi-factor enrolment. Evaluate disabling the account if the owner cannot be reached. Evaluate blocking an external source address. All of these need approval from the customer or the responsible owner.
## Closing as false positive
Common benign causes are an old password saved in a service or phone, and a user mistyping a new password. Record what proved it, for example a confirmation by the user through a second channel.
