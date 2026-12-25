---
title: "Playbook: mass file changes and possible ransomware"
source: SentinelAI playbooks
kind: playbook
licence: Project content
---
## Triage
Treat rapid modification of many files by one process as urgent. Check the process name, its parent and whether file extensions changed. Backup, synchronisation and build tools are the usual benign causes.
## First action
Stop the spread. Evaluate isolating the host from the network at once and escalate in parallel. Do not power the host off, because memory may contain evidence or encryption keys.
## Scope
Check file servers that the host can reach. Look for the same process or hash on other hosts. Look for deleted shadow copies and disabled security tools.
## Response options
Propose disabling the account that was used, blocking the hash and checking that backups are intact and offline. Restoration starts only after the initial access path is understood.
