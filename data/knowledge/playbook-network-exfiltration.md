---
title: "Playbook: command and control, DNS tunnelling and data exfiltration"
source: SentinelAI playbooks
kind: playbook
licence: Project content
---
## Beaconing
Regular intervals between connections to one external address suggest automation. Identify the process and its parent. Check the address against threat intelligence and look for other hosts that contact it.
## DNS tunnelling
Look for many long, random-looking subdomains under one domain and for TXT or NULL queries. The number of queries multiplied by the label length gives an upper bound on the data sent.
## Exfiltration
Compare the transferred volume with the normal behaviour of the host. Look for archives created shortly before. Determine which data the account can read and who owns that data.
## Response options
Evaluate blocking the destination and isolating the host. Escalate early when data may have left, because legal or contractual notification deadlines may apply. The customer decides about notifications.
