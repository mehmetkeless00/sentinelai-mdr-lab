---
title: "Guide: important log sources and event IDs"
source: SentinelAI playbooks
kind: guide
licence: Project content
---
## Windows Security log
4624 successful logon. 4625 failed logon. 4634 and 4647 logoff. 4648 logon with explicit credentials. 4672 special privileges assigned. 4688 process creation. 4697 service installed. 4698 scheduled task created. 4720 user account created. 4728, 4732 and 4756 member added to a security group. 4740 account locked out. 1102 audit log cleared. Event 7045, a new service, is in the System log.
## Sysmon
Event 1 is process creation with hash and parent process. Event 3 is a network connection. Event 11 is file creation. Event 22 is a DNS query.
## Linux
Authentication messages are in /var/log/auth.log on Debian and Ubuntu and in /var/log/secure on Red Hat systems. Look for failed passwords, sudo use, new cron jobs, files running from /tmp and new entries in authorized_keys.
## Network and web
Firewall logs show allowed and blocked connections and volumes. DNS logs reveal tunnelling and contact with known domains. In web logs, many 401 responses suggest password guessing and many 404 responses suggest directory scanning.
