---
title: "Playbook: suspicious PowerShell and script execution"
source: SentinelAI playbooks
kind: playbook
licence: Project content
---
## Triage
Start with the parent process. Explorer or an administration tool is ordinary; Word, Excel, Outlook or a browser starting PowerShell is not. Then read the full command line and the account.
## Reading the command
An encoded command is Base64 of UTF-16LE text. Decode it offline and read it. Never run it. Note download functions, addresses and file paths. A hidden window alone is weak evidence because management tools use it too.
## Scope
Search other hosts for the same command line, parent and file hash. Check outbound connections and new files on the host in the following minutes. Check for a new scheduled task (event 4698) or service (event 7045).
## Response options
Evaluate isolating the host when the script is unexplained and there is network activity. Preserve volatile evidence first and do not power the host off. Escalate when more than one host is affected.
## Closing as benign
An approved deployment or inventory script is a benign true positive: the rule was right and the activity is authorised. Record the change number and consider a narrow exclusion, for example a parent process, instead of disabling the rule.
