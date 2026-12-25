---
title: "Playbook: phishing e-mail and visited link"
source: SentinelAI playbooks
kind: playbook
licence: Project content
---
## Triage
Compare the display name with the real sender address and look for lookalike domains. Read the SPF, DKIM and DMARC results. SPF checks the sending server, DKIM checks a signature on the message, and DMARC checks that one of them matches the visible sender domain.
## Links and attachments
Do not open the link. Check the domain with a reputation service or a sandbox. Take the hash of an attachment and look it up. Do not upload confidential files to public services.
## Key question: what did the user do?
Use proxy and DNS logs to see who visited the domain. A GET request means that the page was opened. A POST request suggests that a form was submitted, possibly with credentials. Look for a download and for a process started afterwards.
## Scope
Find every recipient of the same message and every visitor of the same domain.
## Response options
Propose removing the message from all mailboxes and blocking the sender and domain. If credentials may have been entered, propose a password reset and session revocation. If a file was opened, continue with the script execution playbook and evaluate host isolation.
