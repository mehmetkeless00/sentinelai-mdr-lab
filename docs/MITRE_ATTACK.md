# MITRE ATT&CK

The lab uses Enterprise ATT&CK **v20.2**. `scripts/build_attack_snapshot.py` reads the official
STIX file and keeps only IDs, names, tactics, short descriptions and links. The snapshot
(`data/mitre/enterprise-attack-snapshot.json`) records the source address, its SHA-256 and the
retrieval date.

## Changes that older material does not have

- The tactic *Defense Evasion* no longer exists. It was split into **Stealth** (TA0005) and
  **Defense Impairment** (TA0112).
- `T1562.001` and `T1070.001` were revoked. Their replacements are `T1685` and `T1685.005`.

The snapshot keeps the list of retired IDs. A rule that uses one of them, or an ID that does not
exist, stops `check-rules` and CI.

## What coverage means here

The matrix marks a technique when at least one rule maps to it. **It does not mean that the
technique is detected in all its forms.** SAI-005 maps to PowerShell and looks for a few
command-line patterns; a script with a normal name is missed. The evaluation lists such gaps.

## How it is used

- Alert and incident pages show techniques with links to the official pages.
- The order of tactics gives points in the correlation score.
- The knowledge search contains all techniques.
- The matrix leads from a technique to rules, alerts and incidents.

## Notice

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The
MITRE Corporation. [Terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)
