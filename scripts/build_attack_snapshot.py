"""Build the trimmed ATT&CK snapshot committed in data/mitre/.

Usage: python scripts/build_attack_snapshot.py <enterprise-attack-X.Y.json> <version>
The official STIX bundle is ~53 MB; the application needs IDs, names, tactics and short
descriptions only. The source hash is stored so the snapshot can be reproduced and checked.
"""

import hashlib
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

NOTICE = (
    "© 2026 The MITRE Corporation. This work is reproduced and distributed with the "
    "permission of The MITRE Corporation."
)
SOURCE = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack-{v}.json"
)


def attack_ref(obj: dict) -> tuple[str, str] | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref["external_id"], ref.get("url", "")
    return None


def first_paragraph(text: str, limit: int = 700) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"</?code>", "", text)
    para = next((p.strip() for p in text.split("\n") if p.strip()), "")
    if len(para) <= limit:
        return para
    return para[:limit].rsplit(" ", 1)[0] + " ..."


def main() -> None:
    path, version = Path(sys.argv[1]), sys.argv[2]
    raw = path.read_bytes()
    objects = json.loads(raw)["objects"]
    by_stix_id = {o["id"]: o for o in objects}
    replaced_by = {
        o["source_ref"]: o["target_ref"]
        for o in objects
        if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by"
    }
    matrix = next(o for o in objects if o["type"] == "x-mitre-matrix")
    tactics = []
    for order, ref in enumerate(matrix["tactic_refs"]):
        obj = by_stix_id[ref]
        tid, url = attack_ref(obj)
        tactics.append(
            {"id": tid, "name": obj["name"], "shortname": obj["x_mitre_shortname"],
             "order": order, "url": url}
        )
    techniques, retired = [], []
    for obj in objects:
        if obj["type"] != "attack-pattern" or not (ref := attack_ref(obj)):
            continue
        tid, url = ref
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            target = by_stix_id.get(replaced_by.get(obj["id"], ""))
            retired.append(
                {"id": tid, "name": obj["name"],
                 "replaced_by": attack_ref(target)[0] if target else None}
            )
            continue
        techniques.append(
            {"id": tid, "name": obj["name"],
             "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])],
             "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
             "description": first_paragraph(obj.get("description", "")), "url": url}
        )
    techniques.sort(key=lambda t: t["id"])
    retired.sort(key=lambda t: t["id"])
    out = {
        "version": version,
        "source_url": SOURCE.format(v=version),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "source_modified": max(o.get("modified", "") for o in objects),
        "retrieved_at": datetime.now(UTC).date().isoformat(),
        "notice": NOTICE,
        "terms_url": "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
        "tactics": tactics,
        "techniques": techniques,
        "retired": retired,
    }
    dest = Path(__file__).resolve().parents[1] / "data/mitre/enterprise-attack-snapshot.json"
    dest.write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n")
    print(dest, len(tactics), "tactics", len(techniques), "techniques", len(retired), "retired")


if __name__ == "__main__":
    main()
