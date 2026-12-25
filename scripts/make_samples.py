"""Write synthetic sample logs for manual uploads to data/samples (run from backend/)."""

import csv
import json
import sys
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.simulation.scenarios import SCENARIOS  # noqa: E402
from app.simulation.telemetry import Telemetry  # noqa: E402

END = datetime(2026, 12, 24, 13, 0, tzinfo=UTC)
OUT = ROOT / "data" / "samples"


def build(name: str, seed: int) -> list[dict]:
    telemetry = Telemetry(seed, END)
    SCENARIOS[name].build(telemetry)
    return telemetry.records


def ndjson(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))


OUT.mkdir(exist_ok=True)
sources: dict[str, list[dict]] = defaultdict(list)
for number, scenario in enumerate(SCENARIOS):
    for item in build(scenario, 500 + number):
        sources[item["source_type"]].append(item["record"])
for source, records in sources.items():
    if source == "linux_auth":
        lines = [f"{r['timestamp']} {r['host']} {r['program']}[4242]: {r['message']}\n"
                 for r in records]
        (OUT / "linux_auth.log").write_text("".join(lines))
    elif source == "firewall":
        with (OUT / "firewall.csv").open("w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(records[0]))
            writer.writeheader()
            writer.writerows(records[:200])
    else:
        ndjson(OUT / f"{source}.ndjson", records[:200])
# No scenario writes EDR records, so this file shows a mass file change (rule SAI-010).
start = END - timedelta(minutes=5)
ndjson(OUT / "edr.ndjson", [
    {"timestamp": start.isoformat(), "event_type": "process_start", "hostname": "ws-021",
     "user": "CORP\\m.keller", "process": "sync-helper.exe", "parent": "explorer.exe",
     "command_line": "sync-helper.exe --all"},
    *({"timestamp": (start + timedelta(seconds=1 + i)).isoformat(),
       "event_type": "file_modified", "hostname": "ws-021", "user": "CORP\\m.keller",
       "process": "sync-helper.exe", "file_path": f"C:\\Shares\\Finance\\report-{i:03}.xlsx"}
      for i in range(120)),
])
ndjson(OUT / "mixed_intrusion.ndjson", build("multi-stage-intrusion", 600))
bad = [json.dumps(sources["dns"][0]), "{not json", json.dumps({"query": "no-time.example"}),
       json.dumps(["a", "list"]), json.dumps(sources["dns"][0])]
(OUT / "dns_with_errors.ndjson").write_text("\n".join(bad) + "\n")
print(sorted(p.name for p in OUT.iterdir()))
