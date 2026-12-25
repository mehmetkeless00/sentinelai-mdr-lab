"""Try the configured local model on real alerts and incidents of the lab database.

Nothing is stored: the transaction is rolled back. Usage (from backend/):
    SENTINEL_LLM_PROVIDER=ollama .venv/bin/python ../scripts/llm_trial.py [subjects]
"""

import json
import sys

from sqlalchemy import select

from app.analysis import llm, service
from app.db import get_sessionmaker
from app.models import Alert, Incident

limit = int(sys.argv[1]) if len(sys.argv) > 1 else 4
provider = llm.get_provider()
if provider is None or not provider.available():
    sys.exit("The model is not available.")
with get_sessionmaker()() as db:
    subjects = [("incident", i) for i in db.scalars(select(Incident.id).order_by(Incident.id))]
    subjects += [("alert", a) for a in db.scalars(select(Alert.id).order_by(Alert.id))]
    # Alternate between both kinds so that a small sample has both.
    incidents = [s for s in subjects if s[0] == "incident"]
    alerts = [s for s in subjects if s[0] == "alert"]
    order = [s for pair in zip(alerts, incidents, strict=False) for s in pair] + alerts[
        len(incidents):]
    accepted = 0
    for kind, number in order[:limit]:
        row = service.analyse(db, kind, number, True, "trial")[-1]
        accepted += row.validation["accepted"]
        print(json.dumps({"subject": f"{kind} {number}", "seconds": round(row.duration_ms / 1000),
                          **row.validation, "summary": row.output.get("summary", "")[:400],
                          "facts": row.output.get("observed_facts", [])[:4]}), flush=True)
    print(f"{accepted} of {min(limit, len(order))} accepted by {provider.name}/{provider.model}")
    db.rollback()
