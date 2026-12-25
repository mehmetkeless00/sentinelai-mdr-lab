"""Create .env from .env.example with random secrets. An existing .env is never changed."""

import re
import secrets
from pathlib import Path

root = Path(__file__).resolve().parents[1]
target = root / ".env"
if target.exists():
    print(".env already exists, nothing changed")
else:
    text = re.sub(r"^((?:SENTINEL_DEMO_\w+|POSTGRES)_?PASSWORD)=$",
                  lambda m: f"{m[1]}={secrets.token_urlsafe(15)}",
                  (root / ".env.example").read_text(), flags=re.M)
    target.touch(mode=0o600)
    target.write_text(text)
    print("Created .env. The demo passwords are inside it.")
