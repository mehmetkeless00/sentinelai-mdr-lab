"""Administration commands: python -m app.cli <command>."""

import argparse
import sys
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import session_scope
from app.detection.loader import load_rule_files, sync_attack, sync_rules
from app.enrichment.indicators import seed_demo_indicators
from app.jobs.worker import drain
from app.knowledge.store import embed_missing, sync_knowledge
from app.models import Asset, SecurityEvent, User
from app.security.passwords import hash_password
from app.simulation.service import start_run
from app.simulation.telemetry import SERVERS, WEB, WORKSTATIONS

DEMO_USERS = [("admin", "Demo Administrator", "admin"), ("analyst", "Demo Analyst", "analyst"),
              ("viewer", "Demo Viewer", "viewer")]
CRITICAL = {"srv-dc01": "critical", "srv-hr01": "high", "srv-sql01": "high",
            "srv-file01": "high", "srv-file02": "high"}


def bootstrap() -> None:
    """Reference data every environment needs. Safe to run at each start."""
    with session_scope() as db:
        print("ATT&CK techniques:", sync_attack(db))
        print("Rules:", sync_rules(db))
        print("Knowledge base:", sync_knowledge(db))


def demo_users(db: Session) -> None:
    settings = get_settings()
    if settings.env not in {"demo", "test"}:
        sys.exit("Demo users exist only when SENTINEL_ENV=demo.")
    for username, name, role in DEMO_USERS:
        password = getattr(settings, f"demo_{username}_password")
        if not password or len(password) < 12:
            sys.exit(f"Set SENTINEL_DEMO_{username.upper()}_PASSWORD (12 characters or more).")
        user = db.scalar(select(User).where(User.username == username))
        if user is None:
            user = User(username=username, display_name=name, role=role, is_active=True)
            db.add(user)
        user.password_hash = hash_password(password)


def demo_assets(db: Session) -> None:
    for host in [*WORKSTATIONS, *SERVERS, WEB]:
        if db.scalar(select(Asset.id).where(Asset.hostname == host)) is None:
            db.add(Asset(hostname=host, criticality=CRITICAL.get(
                host, "medium" if host.startswith("srv") else "low"), owner="Fictional Corp",
                asset_type="server" if host.startswith("srv") else "workstation"))


def seed() -> None:
    """Demo users, assets, indicators and three days of scenarios (only into an empty lab)."""
    with session_scope() as db:
        demo_users(db)
        demo_assets(db)
        seed_demo_indicators(db)
        filled = db.scalar(select(func.count()).select_from(SecurityEvent)) or 0
    if filled:
        print(f"Users, assets and indicators updated. Scenarios skipped: {filled} events exist.")
        return
    now = datetime.now(UTC)
    plan = [("normal-activity", 101, 70), ("brute-force", 102, 62), ("normal-activity", 103, 48),
            ("false-positive", 104, 40), ("suspicious-endpoint", 105, 28),
            ("phishing-link", 106, 20), ("normal-activity", 107, 10),
            ("privileged-access", 108, 7), ("normal-activity", 109, 2)]
    for scenario, number, hours in plan:
        with session_scope() as db:
            run = start_run(db, scenario, number, "seed", now - timedelta(hours=hours))
            print(f"{scenario}: {run.event_count} events")
    print("Processed batches:", drain())


def create_admin(username: str) -> None:
    import getpass
    password = getpass.getpass("Password (12 characters or more): ")
    if len(password) < 12:
        sys.exit("The password is too short.")
    with session_scope() as db:
        if db.scalar(select(User.id).where(User.username == username)):
            sys.exit("This username exists.")
        db.add(User(username=username, display_name=username, role="admin", is_active=True,
                    password_hash=hash_password(password)))
    print("Administrator created.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="sentinel")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("bootstrap", "seed", "check-rules", "embed", "drain"):
        sub.add_parser(name)
    sub.add_parser("create-admin").add_argument("username")
    args = parser.parse_args()
    if args.command == "bootstrap":
        bootstrap()
    elif args.command == "seed":
        seed()
    elif args.command == "check-rules":
        try:
            print(f"{len(load_rule_files())} rules are valid")
        except ValueError as exc:
            sys.exit(f"Invalid rule: {exc}")
    elif args.command == "embed":
        with session_scope() as db:
            print("Embedded chunks:", embed_missing(db))
    elif args.command == "drain":
        print("Processed batches:", drain())
    elif args.command == "create-admin":
        create_admin(args.username)


if __name__ == "__main__":
    main()
