"""Tests run against real PostgreSQL. Each pytest-xdist worker gets its own database."""

import os
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import psycopg
import pytest

WORKER = os.environ.get("PYTEST_XDIST_WORKER", "main")
ADMIN_DSN = os.environ.get("SENTINEL_TEST_ADMIN_DSN",
                           "postgresql://sentinel@127.0.0.1:5544/postgres")
DATABASE = f"sentinel_pytest_{WORKER}"
PASSWORD = "correct-horse-battery"
ORIGIN = "http://localhost:3000"

os.environ.update({
    "SENTINEL_ENV": "test", "SENTINEL_WORKER_ENABLED": "false",
    "SENTINEL_COOKIE_SECURE": "false", "SENTINEL_LOG_LEVEL": "ERROR",
    "SENTINEL_INGEST_TOKEN": "test-ingest-token-000000000",
    "SENTINEL_DATABASE_URL": ADMIN_DSN.rsplit("/", 1)[0].replace(
        "postgresql://", "postgresql+psycopg://") + f"/{DATABASE}",
})

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.config import REPO_ROOT  # noqa: E402
from app.db import get_engine, get_sessionmaker, session_scope  # noqa: E402
from app.detection.engine import Event  # noqa: E402
from app.detection.loader import sync_attack, sync_rules  # noqa: E402
from app.knowledge.store import sync_knowledge  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Base, User  # noqa: E402
from app.security.passwords import hash_password  # noqa: E402
from app.security.ratelimit import limiter  # noqa: E402

KEEP = {"mitre_techniques", "kb_documents", "kb_chunks", "users"}
NOW = datetime(2026, 12, 16, 9, 0, tzinfo=UTC)  # a Wednesday, 12:00 in Istanbul


@pytest.fixture(scope="session", autouse=True)
def database() -> Iterator[None]:
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{DATABASE}" WITH (FORCE)')
        conn.execute(f'CREATE DATABASE "{DATABASE}"')
    command.upgrade(Config(str(REPO_ROOT / "backend/alembic.ini")), "head")
    with session_scope() as db:
        sync_attack(db)
        sync_rules(db)
        sync_knowledge(db)
        digest = hash_password(PASSWORD)
        db.add_all(User(username=r, display_name=r.title(), role=r, password_hash=digest,
                        is_active=True) for r in ("viewer", "analyst", "admin"))
    yield
    get_engine().dispose()
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{DATABASE}" WITH (FORCE)')


@pytest.fixture(autouse=True)
def clean(database: None) -> Iterator[None]:
    yield
    limiter.reset()
    names = [t.name for t in Base.metadata.sorted_tables if t.name not in KEEP]
    with session_scope() as db:
        db.execute(text(f"TRUNCATE {', '.join(names)} RESTART IDENTITY CASCADE"))
        db.execute(text("DELETE FROM users WHERE username NOT IN ('viewer','analyst','admin')"))
        sync_rules(db)


@pytest.fixture
def db() -> Iterator[Session]:
    with get_sessionmaker()() as session:
        yield session
        session.rollback()


@pytest.fixture
def client_for() -> Iterator[Callable[[str], TestClient]]:
    opened: list[TestClient] = []

    def make(role: str | None = None) -> TestClient:
        client = TestClient(create_app(), base_url="http://localhost:3000",
                            headers={"origin": ORIGIN}, raise_server_exceptions=False)
        opened.append(client)
        if role:
            answer = client.post("/api/v1/auth/login",
                                 json={"username": role, "password": PASSWORD})
            assert answer.status_code == 200, answer.text
        return client

    yield make  # type: ignore[misc]
    for client in opened:
        client.close()


@pytest.fixture
def analyst(client_for) -> TestClient:  # type: ignore[no-untyped-def]
    return client_for("analyst")


class EventFactory:
    """Builds engine events with increasing IDs."""

    def __init__(self) -> None:
        self.next_id = 1

    def __call__(self, seconds: float = 0, **fields: object) -> Event:
        from app.detection.schema import COLUMN_FIELDS
        columns = {k: v for k, v in fields.items() if k in COLUMN_FIELDS}
        columns["attributes"] = {k: v for k, v in fields.items() if k not in COLUMN_FIELDS}
        event = Event(self.next_id, NOW + timedelta(seconds=seconds), columns)
        self.next_id += 1
        return event


@pytest.fixture
def ev() -> EventFactory:
    return EventFactory()
