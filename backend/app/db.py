"""Engine and session handling. Sync SQLAlchemy: FastAPI runs sync routes in a thread pool,
and the worker is a plain thread, so one simple model covers both."""

from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings


@lru_cache
def get_engine() -> Engine:
    return create_engine(
        get_settings().database_url,
        pool_size=8,
        max_overflow=4,
        pool_pre_ping=True,
        connect_args={"options": "-c timezone=utc"},
    )


@lru_cache
def get_sessionmaker() -> sessionmaker[Session]:
    return sessionmaker(get_engine(), expire_on_commit=False)


@contextmanager
def session_scope() -> Iterator[Session]:
    """One transaction: commit on success, roll back on any error."""
    with get_sessionmaker()() as session, session.begin():
        yield session


def get_db() -> Iterator[Session]:
    """FastAPI dependency. Routes commit explicitly through the service layer's caller:
    the transaction commits when the route returns normally and rolls back otherwise."""
    with get_sessionmaker()() as session:
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
