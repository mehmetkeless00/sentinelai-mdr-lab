"""Authentication and authorisation dependencies. The server decides; the UI only hides."""

import hmac
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import Depends, Query, Request
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.errors import Forbidden, InvalidInput, Unauthenticated
from app.models import ROLES, User
from app.schemas.common import UtcDatetime
from app.security.sessions import COOKIE_NAME, user_for_token

# Function scope: commit happens before the response is sent, so a client never sees a
# success that was not stored, and the next request always finds the data.
Db = Annotated[Session, Depends(get_db, scope="function")]


def current_user(request: Request, db: Db) -> User:
    user = user_for_token(db, request.cookies.get(COOKIE_NAME))
    if user is None:
        raise Unauthenticated("Sign in to continue")
    return user


def require(role: str) -> Callable[..., User]:
    """Roles are ordered: viewer < analyst < admin."""
    def dependency(user: Annotated[User, Depends(current_user)]) -> User:
        if ROLES.index(user.role) < ROLES.index(role):
            raise Forbidden(f"This action needs the {role} role")
        return user
    return dependency


Viewer = Annotated[User, Depends(require("viewer"))]
Analyst = Annotated[User, Depends(require("analyst"))]
Admin = Annotated[User, Depends(require("admin"))]


def ingest_actor(request: Request, db: Db) -> str:
    """Log shippers use a bearer token that can do nothing except send events."""
    header = request.headers.get("authorization", "")
    expected = get_settings().ingest_token
    if header.lower().startswith("bearer "):
        if expected and hmac.compare_digest(header[7:].strip().encode(), expected.encode()):
            return "ingest-token"
        raise Unauthenticated("The ingestion token is not valid")
    return require("analyst")(current_user(request, db)).username


class Period:
    def __init__(self, start: Annotated[UtcDatetime | None, Query()] = None,
                 end: Annotated[UtcDatetime | None, Query()] = None) -> None:
        self.end = end or datetime.now(UTC)
        self.start = start or self.end - timedelta(hours=24)
        if self.start >= self.end:
            raise InvalidInput("start must be before end")
        if self.end - self.start > timedelta(days=366):
            raise InvalidInput("The period may cover at most 366 days")


class Paging:
    def __init__(self, page: Annotated[int, Query(ge=1, le=10_000)] = 1,
                 page_size: Annotated[int, Query(ge=1, le=100)] = 25) -> None:
        self.page, self.page_size = page, page_size

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size
