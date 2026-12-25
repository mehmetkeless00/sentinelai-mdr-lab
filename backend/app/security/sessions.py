"""Server-side sessions. The cookie holds a random token; the database holds its hash."""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import User, UserSession

COOKIE_NAME = "sentinel_session"


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: Session, user: User) -> tuple[str, datetime]:
    now = datetime.now(UTC)
    db.execute(delete(UserSession).where(UserSession.expires_at < now))
    token = secrets.token_urlsafe(32)
    expires = now + timedelta(hours=get_settings().session_hours)
    db.add(UserSession(token_hash=_digest(token), user_id=user.id, expires_at=expires))
    return token, expires


def user_for_token(db: Session, token: str | None) -> User | None:
    if not token:
        return None
    row = db.get(UserSession, _digest(token))
    if row is None or row.expires_at < datetime.now(UTC) or not row.user.is_active:
        return None
    return row.user


def revoke(db: Session, token: str | None) -> None:
    if token:
        db.execute(delete(UserSession).where(UserSession.token_hash == _digest(token)))
