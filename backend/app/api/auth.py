from typing import Annotated, Literal

from fastapi import APIRouter, Request, Response
from pydantic import Field
from sqlalchemy import select

from app.api.deps import Admin, Db, Viewer
from app.config import get_settings
from app.errors import Conflict, InvalidInput, NotFound, Unauthenticated
from app.models import User, UserSession
from app.schemas.common import In, Line, Out
from app.security.passwords import hash_password, verify_password
from app.security.ratelimit import limiter
from app.security.sessions import COOKIE_NAME, create_session, revoke
from app.services import audit

router = APIRouter(tags=["auth"])
Password = Annotated[str, Field(min_length=12, max_length=200)]
Role = Literal["viewer", "analyst", "admin"]


class LoginIn(In):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=200)


class UserOut(Out):
    id: int
    username: str
    display_name: str
    role: str
    is_active: bool


class UserCreate(In):
    username: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{1,62}$")
    display_name: Line
    role: Role
    password: Password


class UserUpdate(In):
    role: Role | None = None
    is_active: bool | None = None
    password: Password | None = None


@router.post("/auth/login", response_model=UserOut)
def login(body: LoginIn, request: Request, response: Response, db: Db) -> User:
    settings = get_settings()
    name = body.username.strip().lower()
    client = request.client.host if request.client else "unknown"
    # Per account, because behind the UI proxy every request has the same client address.
    limiter.check(f"login:{name}", settings.login_rate_per_minute)
    limiter.check(f"login-ip:{client}", settings.login_rate_per_minute * 5)
    user = db.scalar(select(User).where(User.username == name)) if "\x00" not in name else None
    if not verify_password(user.password_hash if user else None, body.password) or (
        user is None or not user.is_active
    ):
        audit.record(db, "anonymous", "auth.login_failed", "user",
                     user.username if user else "unknown")
        db.commit()  # keep the audit row although the request fails
        raise Unauthenticated("The username or password is not correct")
    token, expires = create_session(db, user)
    audit.record(db, user.username, "auth.login", "user", user.username)
    response.set_cookie(COOKIE_NAME, token, expires=expires, httponly=True, samesite="strict",
                        secure=settings.cookie_secure, path="/")
    return user


@router.post("/auth/logout", status_code=204)
def logout(request: Request, response: Response, db: Db) -> None:
    revoke(db, request.cookies.get(COOKIE_NAME))
    response.delete_cookie(COOKIE_NAME, path="/")


@router.get("/auth/me", response_model=UserOut)
def me(user: Viewer) -> User:
    return user


@router.get("/users", response_model=list[UserOut])
def list_users(_: Viewer, db: Db) -> list[User]:
    return list(db.scalars(select(User).order_by(User.username)))


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(body: UserCreate, admin: Admin, db: Db) -> User:
    if db.scalar(select(User.id).where(User.username == body.username)):
        raise Conflict("This username is taken")
    user = User(username=body.username, display_name=body.display_name, role=body.role,
                password_hash=hash_password(body.password), is_active=True)
    db.add(user)
    db.flush()
    audit.record(db, admin.username, "user.created", "user", user.username, role=user.role)
    return user


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: int, body: UserUpdate, admin: Admin, db: Db) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise NotFound("The user does not exist")
    if user.id == admin.id and (body.is_active is False or body.role not in (None, "admin")):
        raise InvalidInput("You cannot remove your own administrator access")
    if body.role:
        user.role = body.role
    if body.is_active is not None:
        user.is_active = body.is_active
    if body.password:
        user.password_hash = hash_password(body.password)
    if body.password or body.is_active is False or body.role:
        for row in db.scalars(select(UserSession).where(UserSession.user_id == user.id)):
            if user.id != admin.id:
                db.delete(row)
    audit.record(db, admin.username, "user.updated", "user", user.username, role=user.role,
                 is_active=user.is_active, password_changed=bool(body.password))
    return user
