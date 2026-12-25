"""FastAPI application: routing, error shape, request logging and security headers."""

import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from sqlalchemy.exc import DataError, DBAPIError
from starlette.exceptions import HTTPException

from app.api import alerts, analysis, auth, events, incidents, intel, mitre, operations, rules
from app.config import get_settings
from app.errors import AppError, error_body
from app.jobs.worker import Worker
from app.logging import configure_logging
from app.metrics import HTTP_SECONDS
from app.schemas.common import ErrorResponse
from app.security.sessions import COOKIE_NAME

log = structlog.get_logger("api")
PREFIX = "/api/v1"
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}
BODY_MARGIN = 64 * 1024  # multipart overhead
HEADERS = {
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
}
API_CSP = "default-src 'none'; frame-ancestors 'none'"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.worker = None
    if get_settings().worker_enabled:
        app.state.worker = Worker()
        app.state.worker.start()
    yield
    if app.state.worker:
        app.state.worker.stop()
        app.state.worker.join(timeout=10)


def create_app() -> FastAPI:
    configure_logging()
    settings = get_settings()
    docs = settings.env != "production"
    app = FastAPI(
        title="SentinelAI MDR Lab API", version="0.1.0", lifespan=lifespan,
        description="Educational detection and response laboratory. Synthetic data only; "
                    "response actions are simulated.",
        docs_url=f"{PREFIX}/docs" if docs else None, redoc_url=None,
        openapi_url=f"{PREFIX}/openapi.json" if docs else None,
        responses={k: {"model": ErrorResponse} for k in (401, 403, 404, 409, 422, 429)},
    )

    @app.middleware("http")
    async def guard(request: Request,
                    call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        request_id = uuid.uuid4().hex[:16]
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id=request_id)
        started = time.perf_counter()
        response = _reject(request)
        if response is None:
            try:
                response = await call_next(request)
            except Exception:
                log.exception("unhandled_error", path=request.url.path)
                response = JSONResponse(error_body(
                    "internal_error", "Something went wrong. The error was logged.",
                    {"request_id": request_id}), 500)
        seconds = time.perf_counter() - started
        route = getattr(request.scope.get("route"), "path", "unmatched")
        HTTP_SECONDS.labels(request.method, route, str(response.status_code)).observe(seconds)
        if not route.startswith(f"{PREFIX}/health"):
            log.info("request", method=request.method, route=route,
                     status=response.status_code, ms=round(seconds * 1000, 1))
        for name, value in HEADERS.items():
            response.headers.setdefault(name, value)
        if not request.url.path.endswith("/docs"):
            response.headers.setdefault("Content-Security-Policy", API_CSP)
        response.headers["X-Request-ID"] = request_id
        return response

    def _reject(request: Request) -> Response | None:
        """Checks that must happen before the body is read."""
        if request.method not in UNSAFE:
            return None
        # CSRF: browsers always send Origin on these methods. SameSite=Strict is the second
        # layer. Requests without our cookie carry no ambient authority.
        origin = request.headers.get("origin")
        login = request.url.path == f"{PREFIX}/auth/login"
        if (COOKIE_NAME in request.cookies or login) and (
            origin not in settings.allowed_origins
        ):
            return JSONResponse(error_body("forbidden", "Request origin is not allowed"), 403)
        length = request.headers.get("content-length")
        if length is None or not length.isdigit():
            if request.headers.get("transfer-encoding"):
                return JSONResponse(error_body("length_required",
                                               "Send a Content-Length header"), 411)
        elif int(length) > settings.max_upload_bytes + BODY_MARGIN:
            return JSONResponse(error_body("payload_too_large", "The request is too large"), 413)
        return None

    @app.exception_handler(AppError)
    async def app_error(_: Request, exc: AppError) -> JSONResponse:
        headers = {"Retry-After": "60"} if exc.status == 429 else None
        return JSONResponse(error_body(exc.code, exc.message, exc.details), exc.status, headers)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Input values are left out: they may contain secrets such as a password.
        details = [{"field": ".".join(map(str, e["loc"][1:])) or str(e["loc"][0]),
                    "message": e["msg"].removeprefix("Value error, ")} for e in exc.errors()]
        return JSONResponse(error_body("invalid_input", "The request is not valid", details), 422)

    @app.exception_handler(HTTPException)
    async def http_error(_: Request, exc: HTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return JSONResponse(error_body(code, str(exc.detail)), exc.status_code)

    @app.exception_handler(DBAPIError)
    async def database_error(_: Request, exc: DBAPIError) -> JSONResponse:
        # A value the database cannot represent, such as an ID beyond its range or a NUL.
        if isinstance(exc, DataError):
            return JSONResponse(error_body("invalid_input", "A value cannot be processed"), 422)
        log.error("database_error", error=str(exc.orig)[:500])
        return JSONResponse(error_body("database_unavailable",
                                       "The database could not complete the request"), 503)

    for module in (auth, events, alerts, incidents, rules, mitre, intel, analysis, operations):
        app.include_router(module.router, prefix=PREFIX)
    app.include_router(operations.internal)
    return app


app = create_app()
