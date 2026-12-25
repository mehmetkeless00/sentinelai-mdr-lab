"""Application settings, read from environment variables (see .env.example)."""

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=None, extra="ignore")

    env: Literal["demo", "test", "production"] = "production"
    database_url: str = "postgresql+psycopg://sentinel@127.0.0.1:5544/sentinel"
    rules_dir: Path = REPO_ROOT / "backend/rules"
    data_dir: Path = REPO_ROOT / "data"

    # Browser origins allowed to send state-changing requests. The UI proxies /api, so
    # this is the UI's own origin. Comma separated in the environment.
    allowed_origins: Annotated[list[str], NoDecode] = ["http://localhost:3000", "http://127.0.0.1:3000"]
    cookie_secure: bool = True
    session_hours: int = Field(default=8, ge=1, le=72)

    demo_admin_password: str | None = None
    demo_analyst_password: str | None = None
    demo_viewer_password: str | None = None

    # Optional token for log shippers (POST /events/ingest only).
    ingest_token: str | None = Field(default=None, min_length=24)

    max_upload_bytes: int = 10 * 1024 * 1024
    max_batch_events: int = 20_000
    login_rate_per_minute: int = 10
    ingest_rate_per_minute: int = 120

    worker_enabled: bool = True
    worker_poll_seconds: float = 0.5
    # Business hours of the monitored (fictional) organisation, used for off-hours checks.
    business_timezone: str = "Europe/Istanbul"
    business_start_hour: int = 7
    business_end_hour: int = 20

    correlation_window_minutes: int = 240
    correlation_threshold: int = 50

    llm_provider: Literal["none", "ollama"] = "none"
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.2:3b"
    ollama_embed_model: str = "nomic-embed-text"
    semantic_search: bool = False
    llm_timeout_seconds: float = 120.0

    log_level: str = "INFO"

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [v.strip().rstrip("/") for v in value.split(",") if v.strip()]
        return value

    @field_validator("ingest_token", "demo_admin_password", "demo_analyst_password",
                     "demo_viewer_password", mode="before")
    @classmethod
    def _empty_is_unset(cls, value: object) -> object:
        return None if value == "" else value

    @model_validator(mode="after")
    def _production_is_strict(self) -> "Settings":
        if self.env == "production":
            if any((self.demo_admin_password, self.demo_analyst_password,
                    self.demo_viewer_password)):
                raise ValueError("demo passwords must not be set when SENTINEL_ENV=production")
            if not self.cookie_secure:
                raise ValueError("SENTINEL_COOKIE_SECURE must be true in production")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
