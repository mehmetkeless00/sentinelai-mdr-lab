"""Interface for optional threat intelligence providers.

Only the local database is implemented. An external provider would send indicators to a third
party, so adding one needs an explicit setting, an API key and a review of what is shared.
"""

from dataclasses import dataclass
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ThreatIndicator


@dataclass(frozen=True)
class Verdict:
    provider: str
    reputation: str
    confidence: int
    source: str


class IntelProvider(Protocol):
    name: str

    def lookup(self, indicator_type: str, value: str) -> Verdict | None: ...


class LocalProvider:
    name = "local"

    def __init__(self, db: Session) -> None:
        self.db = db

    def lookup(self, indicator_type: str, value: str) -> Verdict | None:
        row = self.db.scalar(select(ThreatIndicator).where(
            ThreatIndicator.indicator_type == indicator_type, ThreatIndicator.value == value))
        return Verdict(self.name, row.reputation, row.confidence, row.source) if row else None
