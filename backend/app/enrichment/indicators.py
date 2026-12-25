"""Local indicator database: validation, normalisation and demo data."""

import re
from urllib.parse import urlsplit

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.enrichment.matching import match_events
from app.errors import InvalidInput
from app.ingestion.netinfo import parse_ip
from app.models import ThreatIndicator

_DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_HASH = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")


def normalise(kind: str, value: str) -> str:
    """Accept defanged input (hxxp, [.]) and return the stored form. Never fetches it."""
    value = value.strip().replace("[.]", ".").replace("(.)", ".")
    if kind == "url":
        value = re.sub(r"^hxxp", "http", value, flags=re.I)
        try:
            parts = urlsplit(value)
        except ValueError as exc:
            raise InvalidInput("Not a valid URL") from exc
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            raise InvalidInput("Not a valid http or https URL")
        return value
    value = value.lower().rstrip(".")
    if kind == "ip":
        ip = parse_ip(value)
        if ip is None:
            raise InvalidInput("Not a valid IP address")
        return str(ip)
    if kind == "domain" and not _DOMAIN.match(value):
        raise InvalidInput("Not a valid domain name")
    if kind == "hash" and not _HASH.match(value):
        raise InvalidInput("Not an MD5, SHA-1 or SHA-256 hash")
    return value


DEMO = [
    ("ip", "203.0.113.77", "malicious", 85, "Fictional storage used for stolen data",
     ["exfiltration"]),
    ("ip", "203.0.113.45", "suspicious", 60, "Fictional phishing host", ["phishing"]),
    ("domain", "login.micros0ft-support.example", "malicious", 90,
     "Fictional lookalike sign-in page", ["phishing", "credential-theft"]),
    ("domain", "sync-relay.example", "suspicious", 55, "Fictional DNS relay", ["dns-tunnel"]),
    ("hash", "a" * 64, "malicious", 70, "Placeholder hash, not a real file", ["example"]),
    ("url", "https://login.micros0ft-support.example/verify", "malicious", 90,
     "Fictional credential form", ["phishing"]),
    ("ip", "192.0.2.70", "benign", 90, "Fictional corporate web gateway", ["allow-list"]),
]


def seed_demo_indicators(db: Session) -> None:
    db.execute(insert(ThreatIndicator).values([
        {"indicator_type": k, "value": v, "reputation": r, "confidence": c, "description": d,
         "tags": t, "source": "SentinelAI demo set (fictional)"} for k, v, r, c, d, t in DEMO
    ]).on_conflict_do_nothing())
    db.flush()
    match_events(db)
