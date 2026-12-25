"""Derived fields computed once at ingestion, so detection rules stay simple comparisons
and never need user-supplied regular expressions."""

import math
import re
from collections import Counter
from datetime import datetime
from functools import lru_cache
from urllib.parse import unquote_plus
from zoneinfo import ZoneInfo

from app.config import get_settings
from app.ingestion.event import NormalizedEvent
from app.ingestion.netinfo import is_internal, synthetic_country

# PowerShell accepts any unambiguous prefix: -e, -enc, -EncodedCommand ...
_ENCODED = re.compile(r"(?i)\s[-/]e(?:c|n|nc|nco|ncod|ncode|ncoded\w*)?\s+[a-z0-9+/=]{16,}")
_HIDDEN = re.compile(r"(?i)[-/]w(?:in|indow|indowstyle)?\s+(?:hidden|1)\b")
_DOWNLOAD = re.compile(
    r"(?i)downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer|net\.webclient"
)
_WRITABLE = re.compile(r"(?i)\\(?:temp|appdata|public|programdata|downloads)\\|/tmp/|/dev/shm/")
_WEB_ATTACKS = {
    "sql_injection": re.compile(r"(?i)'\s*(?:or|and)\s|union\s+(?:all\s+)?select\b"),
    "path_traversal": re.compile(r"\.\.[/\\]"),
    "xss": re.compile(r"(?i)<script|\bonerror\s*="),
}
_PRIVILEGED_GROUPS = {"domain admins", "enterprise admins", "administrators", "schema admins",
                      "account operators", "backup operators"}


def entropy(value: str) -> float:
    if not value:
        return 0.0
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in Counter(value).values())


def decode_url(url: str) -> str:
    """Undo percent encoding before matching. Twice, because %2527 hides a quote behind a
    second layer; more rounds would only cost time."""
    return unquote_plus(unquote_plus(url))


def registered_domain(domain: str) -> str:
    """Last two labels. A real product needs the Public Suffix List (example.co.uk)."""
    return ".".join(domain.split(".")[-2:])


@lru_cache
def _zone(name: str) -> ZoneInfo:
    return ZoneInfo(name)


def is_off_hours(moment: datetime) -> bool:
    s = get_settings()
    local = moment.astimezone(_zone(s.business_timezone))
    return local.weekday() >= 5 or not (
        s.business_start_hour <= local.hour < s.business_end_hour
    )


def enrich(event: NormalizedEvent) -> NormalizedEvent:
    extra: dict = {"off_hours": is_off_hours(event.timestamp)}
    if event.source_ip:
        extra["src_external"] = not is_internal(event.source_ip)
        if country := synthetic_country(event.source_ip):
            extra["src_country"] = country
    if event.destination_ip:
        extra["dst_external"] = not is_internal(event.destination_ip)
        if country := synthetic_country(event.destination_ip):
            extra["dst_country"] = country
    if event.username and event.username.endswith("$"):
        extra["machine_account"] = True
    if command := event.command_line:
        extra["cmd_encoded"] = bool(_ENCODED.search(command))
        extra["cmd_hidden"] = bool(_HIDDEN.search(command))
        extra["cmd_download"] = bool(_DOWNLOAD.search(command))
        extra["cmd_user_writable_path"] = bool(_WRITABLE.search(command))
    if event.event_action == "dns_query" and event.domain:
        base = registered_domain(event.domain)
        sub = event.domain[: -len(base)].rstrip(".")
        longest = max(sub.split("."), key=len) if sub else ""
        extra |= {"registered_domain": base, "dns_label_length": len(longest),
                  "dns_entropy": round(entropy(longest), 2)}
    if event.event_action == "http_request" and event.url:
        path = decode_url(event.url)
        hit = next((name for name, rx in _WEB_ATTACKS.items() if rx.search(path)), None)
        if hit:
            extra["web_attack_pattern"] = hit
    if group := event.attributes.get("group_name"):
        extra["privileged_group"] = group.lower() in _PRIVILEGED_GROUPS
    attributes = {k: v for k, v in {**event.attributes, **extra}.items() if v is not None}
    return event.model_copy(update={"attributes": attributes})
