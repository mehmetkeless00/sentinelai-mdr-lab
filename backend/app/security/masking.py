"""Mask secrets in text before it is stored in logs or shown to a language model."""

import re
from collections.abc import MutableMapping
from typing import Any

_PATTERNS = [
    re.compile(r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)(\s*[=:]\s*)([^\s&;\"']+)"),
    re.compile(r"(?i)\b(authorization:\s*(?:bearer|basic))(\s+)(\S+)"),
]


def mask_secrets(text: str) -> str:
    for pattern in _PATTERNS:
        text = pattern.sub(r"\1\2[MASKED]", text)
    return text


def mask_processor(
    _logger: Any, _name: str, event: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    """structlog processor: mask string values in every log line."""
    for key, value in event.items():
        if key.lower() in {"password", "token", "cookie", "authorization"}:
            event[key] = "[MASKED]"
        elif isinstance(value, str):
            event[key] = mask_secrets(value)
    return event
