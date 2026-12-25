"""Turn an uploaded payload into raw records. A bad line yields an error, never an abort."""

import csv
import io
import json
import math
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from app.errors import InvalidInput

FORMATS = ("json", "ndjson", "csv", "text")
MAX_RECORD_CHARS = 64 * 1024
MAX_DEPTH = 12


@dataclass(frozen=True)
class RawRecord:
    line: int
    data: dict[str, Any] | None = None
    error: str | None = None


def clean(value: Any, depth: int = 0) -> Any:
    """Make a value storable in PostgreSQL: no NUL characters, lone surrogates or NaN."""
    if depth > MAX_DEPTH:
        raise ValueError(f"nested deeper than {MAX_DEPTH} levels")
    if isinstance(value, str):
        return value.replace("\x00", "").encode("utf-8", "replace").decode()
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("NaN and Infinity are not valid numbers")
    if isinstance(value, dict):
        return {clean(str(k)): clean(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v, depth + 1) for v in value]
    return value


def _record(line: int, value: Any) -> RawRecord:
    if not isinstance(value, dict):
        return RawRecord(line, error="record is not a JSON object")
    try:
        return RawRecord(line, clean(value))
    except ValueError as exc:
        return RawRecord(line, error=str(exc))


def _json(text: str) -> Iterator[RawRecord]:
    try:
        value = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise InvalidInput(f"The file is not valid JSON: {str(exc)[:200]}") from exc
    if isinstance(value, dict):
        value = value.get("events", [value])
    if not isinstance(value, list):
        raise InvalidInput("JSON input must be an array, an object or {\"events\": [...]}")
    for i, item in enumerate(value, 1):
        yield _record(i, item)


def _ndjson(text: str) -> Iterator[RawRecord]:
    for i, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        if len(line) > MAX_RECORD_CHARS:
            yield RawRecord(i, error=f"record is larger than {MAX_RECORD_CHARS} characters")
            continue
        try:
            yield _record(i, json.loads(line))
        except (ValueError, RecursionError) as exc:
            yield RawRecord(i, error=f"invalid JSON: {str(exc)[:160]}")


def _csv(text: str) -> Iterator[RawRecord]:
    """A dotted header such as EventData.IpAddress becomes a nested object."""
    reader = csv.DictReader(io.StringIO(text, newline=""))
    if not reader.fieldnames:
        raise InvalidInput("The CSV file has no header row")
    try:
        for row in reader:
            if None in row or None in row.values():
                yield RawRecord(reader.line_num, error="column count differs from the header")
                continue
            out: dict[str, Any] = {}
            for key, value in row.items():
                head, _, tail = key.strip().partition(".")
                if tail:
                    nested = out.setdefault(head, {})
                    if isinstance(nested, dict):
                        nested[tail] = value
                else:
                    out[head] = value
            yield _record(reader.line_num, out)
    except csv.Error as exc:
        yield RawRecord(reader.line_num, error=f"invalid CSV: {exc}")


_SYSLOG = re.compile(r"^(?P<ts>\S+) (?P<host>\S+) (?P<program>[\w./-]+)(?:\[\d+\])?: (?P<msg>.*)$")
_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "[^"]*" "(?P<agent>[^"]*)")?'
)


def _text(text: str, source_type: str) -> Iterator[RawRecord]:
    """Native log lines: RFC 3339 syslog for linux_auth, combined format for web_access."""
    if source_type not in {"linux_auth", "web_access"}:
        raise InvalidInput("Plain text is supported for linux_auth and web_access only")
    for i, line in enumerate(text.split("\n"), 1):
        line = line.rstrip("\r")
        if not line.strip():
            continue
        if len(line) > MAX_RECORD_CHARS:
            yield RawRecord(i, error=f"line is longer than {MAX_RECORD_CHARS} characters")
        elif source_type == "linux_auth":
            if m := _SYSLOG.match(line):
                yield _record(i, {"timestamp": m["ts"], "host": m["host"],
                                  "program": m["program"], "message": m["msg"]})
            else:
                yield RawRecord(i, error="line is not RFC 3339 syslog")
        elif m := _COMBINED.match(line):
            try:
                ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").isoformat()
            except ValueError:
                yield RawRecord(i, error="invalid access log timestamp")
                continue
            yield _record(i, {"timestamp": ts, "client_ip": m["ip"], "user": m["user"],
                              "method": m["method"], "path": m["path"], "status": m["status"],
                              "user_agent": m["agent"] or ""})
        else:
            yield RawRecord(i, error="line is not combined access log format")


def read_payload(data: bytes, input_format: str, source_type: str) -> Iterator[RawRecord]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InvalidInput("The file must be UTF-8 text") from exc
    if input_format == "json":
        return _json(text)
    if input_format == "ndjson":
        return _ndjson(text)
    if input_format == "csv":
        return _csv(text)
    if input_format == "text":
        return _text(text, source_type)
    raise InvalidInput(f"Unknown format: {input_format}. Use one of {', '.join(FORMATS)}")


def records_from_list(items: list[Any]) -> Iterator[RawRecord]:
    return (_record(i, item) for i, item in enumerate(items, 1))
