"""Parses honeypot-sourced authentication logs into normalized LogEvent objects.

Supports two formats, each with its own file extension convention:

    - Cowrie-style JSON lines (one JSON object per line), e.g.:
          {"eventid": "cowrie.login.failed", "timestamp": "2026-08-22T02:14:03.000Z",
           "src_ip": "203.0.113.9", "username": "root", "password": "123456",
           "session": "abcd1234", "sensor": "honeypot01"}

    - Plain syslog-style honeypot auth log, using the same sshd auth.log
      grammar as src/parser.py (see that module for the exact format).

Honeypot events are normalized into the same LogEvent dataclass used for
regular auth logs, so every rule in src/detector.py applies to honeypot
data without any changes.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from src.models import LogEvent
from src.parser import ACCEPTED_PATTERN, FAILED_PATTERN, LINE_PATTERN, TIMESTAMP_FORMAT

# Cowrie eventid -> (event_type, status). Cowrie has used both
# "cowrie.login.success" and "cowrie.login.succeeded" for the same event
# across versions, so both are accepted.
_COWRIE_EVENT_MAP = {
    "cowrie.login.failed": ("login_failure", "failed"),
    "cowrie.login.success": ("login_success", "success"),
    "cowrie.login.succeeded": ("login_success", "success"),
}


def parse_cowrie_json_line(line: str) -> LogEvent | None:
    """Parse a single Cowrie JSON log line into a LogEvent.

    Returns None for blank lines, invalid JSON, missing required fields,
    or events that aren't a recognized login attempt (never raises).
    Fields not needed by the detection engine (password, session, sensor)
    are intentionally not carried onto LogEvent.
    """
    stripped = line.strip()
    if not stripped:
        return None

    try:
        record = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(record, dict):
        return None

    eventid = record.get("eventid")
    if eventid not in _COWRIE_EVENT_MAP:
        return None
    event_type, status = _COWRIE_EVENT_MAP[eventid]

    timestamp_str = record.get("timestamp")
    source_ip = record.get("src_ip")
    username = record.get("username")
    if not timestamp_str or not source_ip or not username:
        return None

    try:
        timestamp = datetime.fromisoformat(str(timestamp_str).replace("Z", "+00:00"))
    except ValueError:
        return None

    return LogEvent(
        timestamp=timestamp,
        source_ip=str(source_ip),
        username=str(username),
        event_type=event_type,
        service="cowrie",
        status=status,
        raw=stripped,
    )


def parse_cowrie_json_file(file_path: str | Path) -> tuple[list[LogEvent], int]:
    """Parse a Cowrie JSON-lines file into a list of LogEvents.

    Returns a tuple of (events, skipped_count). Lines that don't parse as a
    recognized login event are counted as skipped rather than raising.

    Raises FileNotFoundError if the file doesn't exist.
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    events: list[LogEvent] = []
    skipped = 0

    with path.open("r", encoding="utf-8", errors="replace") as log_file:
        for raw_line in log_file:
            if not raw_line.strip():
                continue
            event = parse_cowrie_json_line(raw_line)
            if event is None:
                skipped += 1
            else:
                events.append(event)

    return events, skipped


def parse_honeypot_auth_line(line: str) -> LogEvent | None:
    """Parse a plain-syslog honeypot auth log line.

    Reuses the sshd auth.log grammar from src/parser.py so any standard
    auth.log-formatted line works; the only difference from
    parse_log_line() is that the resulting LogEvent is tagged as coming
    from a honeypot sensor.
    """
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    line_match = LINE_PATTERN.match(line)
    if not line_match:
        return None

    try:
        timestamp = datetime.strptime(line_match.group("timestamp"), TIMESTAMP_FORMAT)
    except ValueError:
        return None

    message = line_match.group("message")

    failed_match = FAILED_PATTERN.match(message)
    if failed_match:
        return LogEvent(
            timestamp=timestamp,
            source_ip=failed_match.group("source_ip"),
            username=failed_match.group("username"),
            event_type="login_failure",
            service="honeypot",
            status="failed",
            raw=line,
        )

    accepted_match = ACCEPTED_PATTERN.match(message)
    if accepted_match:
        return LogEvent(
            timestamp=timestamp,
            source_ip=accepted_match.group("source_ip"),
            username=accepted_match.group("username"),
            event_type="login_success",
            service="honeypot",
            status="success",
            raw=line,
        )

    return None


def parse_honeypot_auth_file(file_path: str | Path) -> tuple[list[LogEvent], int]:
    """Parse a plain-syslog honeypot auth log file into a list of LogEvents.

    Returns a tuple of (events, skipped_count).

    Raises FileNotFoundError if the file doesn't exist.
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    events: list[LogEvent] = []
    skipped = 0

    with path.open("r", encoding="utf-8", errors="replace") as log_file:
        for raw_line in log_file:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            event = parse_honeypot_auth_line(raw_line)
            if event is None:
                skipped += 1
            else:
                events.append(event)

    return events, skipped
