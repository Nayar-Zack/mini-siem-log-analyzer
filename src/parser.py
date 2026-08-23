"""Parses synthetic Linux authentication logs into normalized LogEvent objects.

Expected line format (modeled on /var/log/auth.log SSH entries):

    2026-08-22 14:32:11 web-srv01 sshd[1341]: Failed password for admin from 192.168.1.55 port 51422 ssh2
    2026-08-22 14:32:11 web-srv01 sshd[1341]: Failed password for invalid user test from 192.168.1.55 port 51422 ssh2
    2026-08-22 14:32:12 web-srv01 sshd[1341]: Accepted password for jdoe from 192.168.1.10 port 51422 ssh2
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from src.models import LogEvent

# Splits a line into timestamp, service name, and the free-text sshd message.
LINE_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+"  # hostname, not needed downstream
    r"(?P<service>\w+)\[\d+\]:\s+"
    r"(?P<message>.+)$"
)

# Matches a failed authentication attempt, with or without "invalid user".
FAILED_PATTERN = re.compile(
    r"^Failed password for (?:invalid user )?(?P<username>\S+) "
    r"from (?P<source_ip>\S+) port \d+"
)

# Matches a successful authentication attempt.
ACCEPTED_PATTERN = re.compile(
    r"^Accepted password for (?P<username>\S+) "
    r"from (?P<source_ip>\S+) port \d+"
)

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def parse_log_line(line: str) -> LogEvent | None:
    """Parse a single raw log line into a LogEvent.

    Returns None if the line is blank, a comment, or doesn't match a
    recognized authentication event (malformed / irrelevant line).
    """
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    line_match = LINE_PATTERN.match(line)
    if not line_match:
        return None

    timestamp_str = line_match.group("timestamp")
    service = line_match.group("service")
    message = line_match.group("message")

    try:
        timestamp = datetime.strptime(timestamp_str, TIMESTAMP_FORMAT)
    except ValueError:
        return None

    failed_match = FAILED_PATTERN.match(message)
    if failed_match:
        return LogEvent(
            timestamp=timestamp,
            source_ip=failed_match.group("source_ip"),
            username=failed_match.group("username"),
            event_type="login_failure",
            service=service,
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
            service=service,
            status="success",
            raw=line,
        )

    return None


def parse_log_file(file_path: str | Path) -> tuple[list[LogEvent], int]:
    """Parse a log file into a list of LogEvents.

    Returns a tuple of (events, skipped_count). Lines that don't match a
    known event pattern are counted as skipped rather than raising an
    error, so one malformed entry never crashes the whole run.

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

            event = parse_log_line(raw_line)
            if event is None:
                skipped += 1
            else:
                events.append(event)

    return events, skipped
