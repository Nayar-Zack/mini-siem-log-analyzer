"""Data structures shared across the parser, detector, and reporter."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class Severity(str, Enum):
    """Alert severity levels, ordered from least to most urgent."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        """Numeric rank used to sort alerts by urgency (higher = more urgent)."""
        order = {
            Severity.LOW: 0,
            Severity.MEDIUM: 1,
            Severity.HIGH: 2,
            Severity.CRITICAL: 3,
        }
        return order[self]


@dataclass
class LogEvent:
    """A single normalized authentication event parsed from a log line."""

    timestamp: datetime
    source_ip: str
    username: str
    event_type: str  # "login_success" or "login_failure"
    service: str
    status: str  # "success" or "failed"
    raw: str


@dataclass
class Alert:
    """A security alert produced by a detection rule."""

    alert_name: str
    severity: Severity
    timestamp: datetime
    source_ip: str
    username: str
    event_count: int
    description: str
    evidence: list[str] = field(default_factory=list)
    mitre_id: str | None = None
    mitre_name: str | None = None
