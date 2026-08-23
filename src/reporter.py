"""Formats and exports detection results: terminal, CSV, JSON, and summary."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from src.models import Alert, LogEvent

SEPARATOR = "=" * 60

CSV_JSON_FIELDS = [
    "timestamp",
    "severity",
    "alert_type",
    "source_ip",
    "username",
    "event_count",
    "mitre_id",
    "mitre_name",
    "description",
]


def _alert_to_row(alert: Alert) -> dict:
    """Flatten an Alert into the shared CSV/JSON field set."""
    return {
        "timestamp": alert.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "severity": alert.severity.value,
        "alert_type": alert.alert_name,
        "source_ip": alert.source_ip,
        "username": alert.username,
        "event_count": alert.event_count,
        "mitre_id": alert.mitre_id or "",
        "mitre_name": alert.mitre_name or "",
        "description": alert.description,
    }


def print_terminal_report(alerts: list[Alert]) -> None:
    """Print a human-readable SOC-style alert report to the terminal."""
    if not alerts:
        print("No security alerts were generated.")
        return

    for alert in alerts:
        print(SEPARATOR)
        print(f"[{alert.severity.value}] {alert.alert_name}")
        print()
        print("Timestamp:")
        print(alert.timestamp.strftime("%Y-%m-%d %H:%M:%S"))
        print()
        print("Source IP:")
        print(alert.source_ip)
        print()
        print("Target User:")
        print(alert.username)
        print()
        print("Event Count:")
        print(alert.event_count)
        print()
        if alert.mitre_id:
            print("MITRE ATT&CK:")
            print(f"{alert.mitre_id} - {alert.mitre_name}")
            print()
        print("Evidence:")
        for item in alert.evidence:
            print(f"- {item}")
        print()
    print(SEPARATOR)


def write_csv_report(alerts: list[Alert], output_path: str | Path) -> None:
    """Write alerts to a CSV file, creating the parent directory if needed."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=CSV_JSON_FIELDS)
        writer.writeheader()
        for alert in alerts:
            writer.writerow(_alert_to_row(alert))


def write_json_report(alerts: list[Alert], output_path: str | Path) -> None:
    """Write alerts to a JSON file, creating the parent directory if needed."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    rows = [_alert_to_row(alert) for alert in alerts]
    with path.open("w", encoding="utf-8") as json_file:
        json.dump(rows, json_file, indent=2)


def print_summary(
    log_file_path: str,
    events: list[LogEvent],
    malformed_skipped: int,
    alerts: list[Alert],
) -> None:
    """Print the end-of-run Analysis Summary block."""
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for alert in alerts:
        severity_counts[alert.severity.value] += 1

    unique_ips = {event.source_ip for event in events}
    unique_usernames = {event.username for event in events}

    print()
    print("Analysis Summary")
    print("-" * 16)
    print()
    print(f"Logs processed: {log_file_path}")
    print(f"Events parsed: {len(events)}")
    print(f"Malformed entries skipped: {malformed_skipped}")
    print()
    print(f"Alerts generated: {len(alerts)}")
    print()
    print(f"CRITICAL: {severity_counts['CRITICAL']}")
    print(f"HIGH: {severity_counts['HIGH']}")
    print(f"MEDIUM: {severity_counts['MEDIUM']}")
    print(f"LOW: {severity_counts['LOW']}")
    print()
    print(f"Unique source IPs: {len(unique_ips)}")
    print(f"Unique usernames: {len(unique_usernames)}")
