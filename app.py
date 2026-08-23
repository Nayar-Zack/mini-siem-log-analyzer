#!/usr/bin/env python3
"""Flask dashboard for browsing Mini SIEM alerts.

Runs the same detection engine as main.py live against a selectable log
source and renders alerts as a filterable/sortable HTML table, instead of
only writing CSV/JSON files.

Usage:
    pip install -r requirements.txt
    python app.py
    # then open http://127.0.0.1:5000
"""

from __future__ import annotations

import os

from flask import Flask, render_template, request

from src.config import load_config
from src.detector import run_detections
from src.honeypot_parser import parse_cowrie_json_file, parse_honeypot_auth_file
from src.models import Alert, Severity
from src.parser import parse_log_file

app = Flask(__name__)

# source key -> (default log file path, parser function). Parser functions
# all share the (file_path) -> (events, skipped_count) contract.
LOG_SOURCES = {
    "auth": ("data/sample_auth.log", parse_log_file),
    "honeypot-json": ("data/sample_honeypot_cowrie.jsonl", parse_cowrie_json_file),
    "honeypot-auth": ("data/sample_honeypot_auth.log", parse_honeypot_auth_file),
}

SEVERITIES = [severity.value for severity in Severity]  # LOW, MEDIUM, HIGH, CRITICAL


def _load_alerts(source_key: str) -> tuple[list[Alert], str, str, str | None]:
    """Parse the selected log source and run detections against it.

    Returns (alerts, source_key, file_path, error_message). Never raises:
    an unknown source falls back to "auth", and a missing log file yields
    an empty alert list plus an error message for the template to display.
    """
    if source_key not in LOG_SOURCES:
        source_key = "auth"
    default_path, parse_fn = LOG_SOURCES[source_key]
    file_path = os.environ.get("SIEM_LOG_FILE", default_path)

    config = load_config("config.json")
    try:
        events, _skipped = parse_fn(file_path)
    except FileNotFoundError:
        return [], source_key, file_path, f"Log file not found: {file_path}"

    alerts = run_detections(events, config)
    return alerts, source_key, file_path, None


@app.route("/")
def index():
    """Render the alerts table, filtered/sorted via query params.

    Query params:
        source: one of "auth", "honeypot-json", "honeypot-auth" (default "auth")
        severity: minimum severity to show, e.g. "HIGH" (default: show all)
        sort: "severity" (default, matches run_detections order) or "timestamp"
    """
    source_key = request.args.get("source", "auth")
    min_severity = request.args.get("severity", "")
    sort_key = request.args.get("sort", "severity")

    alerts, source_key, file_path, error = _load_alerts(source_key)

    if min_severity in SEVERITIES:
        min_rank = Severity(min_severity).rank
        alerts = [alert for alert in alerts if alert.severity.rank >= min_rank]

    if sort_key == "timestamp":
        alerts = sorted(alerts, key=lambda alert: alert.timestamp, reverse=True)

    return render_template(
        "index.html",
        alerts=alerts,
        sources=LOG_SOURCES.keys(),
        selected_source=source_key,
        selected_severity=min_severity,
        selected_sort=sort_key,
        severities=SEVERITIES,
        file_path=file_path,
        error=error,
    )


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(debug=debug_mode)
