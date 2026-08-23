"""Tests for src/honeypot_parser.py."""

from datetime import datetime, timezone

import pytest

from src.config import DEFAULT_CONFIG
from src.detector import run_detections
from src.honeypot_parser import (
    parse_cowrie_json_file,
    parse_cowrie_json_line,
    parse_honeypot_auth_file,
    parse_honeypot_auth_line,
)


def test_parses_cowrie_failed_login():
    line = (
        '{"eventid": "cowrie.login.failed", "timestamp": "2026-08-22T10:00:05.000Z", '
        '"src_ip": "203.0.113.9", "username": "root", "password": "123456"}'
    )
    event = parse_cowrie_json_line(line)

    assert event is not None
    assert event.timestamp == datetime(2026, 8, 22, 10, 0, 5, tzinfo=timezone.utc)
    assert event.source_ip == "203.0.113.9"
    assert event.username == "root"
    assert event.event_type == "login_failure"
    assert event.status == "failed"
    assert event.service == "cowrie"


def test_parses_cowrie_success_login():
    line = (
        '{"eventid": "cowrie.login.success", "timestamp": "2026-08-22T11:01:10.000Z", '
        '"src_ip": "203.0.113.77", "username": "svc_backup", "password": "backup4"}'
    )
    event = parse_cowrie_json_line(line)

    assert event is not None
    assert event.event_type == "login_success"
    assert event.status == "success"


def test_cowrie_ignores_non_login_eventid():
    line = '{"eventid": "cowrie.session.connect", "timestamp": "2026-08-22T10:00:00.000Z", "src_ip": "203.0.113.9"}'
    assert parse_cowrie_json_line(line) is None


@pytest.mark.parametrize(
    "line",
    [
        "",
        "not valid json at all",
        '{"eventid": "cowrie.login.failed"}',  # missing required fields
        '{"eventid": "cowrie.login.failed", "timestamp": "not-a-timestamp", "src_ip": "1.2.3.4", "username": "root"}',
    ],
)
def test_cowrie_handles_malformed_lines(line):
    assert parse_cowrie_json_line(line) is None


def test_cowrie_file_parses_and_counts_skipped():
    events, skipped = parse_cowrie_json_file("data/sample_honeypot_cowrie.jsonl")

    assert len(events) > 0
    assert skipped > 0  # cowrie.session.connect / cowrie.command.input lines are skipped
    assert all(event.service == "cowrie" for event in events)


def test_cowrie_json_file_missing_file_raises():
    with pytest.raises(FileNotFoundError):
        parse_cowrie_json_file("data/does_not_exist.jsonl")


def test_parses_honeypot_auth_failed_line():
    line = "2026-08-22 13:00:00 honeypot-sensor01 sshd[30001]: Failed password for invalid user oracle from 45.33.32.156 port 44001 ssh2"
    event = parse_honeypot_auth_line(line)

    assert event is not None
    assert event.username == "oracle"
    assert event.source_ip == "45.33.32.156"
    assert event.event_type == "login_failure"
    assert event.service == "honeypot"


def test_parses_honeypot_auth_success_line():
    line = "2026-08-22 13:30:00 honeypot-sensor01 sshd[30301]: Accepted password for svc from 45.33.32.156 port 44300 ssh2"
    event = parse_honeypot_auth_line(line)

    assert event is not None
    assert event.event_type == "login_success"
    assert event.status == "success"


def test_honeypot_auth_file_raises_on_missing_file():
    with pytest.raises(FileNotFoundError):
        parse_honeypot_auth_file("data/does_not_exist.log")


def test_honeypot_auth_file_counts_skipped():
    events, skipped = parse_honeypot_auth_file("data/sample_honeypot_auth.log")

    assert len(events) > 0
    assert skipped > 0


def test_honeypot_cowrie_events_trigger_brute_force_detection():
    events, _skipped = parse_cowrie_json_file("data/sample_honeypot_cowrie.jsonl")
    alerts = run_detections(events, DEFAULT_CONFIG)

    assert any(alert.alert_name == "Possible Brute Force Attack" for alert in alerts)


def test_honeypot_auth_events_trigger_brute_force_detection():
    events, _skipped = parse_honeypot_auth_file("data/sample_honeypot_auth.log")
    alerts = run_detections(events, DEFAULT_CONFIG)

    assert any(alert.alert_name == "Possible Brute Force Attack" for alert in alerts)
