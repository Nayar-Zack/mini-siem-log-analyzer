"""Tests for src/detector.py."""

from datetime import datetime

from src.config import DEFAULT_CONFIG
from src.detector import (
    detect_brute_force,
    detect_password_spraying,
    detect_privileged_targeting,
    detect_successful_after_failures,
    detect_unusual_login_time,
    run_detections,
)
from src.models import LogEvent

CONFIG = dict(DEFAULT_CONFIG)


def make_event(time_str, ip, username, status, service="sshd"):
    timestamp = datetime.strptime(time_str, "%Y-%m-%d %H:%M:%S")
    event_type = "login_success" if status == "success" else "login_failure"
    return LogEvent(
        timestamp=timestamp,
        source_ip=ip,
        username=username,
        event_type=event_type,
        service=service,
        status=status,
        raw=f"<synthetic event: {username}@{ip} {status}>",
    )


def test_brute_force_detected_above_threshold():
    events = [
        make_event(f"2026-08-22 10:00:{i:02d}", "10.0.0.5", "admin", "failed")
        for i in range(5)
    ]

    alerts = detect_brute_force(events, CONFIG)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.alert_name == "Possible Brute Force Attack"
    assert alert.severity.value == "HIGH"
    assert alert.source_ip == "10.0.0.5"
    assert alert.mitre_id == "T1110"
    assert alert.event_count == 5


def test_brute_force_not_triggered_below_threshold():
    events = [
        make_event(f"2026-08-22 10:00:{i:02d}", "10.0.0.5", "admin", "failed")
        for i in range(4)
    ]

    assert detect_brute_force(events, CONFIG) == []


def test_password_spraying_detected():
    usernames = ["admin", "root", "jdoe", "alice"]
    events = [
        make_event(f"2026-08-22 11:00:{i:02d}", "10.0.0.9", user, "failed")
        for i, user in enumerate(usernames)
    ]

    alerts = detect_password_spraying(events, CONFIG)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.alert_name == "Possible Password Spraying Attack"
    assert alert.severity.value == "HIGH"
    assert alert.mitre_id == "T1110.003"
    assert alert.event_count == 4


def test_password_spraying_not_triggered_for_single_username():
    events = [
        make_event(f"2026-08-22 11:00:{i:02d}", "10.0.0.9", "admin", "failed")
        for i in range(4)
    ]

    assert detect_password_spraying(events, CONFIG) == []


def test_successful_login_after_failures_detected():
    events = [
        make_event("2026-08-22 12:00:00", "10.0.0.20", "jdoe", "failed"),
        make_event("2026-08-22 12:00:10", "10.0.0.20", "jdoe", "failed"),
        make_event("2026-08-22 12:00:20", "10.0.0.20", "jdoe", "failed"),
        make_event("2026-08-22 12:00:30", "10.0.0.20", "jdoe", "success"),
    ]

    alerts = detect_successful_after_failures(events, CONFIG)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.alert_name == "Successful Login After Repeated Failures"
    assert alert.severity.value == "CRITICAL"
    assert alert.mitre_id == "T1110"
    assert alert.username == "jdoe"


def test_isolated_success_without_failures_not_flagged():
    events = [make_event("2026-08-22 12:00:00", "10.0.0.20", "jdoe", "success")]

    assert detect_successful_after_failures(events, CONFIG) == []


def test_privileged_account_targeting_detected():
    events = [
        make_event(f"2026-08-22 13:00:{i:02d}", "10.0.0.30", "admin", "failed")
        for i in range(3)
    ]

    alerts = detect_privileged_targeting(events, CONFIG)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.alert_name == "Privileged Account Targeted"
    assert alert.severity.value == "MEDIUM"
    assert alert.mitre_id is None
    assert alert.username == "admin"


def test_privileged_account_targeting_ignores_non_privileged_users():
    events = [
        make_event(f"2026-08-22 13:00:{i:02d}", "10.0.0.30", "jdoe", "failed")
        for i in range(5)
    ]

    assert detect_privileged_targeting(events, CONFIG) == []


def test_unusual_login_time_detected():
    events = [make_event("2026-08-22 02:30:00", "10.0.0.40", "jdoe", "success")]

    alerts = detect_unusual_login_time(events, CONFIG)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.alert_name == "Unusual Login Time"
    assert alert.severity.value == "LOW"
    assert alert.mitre_id is None


def test_normal_business_hours_login_not_flagged():
    events = [make_event("2026-08-22 14:30:00", "10.0.0.40", "jdoe", "success")]

    assert detect_unusual_login_time(events, CONFIG) == []


def test_normal_activity_produces_no_alerts():
    events = [
        make_event("2026-08-22 09:00:00", "10.0.0.50", "jdoe", "success"),
        make_event("2026-08-22 09:05:00", "10.0.0.51", "alice", "failed"),
        make_event("2026-08-22 09:05:30", "10.0.0.51", "alice", "success"),
        make_event("2026-08-22 13:00:00", "10.0.0.52", "bob", "success"),
    ]

    assert run_detections(events, CONFIG) == []
