"""Tests for src/parser.py."""

from datetime import datetime

import pytest

from src.parser import parse_log_file, parse_log_line


def test_parses_successful_login():
    line = "2026-08-22 09:15:00 web-srv01 sshd[1001]: Accepted password for jdoe from 192.168.1.10 port 51422 ssh2"
    event = parse_log_line(line)

    assert event is not None
    assert event.timestamp == datetime(2026, 8, 22, 9, 15, 0)
    assert event.source_ip == "192.168.1.10"
    assert event.username == "jdoe"
    assert event.event_type == "login_success"
    assert event.status == "success"
    assert event.service == "sshd"


def test_parses_failed_login():
    line = "2026-08-22 09:16:00 web-srv01 sshd[1002]: Failed password for admin from 192.168.1.55 port 51423 ssh2"
    event = parse_log_line(line)

    assert event is not None
    assert event.username == "admin"
    assert event.source_ip == "192.168.1.55"
    assert event.event_type == "login_failure"
    assert event.status == "failed"


def test_parses_failed_login_for_invalid_user():
    line = "2026-08-22 09:17:00 web-srv01 sshd[1003]: Failed password for invalid user test1 from 192.168.1.55 port 51424 ssh2"
    event = parse_log_line(line)

    assert event is not None
    assert event.username == "test1"
    assert event.event_type == "login_failure"


@pytest.mark.parametrize(
    "line",
    [
        "",
        "# this is a comment",
        "not a real log line at all",
        "2026-08-22 09:18:00 web-srv01 sshd[1004]: Connection closed by 192.168.1.55",
        "this line has no timestamp sshd[1]: Failed password for x from 1.2.3.4 port 1 ssh2",
    ],
)
def test_returns_none_for_unrecognized_lines(line):
    assert parse_log_line(line) is None


def test_parse_log_file_missing_file_raises():
    with pytest.raises(FileNotFoundError):
        parse_log_file("data/does_not_exist.log")


def test_parse_log_file_counts_skipped_malformed_lines(tmp_path):
    log_file = tmp_path / "mixed.log"
    log_file.write_text(
        "2026-08-22 09:15:00 web-srv01 sshd[1001]: Accepted password for jdoe from 192.168.1.10 port 51422 ssh2\n"
        "this is not a valid log line\n"
        "2026-08-22 09:16:00 web-srv01 sshd[1002]: Failed password for admin from 192.168.1.55 port 51423 ssh2\n"
        "\n"
        "# a comment line\n"
    )

    events, skipped = parse_log_file(log_file)

    assert len(events) == 2
    assert skipped == 1
