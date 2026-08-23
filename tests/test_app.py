"""Tests for app.py (Flask dashboard)."""

import pytest

from app import app as flask_app


@pytest.fixture
def client():
    flask_app.config.update(TESTING=True)
    with flask_app.test_client() as client:
        yield client


def test_index_returns_200(client):
    response = client.get("/")
    assert response.status_code == 200


def test_index_lists_alerts_for_default_source(client):
    response = client.get("/")
    assert b"Mini SIEM" in response.data
    assert b"Possible Brute Force Attack" in response.data


def test_index_honors_severity_filter(client):
    response = client.get("/?severity=CRITICAL")
    assert response.status_code == 200
    assert b"severity-low" not in response.data
    assert b"severity-medium" not in response.data


def test_index_switches_honeypot_json_source(client):
    response = client.get("/?source=honeypot-json")
    assert response.status_code == 200
    assert b"sample_honeypot_cowrie.jsonl" in response.data


def test_index_switches_honeypot_auth_source(client):
    response = client.get("/?source=honeypot-auth")
    assert response.status_code == 200
    assert b"sample_honeypot_auth.log" in response.data


def test_index_falls_back_to_auth_for_unknown_source(client):
    response = client.get("/?source=does-not-exist")
    assert response.status_code == 200
    assert b"sample_auth.log" in response.data


def test_index_handles_missing_log_file_gracefully(client, monkeypatch):
    monkeypatch.setenv("SIEM_LOG_FILE", "data/does_not_exist.log")
    response = client.get("/")
    assert response.status_code == 200
    assert b"Log file not found" in response.data
