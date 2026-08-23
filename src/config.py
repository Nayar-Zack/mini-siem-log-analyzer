"""Loads and validates detection configuration from config.json."""

from __future__ import annotations

import json
from pathlib import Path

DEFAULT_CONFIG: dict = {
    "brute_force_threshold": 5,
    "brute_force_window_seconds": 120,
    "password_spray_threshold": 4,
    "password_spray_window_seconds": 120,
    "successful_after_failures_threshold": 3,
    "successful_after_failures_window_seconds": 300,
    "privileged_accounts": ["root", "admin", "administrator"],
    "privileged_target_threshold": 3,
    "unusual_login_start_hour": 0,
    "unusual_login_end_hour": 5,
}

# key -> validator; returns True if the value is acceptable
_VALIDATORS = {
    "brute_force_threshold": lambda v: isinstance(v, int) and v > 0,
    "brute_force_window_seconds": lambda v: isinstance(v, int) and v > 0,
    "password_spray_threshold": lambda v: isinstance(v, int) and v > 0,
    "password_spray_window_seconds": lambda v: isinstance(v, int) and v > 0,
    "successful_after_failures_threshold": lambda v: isinstance(v, int) and v > 0,
    "successful_after_failures_window_seconds": lambda v: isinstance(v, int) and v > 0,
    "privileged_accounts": lambda v: isinstance(v, list) and all(isinstance(a, str) for a in v),
    "privileged_target_threshold": lambda v: isinstance(v, int) and v > 0,
    "unusual_login_start_hour": lambda v: isinstance(v, int) and 0 <= v <= 23,
    "unusual_login_end_hour": lambda v: isinstance(v, int) and 0 <= v <= 23,
}


def load_config(config_path: str | Path = "config.json") -> dict:
    """Load detection configuration from a JSON file.

    Falls back to DEFAULT_CONFIG (per-key) when the file is missing,
    unreadable, or contains invalid values, printing a warning for
    each fallback so the user knows a value was ignored.
    """
    path = Path(config_path)
    config = dict(DEFAULT_CONFIG)

    if not path.is_file():
        print(f"[config] '{config_path}' not found, using default configuration.")
        return config

    try:
        with path.open("r", encoding="utf-8") as config_file:
            user_config = json.load(config_file)
    except json.JSONDecodeError as error:
        print(f"[config] '{config_path}' is not valid JSON ({error}); using default configuration.")
        return config

    for key, validator in _VALIDATORS.items():
        if key not in user_config:
            continue
        value = user_config[key]
        if validator(value):
            config[key] = value
        else:
            print(f"[config] Ignoring invalid value for '{key}': {value!r} (using default {config[key]!r})")

    return config
