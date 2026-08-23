"""Rule-based detection engine: turns normalized LogEvents into Alerts.

Each detect_* function implements exactly one detection rule and returns
a list of Alert objects. run_detections() runs all rules and merges the
results. Keeping each rule as a plain function (rather than a class
hierarchy) keeps the logic easy to read and test in isolation.
"""

from __future__ import annotations

from collections import defaultdict, deque

from src.models import Alert, LogEvent, Severity

# Known MITRE ATT&CK techniques used by this tool. IDs/names are not invented.
MITRE_BRUTE_FORCE = ("T1110", "Brute Force")
MITRE_PASSWORD_SPRAYING = ("T1110.003", "Password Spraying")


def detect_brute_force(events: list[LogEvent], config: dict) -> list[Alert]:
    """Flag an IP with >= threshold failed logins within a time window."""
    threshold = config["brute_force_threshold"]
    window_seconds = config["brute_force_window_seconds"]

    alerts: list[Alert] = []
    failed_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.status == "failed":
            failed_by_ip[event.source_ip].append(event)

    for source_ip, ip_events in failed_by_ip.items():
        ip_events.sort(key=lambda e: e.timestamp)
        window: deque[LogEvent] = deque()

        for event in ip_events:
            window.append(event)
            while (event.timestamp - window[0].timestamp).total_seconds() > window_seconds:
                window.popleft()

            if len(window) >= threshold:
                usernames = sorted({e.username for e in window})
                duration = int((window[-1].timestamp - window[0].timestamp).total_seconds())
                alerts.append(
                    Alert(
                        alert_name="Possible Brute Force Attack",
                        severity=Severity.HIGH,
                        timestamp=event.timestamp,
                        source_ip=source_ip,
                        username=usernames[0] if len(usernames) == 1 else "multiple",
                        event_count=len(window),
                        description=(
                            f"{len(window)} failed login attempts from {source_ip} "
                            f"within {window_seconds} seconds"
                        ),
                        evidence=[
                            f"{len(window)} failed {window[0].service} authentication attempts",
                            f"Same source IP: {source_ip}",
                            f"Activity occurred within {duration} seconds",
                        ],
                        mitre_id=MITRE_BRUTE_FORCE[0],
                        mitre_name=MITRE_BRUTE_FORCE[1],
                    )
                )
                window.clear()  # avoid re-alerting on overlapping sub-windows

    return alerts


def detect_password_spraying(events: list[LogEvent], config: dict) -> list[Alert]:
    """Flag an IP that fails logins against >= threshold distinct usernames."""
    threshold = config["password_spray_threshold"]
    window_seconds = config["password_spray_window_seconds"]

    alerts: list[Alert] = []
    failed_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.status == "failed":
            failed_by_ip[event.source_ip].append(event)

    for source_ip, ip_events in failed_by_ip.items():
        ip_events.sort(key=lambda e: e.timestamp)
        window: deque[LogEvent] = deque()

        for event in ip_events:
            window.append(event)
            while (event.timestamp - window[0].timestamp).total_seconds() > window_seconds:
                window.popleft()

            usernames = sorted({e.username for e in window})
            if len(usernames) >= threshold:
                alerts.append(
                    Alert(
                        alert_name="Possible Password Spraying Attack",
                        severity=Severity.HIGH,
                        timestamp=event.timestamp,
                        source_ip=source_ip,
                        username="multiple",
                        event_count=len(window),
                        description=(
                            f"{len(usernames)} distinct usernames targeted from {source_ip} "
                            f"within {window_seconds} seconds"
                        ),
                        evidence=[
                            f"Attempted usernames: {', '.join(usernames)}",
                            f"Same source IP: {source_ip}",
                            f"Activity occurred within {window_seconds} seconds",
                        ],
                        mitre_id=MITRE_PASSWORD_SPRAYING[0],
                        mitre_name=MITRE_PASSWORD_SPRAYING[1],
                    )
                )
                window.clear()

    return alerts


def detect_successful_after_failures(events: list[LogEvent], config: dict) -> list[Alert]:
    """Flag a successful login preceded by >= threshold failures from the same IP."""
    threshold = config["successful_after_failures_threshold"]
    window_seconds = config["successful_after_failures_window_seconds"]

    alerts: list[Alert] = []
    events_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        events_by_ip[event.source_ip].append(event)

    for source_ip, ip_events in events_by_ip.items():
        ip_events.sort(key=lambda e: e.timestamp)
        recent_failures: deque[LogEvent] = deque()

        for event in ip_events:
            while recent_failures:
                age_seconds = (event.timestamp - recent_failures[0].timestamp).total_seconds()
                if age_seconds <= window_seconds:
                    break
                recent_failures.popleft()

            if event.status == "failed":
                recent_failures.append(event)
                continue

            # event.status == "success"
            if len(recent_failures) >= threshold:
                alerts.append(
                    Alert(
                        alert_name="Successful Login After Repeated Failures",
                        severity=Severity.CRITICAL,
                        timestamp=event.timestamp,
                        source_ip=source_ip,
                        username=event.username,
                        event_count=len(recent_failures) + 1,
                        description=(
                            f"Successful login for '{event.username}' from {source_ip} "
                            f"followed {len(recent_failures)} failed attempts"
                        ),
                        evidence=[
                            f"{len(recent_failures)} failed attempts preceded the successful login",
                            f"Same source IP: {source_ip}",
                            f"Successful authentication as '{event.username}'",
                        ],
                        mitre_id=MITRE_BRUTE_FORCE[0],
                        mitre_name=MITRE_BRUTE_FORCE[1],
                    )
                )
            recent_failures.clear()

    return alerts


def detect_privileged_targeting(events: list[LogEvent], config: dict) -> list[Alert]:
    """Flag repeated authentication attempts against privileged account names."""
    privileged_accounts = {name.lower() for name in config["privileged_accounts"]}
    threshold = config["privileged_target_threshold"]

    alerts: list[Alert] = []
    grouped: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.username.lower() in privileged_accounts:
            grouped[(event.source_ip, event.username)].append(event)

    for (source_ip, username), target_events in grouped.items():
        if len(target_events) < threshold:
            continue
        target_events.sort(key=lambda e: e.timestamp)
        alerts.append(
            Alert(
                alert_name="Privileged Account Targeted",
                severity=Severity.MEDIUM,
                timestamp=target_events[-1].timestamp,
                source_ip=source_ip,
                username=username,
                event_count=len(target_events),
                description=(
                    f"{len(target_events)} authentication attempts against privileged "
                    f"account '{username}' from {source_ip}"
                ),
                evidence=[
                    f"Target account: {username}",
                    f"{len(target_events)} attempts from {source_ip}",
                ],
                mitre_id=None,
                mitre_name=None,
            )
        )

    return alerts


def _is_unusual_hour(hour: int, start_hour: int, end_hour: int) -> bool:
    """Return True if `hour` falls within [start_hour, end_hour), handling wraparound."""
    if start_hour <= end_hour:
        return start_hour <= hour < end_hour
    return hour >= start_hour or hour < end_hour


def detect_unusual_login_time(events: list[LogEvent], config: dict) -> list[Alert]:
    """Flag successful logins occurring during configured off-hours.

    This is a low-confidence, informational signal only -- an unusual
    login time is not, by itself, evidence of malicious activity.
    """
    start_hour = config["unusual_login_start_hour"]
    end_hour = config["unusual_login_end_hour"]

    alerts: list[Alert] = []
    for event in events:
        if event.status != "success":
            continue
        if not _is_unusual_hour(event.timestamp.hour, start_hour, end_hour):
            continue

        alerts.append(
            Alert(
                alert_name="Unusual Login Time",
                severity=Severity.LOW,
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                username=event.username,
                event_count=1,
                description=(
                    f"Successful login for '{event.username}' occurred at "
                    f"{event.timestamp.strftime('%H:%M')}, outside normal hours"
                ),
                evidence=[
                    f"Login time: {event.timestamp.strftime('%Y-%m-%d %H:%M:%S')}",
                    f"Outside configured normal hours window ({start_hour:02d}:00-{end_hour:02d}:00)",
                    "Not automatically classified as malicious; review context",
                ],
                mitre_id=None,
                mitre_name=None,
            )
        )

    return alerts


def run_detections(events: list[LogEvent], config: dict) -> list[Alert]:
    """Run all detection rules and return alerts sorted by severity, then time."""
    alerts: list[Alert] = []
    alerts.extend(detect_brute_force(events, config))
    alerts.extend(detect_password_spraying(events, config))
    alerts.extend(detect_successful_after_failures(events, config))
    alerts.extend(detect_privileged_targeting(events, config))
    alerts.extend(detect_unusual_login_time(events, config))

    alerts.sort(key=lambda a: (-a.severity.rank, a.timestamp))
    return alerts
