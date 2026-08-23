# Mini SIEM / SOC Log Analyzer

A lightweight Python SIEM-style security monitoring tool that parses authentication
logs, detects suspicious activity using rule-based detection logic, classifies
severity, maps findings to MITRE ATT&CK techniques, and generates SOC-style alert
reports (terminal, CSV, JSON).

This project simulates a small slice of a real SOC detection engineering workflow:
ingest logs → normalize events → run detection rules → triage alerts by severity →
export structured reports for further analysis.

## Features

- Log parsing for Linux/SSH-style authentication logs
- Honeypot log ingestion (Cowrie JSON-lines and plain-syslog honeypot formats)
- Event normalization into a consistent structured format
- Brute-force attack detection
- Password spraying detection
- Successful-login-after-repeated-failures detection
- Privileged account targeting detection
- Unusual login time detection
- Severity classification (LOW / MEDIUM / HIGH / CRITICAL)
- MITRE ATT&CK technique mapping
- Terminal, CSV, and JSON reporting
- Flask web dashboard for browsing alerts in the browser
- Configurable detection thresholds (`config.json`)
- Simple CLI (`main.py`)
- Automated tests with pytest

## Architecture

```
Authentication Logs
        |
        v
    Log Parser
        |
        v
 Normalized Events
        |
        v
 Detection Engine
        |
        v
 Security Alerts
        |
        +----> Terminal
        |
        +----> CSV
        |
        +----> JSON
```

| Layer | File | Responsibility |
|---|---|---|
| Models | `src/models.py` | `LogEvent`, `Alert`, `Severity` — shared data structures |
| Config | `src/config.py` | Loads/validates detection thresholds from `config.json` |
| Parser | `src/parser.py` | Regex-based parsing of raw log lines into `LogEvent` objects |
| Honeypot Parser | `src/honeypot_parser.py` | Parses Cowrie JSON and plain-syslog honeypot logs into `LogEvent` objects |
| Detector | `src/detector.py` | Five independent rule functions that turn events into `Alert` objects |
| Reporter | `src/reporter.py` | Terminal output, CSV export, JSON export, run summary |
| CLI | `main.py` | Orchestrates the pipeline end to end |
| Dashboard | `app.py` | Flask web UI that runs the pipeline live and renders alerts in the browser |

## Installation

```bash
git clone https://github.com/<your-username>/mini-siem-log-analyzer.git
cd mini-siem-log-analyzer

python3 -m venv .venv
source .venv/bin/activate     # Windows: .venv\Scripts\activate

pip install -r requirements.txt
```

## Usage

```bash
# Analyze a log file, print alerts to the terminal
python main.py --file data/sample_auth.log

# Export alerts to CSV
python main.py --file data/sample_auth.log --format csv

# Export alerts to JSON
python main.py --file data/sample_auth.log --format json

# Print to terminal AND export CSV + JSON
python main.py --file data/sample_auth.log --format all

# Use a custom config or output directory
python main.py --file data/sample_auth.log --config config.json --output-dir output/

# Analyze a honeypot log instead of a standard auth log (see "Honeypot Log
# Ingestion" below)
python main.py --file data/sample_honeypot_cowrie.jsonl --source-type honeypot-json

# Help
python main.py --help
```

Reports are written to `output/alerts.csv` and `output/alerts.json`.

## Detection Rules

| Detection | Severity | MITRE ATT&CK |
|---|---|---|
| Brute Force | HIGH | T1110 – Brute Force |
| Password Spraying | HIGH | T1110.003 – Password Spraying |
| Successful Login After Repeated Failures | CRITICAL | T1110 – Brute Force |
| Privileged Account Targeting | MEDIUM | N/A |
| Unusual Login Time | LOW | N/A |

Thresholds (failed-attempt counts, time windows, off-hours range) are configurable
in `config.json` rather than hard-coded — see that file for defaults.

Unusual login time is treated as a **low-confidence, informational** signal only.
It is not automatically classified as malicious.

## Web Dashboard

A lightweight Flask dashboard renders alerts as a filterable/sortable HTML table,
as an alternative to reading CSV/JSON files.

```bash
pip install -r requirements.txt
python app.py
```

Then open **http://127.0.0.1:5000** in a browser.

The dashboard reuses the exact same pipeline as the CLI (`load_config` →
`parse_*` → `run_detections`), so results always reflect the current log file
and `config.json` — nothing is precomputed. Use the dropdowns, or query
params directly, to control what's shown:

```
http://127.0.0.1:5000/?source=honeypot-json&severity=HIGH&sort=timestamp
```

- `source` — `auth`, `honeypot-json`, or `honeypot-auth` (which log source to analyze)
- `severity` — minimum severity to display (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
- `sort` — `severity` (default) or `timestamp` (newest first)

The table shows timestamp, source IP, alert type, severity, and affected
account for each alert. `output/alerts.json` / `output/alerts.csv` (produced
via `python main.py --format json|csv`) remain available separately for
offline inspection or integration elsewhere.

![Mini SIEM dashboard showing a filtered, sorted alert table](docs/screenshots/04_dashboard.svg)

## Honeypot Log Ingestion

In addition to standard auth.log files, the analyzer can ingest logs from a
honeypot (e.g. [Cowrie](https://github.com/cowrie/cowrie)) as an additional
log source, feeding the same detection engine used for regular auth logs.
Two formats are supported:

| Format | `--source-type` | Sample file |
|---|---|---|
| Cowrie JSON-lines (one JSON object per line) | `honeypot-json` | `data/sample_honeypot_cowrie.jsonl` |
| Plain-syslog honeypot auth log (same grammar as `data/sample_auth.log`) | `honeypot-auth` | `data/sample_honeypot_auth.log` |

```bash
python main.py --file data/sample_honeypot_cowrie.jsonl --source-type honeypot-json
python main.py --file data/sample_honeypot_auth.log --source-type honeypot-auth
```

`src/honeypot_parser.py` normalizes both formats into the same `LogEvent`
structure produced by `src/parser.py` for standard auth logs — mapping, for
Cowrie, `eventid` (`cowrie.login.failed`/`cowrie.login.success`) to
`event_type`/`status`, `src_ip` to `source_ip`, `username`, and ISO 8601
`timestamp` to `timestamp`. Because `LogEvent` is the shared contract, **all
five detection rules apply identically to honeypot data** — no changes to
`src/detector.py` are needed. `data/sample_honeypot_cowrie.jsonl` is crafted
to trigger brute force, password spraying, successful-after-failures,
privileged targeting, and unusual-login-time alerts, so you can exercise
every rule against honeypot data immediately.

The Flask dashboard can also point at either honeypot source via its
`source` dropdown/query param — see **Web Dashboard** above.

## Sample Data

`data/sample_auth.log`, `data/sample_normal.log`, `data/sample_honeypot_cowrie.jsonl`,
and `data/sample_honeypot_auth.log` are all **synthetic, hand-crafted log files**
used only to demonstrate and test the analyzer. No real hosts, IP addresses,
credentials, or systems are represented. `sample_auth.log` contains one example
of every detection scenario plus a couple of malformed lines (to exercise error
handling); `sample_normal.log` contains only routine activity and should produce
zero alerts; the two honeypot sample files exercise the same detection rules via
`src/honeypot_parser.py` (see **Honeypot Log Ingestion** above).

## Example Output

```
============================================================
[CRITICAL] Successful Login After Repeated Failures

Timestamp:
2026-08-22 11:01:00

Source IP:
203.0.113.99

Target User:
mconnor

Event Count:
4

MITRE ATT&CK:
T1110 - Brute Force

Evidence:
- 3 failed attempts preceded the successful login
- Same source IP: 203.0.113.99
- Successful authentication as 'mconnor'

============================================================
[HIGH] Possible Brute Force Attack

Timestamp:
2026-08-22 10:01:00

Source IP:
203.0.113.50

Target User:
admin

Event Count:
5

MITRE ATT&CK:
T1110 - Brute Force

Evidence:
- 5 failed sshd authentication attempts
- Same source IP: 203.0.113.50
- Activity occurred within 60 seconds

============================================================

Analysis Summary
----------------

Logs processed: data/sample_auth.log
Events parsed: 18
Malformed entries skipped: 2

Alerts generated: 5

CRITICAL: 1
HIGH: 2
MEDIUM: 1
LOW: 1

Unique source IPs: 6
Unique usernames: 6
```

*(Full run produces 5 alerts total — brute force, password spraying, privileged
account targeting, successful-login-after-failures, and unusual login time. Run it
yourself with `python main.py --file data/sample_auth.log` to see all of them.)*

### Screenshots

> The images below are styled mockups built from this tool's real, unedited output text
> (not live screen captures). Swap them for actual terminal screenshots any time by
> replacing the files in `docs/screenshots/` — the commands to reproduce each one are
> given in its caption.

**1. CLI running**

`python main.py --file data/sample_auth.log`

![CLI running the analyzer and printing alerts](docs/screenshots/01_cli_run.svg)

**2. Security alert detail**

A single alert block from the same run, showing severity, evidence, and MITRE mapping.

![Close-up of a single password spraying alert](docs/screenshots/02_alert_detail.svg)

**3. JSON report output**

`python main.py --file data/sample_auth.log --format all`

![JSON report written to output/alerts.json](docs/screenshots/03_json_report.svg)

**4. Web dashboard**

`python app.py`, then open http://127.0.0.1:5000 — filtered to `honeypot-json`
source, `HIGH`+ severity, sorted newest first.

![Mini SIEM dashboard showing a filtered, sorted alert table](docs/screenshots/04_dashboard.svg)

## Testing

```bash
pytest
```

Tests cover:
- successful and failed login parsing
- malformed log lines (skipped, not crashed)
- each of the five detection rules
- normal activity producing zero alerts
- Cowrie JSON and plain-syslog honeypot log parsing (`tests/test_honeypot_parser.py`)
- honeypot events triggering the same detection rules as regular auth logs
- Flask dashboard routes: default view, severity filtering, source switching,
  and graceful handling of a missing log file (`tests/test_app.py`)

## Skills Demonstrated

- Python (dataclasses, enums, regex, argparse, pathlib)
- SIEM/SOC monitoring concepts
- Log parsing and event normalization
- Detection engineering (rule-based detection logic)
- Incident triage and severity classification
- MITRE ATT&CK framework mapping
- Authentication security (brute force, password spraying, credential attacks)
- Structured security reporting (CSV/JSON)
- Honeypot log ingestion (Cowrie JSON, syslog auth log)
- Web application development (Flask, Jinja2)
- Automated testing (pytest)

## Ethical Note

This is a **defensive** security project built for educational and portfolio
purposes. It only analyzes synthetic, locally-generated sample log files included
in this repository — it does not access, scan, or attack any real system, network,
or third-party service.

## Project Structure

```
mini-siem-log-analyzer/
├── main.py
├── app.py
├── README.md
├── requirements.txt
├── config.json
├── .gitignore
├── data/
│   ├── sample_auth.log
│   ├── sample_normal.log
│   ├── sample_honeypot_cowrie.jsonl
│   └── sample_honeypot_auth.log
├── src/
│   ├── models.py
│   ├── config.py
│   ├── parser.py
│   ├── honeypot_parser.py
│   ├── detector.py
│   └── reporter.py
├── templates/
│   └── index.html
├── static/
│   └── style.css
├── tests/
│   ├── test_parser.py
│   ├── test_detector.py
│   ├── test_honeypot_parser.py
│   └── test_app.py
├── docs/screenshots/
└── output/
```
