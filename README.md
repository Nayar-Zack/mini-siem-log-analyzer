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
- Event normalization into a consistent structured format
- Brute-force attack detection
- Password spraying detection
- Successful-login-after-repeated-failures detection
- Privileged account targeting detection
- Unusual login time detection
- Severity classification (LOW / MEDIUM / HIGH / CRITICAL)
- MITRE ATT&CK technique mapping
- Terminal, CSV, and JSON reporting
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
| Detector | `src/detector.py` | Five independent rule functions that turn events into `Alert` objects |
| Reporter | `src/reporter.py` | Terminal output, CSV export, JSON export, run summary |
| CLI | `main.py` | Orchestrates the pipeline end to end |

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

## Sample Data

`data/sample_auth.log` and `data/sample_normal.log` are **synthetic, hand-crafted
log files** used only to demonstrate and test the analyzer. No real hosts, IP
addresses, credentials, or systems are represented. `sample_auth.log` contains one
example of every detection scenario plus a couple of malformed lines (to exercise
error handling); `sample_normal.log` contains only routine activity and should
produce zero alerts.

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

## Testing

```bash
pytest
```

Tests cover:
- successful and failed login parsing
- malformed log lines (skipped, not crashed)
- each of the five detection rules
- normal activity producing zero alerts

## Skills Demonstrated

- Python (dataclasses, enums, regex, argparse, pathlib)
- SIEM/SOC monitoring concepts
- Log parsing and event normalization
- Detection engineering (rule-based detection logic)
- Incident triage and severity classification
- MITRE ATT&CK framework mapping
- Authentication security (brute force, password spraying, credential attacks)
- Structured security reporting (CSV/JSON)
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
├── README.md
├── requirements.txt
├── config.json
├── .gitignore
├── data/
│   ├── sample_auth.log
│   └── sample_normal.log
├── src/
│   ├── models.py
│   ├── config.py
│   ├── parser.py
│   ├── detector.py
│   └── reporter.py
├── tests/
│   ├── test_parser.py
│   └── test_detector.py
└── output/
```
