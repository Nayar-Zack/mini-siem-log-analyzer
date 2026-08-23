#!/usr/bin/env python3
"""Mini SIEM / SOC Log Analyzer - CLI entry point.

Parses an authentication log, runs rule-based detections, and reports
security alerts to the terminal and/or CSV/JSON files.

Example:
    python main.py --file data/sample_auth.log
    python main.py --file data/sample_auth.log --format all
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.config import load_config
from src.detector import run_detections
from src.parser import parse_log_file
from src.reporter import print_summary, print_terminal_report, write_csv_report, write_json_report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Mini SIEM / SOC Log Analyzer - detect suspicious authentication activity.",
    )
    parser.add_argument(
        "--file",
        required=True,
        help="Path to the authentication log file to analyze (e.g. data/sample_auth.log)",
    )
    parser.add_argument(
        "--format",
        choices=["terminal", "csv", "json", "all"],
        default="terminal",
        help="Report output format (default: terminal)",
    )
    parser.add_argument(
        "--config",
        default="config.json",
        help="Path to the detection config file (default: config.json)",
    )
    parser.add_argument(
        "--output-dir",
        default="output",
        help="Directory to write CSV/JSON reports into (default: output/)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    try:
        events, malformed_skipped = parse_log_file(args.file)
    except FileNotFoundError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    config = load_config(args.config)
    alerts = run_detections(events, config)

    if args.format in ("terminal", "all"):
        print_terminal_report(alerts)

    if args.format in ("csv", "all"):
        csv_path = Path(args.output_dir) / "alerts.csv"
        write_csv_report(alerts, csv_path)
        print(f"CSV report written to {csv_path}")

    if args.format in ("json", "all"):
        json_path = Path(args.output_dir) / "alerts.json"
        write_json_report(alerts, json_path)
        print(f"JSON report written to {json_path}")

    print_summary(args.file, events, malformed_skipped, alerts)

    return 0


if __name__ == "__main__":
    sys.exit(main())
