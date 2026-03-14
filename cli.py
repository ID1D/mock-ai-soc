#!/usr/bin/env python3
"""
Mock AI SOC - Command Line Interface

Commands:
  simulate     Run the SOC simulation against one or more alert files.
  profile-info Show capability summary for a given profile.

Usage examples:
  python cli.py simulate --profile profiles/advanced_soc.json --alerts alerts/
  python cli.py simulate --profile profiles/expert_soc.json --alert alerts/phishing.json --verbose
  python cli.py profile-info --profile profiles/entry_soc.json
"""

import argparse
import json
import sys
from pathlib import Path

# Allow running from any working directory
sys.path.insert(0, str(Path(__file__).parent))

from soc.agent import SOCAgent, ProfileError, AlertError
from soc.exporter import ARMMExporter
from soc.playbooks import ALERT_DESCRIPTIONS, SEVERITY_COLORS


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_alerts_from_file(path: Path) -> list:
    """Load and validate alerts from a single JSON file."""
    if not path.exists():
        print(f"[ERROR] Alert file not found: {path}")
        sys.exit(1)

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as exc:
        print(f"[ERROR] Invalid JSON in {path}: {exc}")
        sys.exit(1)

    if not isinstance(data, list):
        print(f"[ERROR] Alert file must contain a JSON array: {path}")
        sys.exit(1)

    return data


def _load_alerts_from_dir(directory: Path) -> list:
    """Load all .json alert files from a directory."""
    if not directory.is_dir():
        print(f"[ERROR] Alerts path is not a directory: {directory}")
        sys.exit(1)

    all_alerts = []
    json_files = sorted(directory.glob("*.json"))

    if not json_files:
        print(f"[ERROR] No .json files found in: {directory}")
        sys.exit(1)

    for f in json_files:
        alerts = _load_alerts_from_file(f)
        all_alerts.extend(alerts)

    return all_alerts


def _divider(char: str = "-", width: int = 72) -> str:
    return char * width


def _severity_label(severity: str) -> str:
    return SEVERITY_COLORS.get(severity.lower(), f"[{severity.upper()}]")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_simulate(args: argparse.Namespace) -> int:
    """Run the SOC simulation."""
    profile_path = Path(args.profile)
    output_dir = Path(args.output)
    verbose = args.verbose

    # Load profile / create agent
    try:
        agent = SOCAgent(str(profile_path))
    except ProfileError as exc:
        print(f"[ERROR] {exc}")
        return 1

    # Gather alerts
    if args.alert:
        alert_path = Path(args.alert)
        alerts = _load_alerts_from_file(alert_path)
    elif args.alerts:
        alerts_path = Path(args.alerts)
        if alerts_path.is_file():
            alerts = _load_alerts_from_file(alerts_path)
        else:
            alerts = _load_alerts_from_dir(alerts_path)
    else:
        print("[ERROR] Provide --alert <file> or --alerts <directory>.")
        return 1

    if not alerts:
        print("[ERROR] No alerts found to process.")
        return 1

    # Header
    print(_divider("="))
    print("  Mock AI SOC - Simulation Run")
    print(_divider("="))
    print(f"  Profile : {agent.profile_name}")
    print(f"  Alerts  : {len(alerts)} to process")
    print(f"  Output  : {output_dir}/")
    print(_divider("-"))

    # Process each alert
    reports = []
    total_automated = 0
    total_approved = 0
    total_guided = 0
    total_collaborative = 0
    total_not_available = 0
    total_actions = 0
    errors = []

    for alert in alerts:
        try:
            report = agent.process_alert(alert)
        except AlertError as exc:
            alert_id = alert.get("alert_id", "UNKNOWN")
            print(f"\n  [SKIP] {alert_id} - {exc}")
            errors.append(str(exc))
            continue

        reports.append(report)
        total_automated += report["automated"]
        total_approved += report["approved"]
        total_guided += report["guided"]
        total_collaborative += report["collaborative"]
        total_not_available += report["not_available"]
        total_actions += report["total_actions"]

        print(f"\n{_divider()}")
        print(agent.format_report_summary(report, verbose=verbose))

    if not reports:
        print("\n[ERROR] All alerts failed processing.")
        return 1

    # Overall summary
    total_time = sum(r["total_response_time_s"] for r in reports)
    print(f"\n{_divider('=')}")
    print("  SIMULATION SUMMARY")
    print(_divider("-"))
    print(f"  Profile       : {agent.profile_name}")
    print(f"  Alerts processed : {len(reports)}")
    print(f"  Total actions    : {total_actions}")
    print(f"  Automated        : {total_automated}")
    print(f"  Approved         : {total_approved}")
    print(f"  Guided           : {total_guided}")
    print(f"  Collaborative    : {total_collaborative}")
    print(f"  Not Available    : {total_not_available}")
    print(f"  Est. total time  : {total_time:.1f}s")

    if errors:
        print(f"\n  Skipped alerts   : {len(errors)}")
        for e in errors:
            print(f"    - {e}")

    # Export execution report
    output_dir.mkdir(parents=True, exist_ok=True)
    exec_report_path = output_dir / "execution_report.json"

    with open(exec_report_path, "w", encoding="utf-8") as f:
        json.dump(reports, f, indent=2, ensure_ascii=True)

    print(f"\n  Execution report saved to: {exec_report_path}")

    # Export ARMM evaluation
    try:
        exporter = ARMMExporter(str(profile_path), agent.profile_name)
        armm_output = exporter.from_reports(reports)
        armm_path = output_dir / "armm_evaluation.json"
        exporter.save(armm_output, str(armm_path))
        print(f"  ARMM evaluation saved to : {armm_path}")
    except (FileNotFoundError, KeyError, ValueError, json.JSONDecodeError) as exc:
        print(f"  [WARNING] Could not generate ARMM evaluation: {exc}")
        armm_path = None

    print(_divider("="))

    if armm_path:
        print(
            "\n  To score with ARMM toolkit, run:\n"
            f"    python -m armm.cli evaluator --input {armm_path}"
        )

    return 0


def cmd_profile_info(args: argparse.Namespace) -> int:
    """Display capability summary for a profile."""
    profile_path = Path(args.profile)

    try:
        agent = SOCAgent(str(profile_path))
    except ProfileError as exc:
        print(f"[ERROR] {exc}")
        return 1

    caps = agent.capabilities

    print(_divider("="))
    print(f"  Profile: {agent.profile_name}")
    print(f"  {agent.description}")
    print(_divider("-"))

    level_labels = {
        "2":  "AUTOMATED     (Level 2)",
        "1A": "APPROVED      (Level 1A)",
        "1G": "GUIDED        (Level 1G)",
        "1C": "COLLABORATIVE (Level 1C)",
        "0":  "NOT AVAILABLE (Level 0)",
    }

    domain_order = ["identity", "network", "endpoint", "cloud", "saas"]

    for domain in domain_order:
        domain_caps = caps.get(domain, {})
        if not domain_caps:
            continue

        print(f"\n  Domain: {domain.upper()}")
        print(f"  {'Action':<32} {'Level'}")
        print(f"  {'-'*32} {'-'*26}")

        for action_id, level in sorted(domain_caps.items()):
            label = level_labels.get(level, level)
            print(f"  {action_id:<32} {label}")

    # Tally per domain
    print(f"\n{_divider('-')}")
    print(f"  {'Domain':<12} {'Auto':>6} {'Appr':>6} {'Guid':>6} {'Coll':>6} {'N/A':>6} {'Total':>6}")
    print(f"  {'-'*12} {'-'*6} {'-'*6} {'-'*6} {'-'*6} {'-'*6} {'-'*6}")

    grand = {"2": 0, "1A": 0, "1G": 0, "1C": 0, "0": 0}
    for domain in domain_order:
        domain_caps = caps.get(domain, {})
        if not domain_caps:
            continue
        c = {"2": 0, "1A": 0, "1G": 0, "1C": 0, "0": 0}
        for level in domain_caps.values():
            if level in c:
                c[level] += 1
                grand[level] += 1
        total = sum(c.values())
        print(
            f"  {domain:<12} {c['2']:>6} {c['1A']:>6} {c['1G']:>6} {c['1C']:>6} {c['0']:>6} {total:>6}"
        )

    grand_total = sum(grand.values())
    print(f"  {'TOTAL':<12} {grand['2']:>6} {grand['1A']:>6} {grand['1G']:>6} {grand['1C']:>6} {grand['0']:>6} {grand_total:>6}")
    print(_divider("="))
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cli.py",
        description="Mock AI SOC - simulate AI-assisted security operations.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # --- simulate ---
    sim = subparsers.add_parser(
        "simulate",
        help="Run the SOC simulation against one or more alert files.",
    )
    sim.add_argument(
        "--profile",
        required=True,
        metavar="PATH",
        help="Path to profile JSON (e.g. profiles/advanced_soc.json).",
    )
    alert_group = sim.add_mutually_exclusive_group()
    alert_group.add_argument(
        "--alerts",
        metavar="DIR_OR_FILE",
        default="alerts/",
        help="Directory of alert JSON files or a single file (default: alerts/).",
    )
    alert_group.add_argument(
        "--alert",
        metavar="FILE",
        help="Single alert JSON file to process.",
    )
    sim.add_argument(
        "--output",
        metavar="DIR",
        default="output/",
        help="Output directory for reports (default: output/).",
    )
    sim.add_argument(
        "--verbose",
        action="store_true",
        help="Show per-action detail in the report.",
    )

    # --- profile-info ---
    pi = subparsers.add_parser(
        "profile-info",
        help="Show capability summary for a profile.",
    )
    pi.add_argument(
        "--profile",
        required=True,
        metavar="PATH",
        help="Path to profile JSON (e.g. profiles/entry_soc.json).",
    )

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "simulate":
        return cmd_simulate(args)
    elif args.command == "profile-info":
        return cmd_profile_info(args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    sys.exit(main())
