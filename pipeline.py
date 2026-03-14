#!/usr/bin/env python3
"""
Full pipeline: simulate AI SOC then score with ARMM toolkit.

Usage:
  python pipeline.py --profile profiles/advanced_soc.json --alerts alerts/
  python pipeline.py --profile profiles/expert_soc.json --alert alerts/ransomware.json --verbose
"""

import argparse
import json
import sys
from pathlib import Path

# Allow running from any working directory
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))

from soc.agent import SOCAgent, ProfileError, AlertError
from soc.exporter import ARMMExporter

# ARMM toolkit is expected alongside mock-ai-soc
_ARMM_PATH = _HERE.parent / "armm-toolkit"


def _load_alerts(args: argparse.Namespace) -> list:
    """Load alerts from --alert or --alerts argument."""
    import json as _json

    def _read(path: Path) -> list:
        if not path.exists():
            print(f"[ERROR] File not found: {path}")
            sys.exit(1)
        with open(path, "r", encoding="utf-8") as f:
            data = _json.load(f)
        if not isinstance(data, list):
            print(f"[ERROR] Alert file must be a JSON array: {path}")
            sys.exit(1)
        return data

    if args.alert:
        return _read(Path(args.alert))

    alerts_path = Path(args.alerts)
    if alerts_path.is_file():
        return _read(alerts_path)

    if not alerts_path.is_dir():
        print(f"[ERROR] Alerts path not found: {alerts_path}")
        sys.exit(1)

    all_alerts = []
    for f in sorted(alerts_path.glob("*.json")):
        all_alerts.extend(_read(f))
    return all_alerts


def run_simulation(args: argparse.Namespace, output_dir: Path):
    """Step 1 - run the SOC simulation."""
    print("=" * 72)
    print("  STEP 1: AI SOC Simulation")
    print("=" * 72)

    try:
        agent = SOCAgent(args.profile)
    except ProfileError as exc:
        print(f"[ERROR] {exc}")
        sys.exit(1)

    alerts = _load_alerts(args)
    if not alerts:
        print("[ERROR] No alerts to process.")
        sys.exit(1)

    print(f"  Profile : {agent.profile_name}")
    print(f"  Alerts  : {len(alerts)}")

    reports = []
    skipped = 0

    for alert in alerts:
        try:
            report = agent.process_alert(alert)
            reports.append(report)
            sev = report["severity"].upper()
            print(
                f"  [{sev:<8}] {report['alert_id']:<10} {report['alert_type']:<20} "
                f"auto={report['automated']} appr={report['approved']} "
                f"guid={report['guided']} collab={report['collaborative']} "
                f"na={report['not_available']}"
            )
        except AlertError as exc:
            aid = alert.get("alert_id", "?")
            print(f"  [SKIP]    {aid} - {exc}")
            skipped += 1

    if not reports:
        print("[ERROR] All alerts failed.")
        sys.exit(1)

    if args.verbose:
        print("\n  --- Verbose Action Log ---")
        for report in reports:
            print(f"\n  Alert {report['alert_id']} ({report['alert_type']}):")
            for act in report["actions"]:
                print(
                    f"    [{act['status']:<13}] {act['domain']:<10} / "
                    f"{act['action_id']:<30} - {act['message']}"
                )

    # Save execution report
    output_dir.mkdir(parents=True, exist_ok=True)
    exec_path = output_dir / "execution_report.json"
    with open(exec_path, "w", encoding="utf-8") as f:
        json.dump(reports, f, indent=2, ensure_ascii=True)
    print(f"\n  Execution report -> {exec_path}")

    # Save ARMM evaluation
    exporter = ARMMExporter(args.profile, agent.profile_name)
    armm_data = exporter.from_reports(reports)
    armm_path = output_dir / "armm_evaluation.json"
    exporter.save(armm_data, str(armm_path))
    print(f"  ARMM evaluation  -> {armm_path}")

    return reports, armm_path, agent.profile_name


def run_armm_scoring(armm_path: Path):
    """Step 2 - score with ARMM toolkit if available."""
    print("\n" + "=" * 72)
    print("  STEP 2: ARMM Toolkit Scoring")
    print("=" * 72)

    if not _ARMM_PATH.exists():
        print(f"  ARMM toolkit not found at: {_ARMM_PATH}")
        print("\n  To score manually, install the ARMM toolkit and run:")
        print(f"    python -m armm.cli evaluator --input {armm_path}")
        print("\n  Or clone it from: https://github.com/your-org/armm-toolkit")
        return

    armm_cli = _ARMM_PATH / "armm" / "cli.py"
    if not armm_cli.exists():
        # Try alternative entry points
        armm_cli = _ARMM_PATH / "cli.py"

    if not armm_cli.exists():
        print(f"  ARMM toolkit found at {_ARMM_PATH} but cli.py not located.")
        print(f"  Run manually: python -m armm.cli evaluator --input {armm_path}")
        return

    print(f"  ARMM toolkit found: {_ARMM_PATH}")
    print(f"  Scoring: {armm_path}")

    # Attempt to import and run directly
    sys.path.insert(0, str(_ARMM_PATH))
    try:
        # Try importing armm as a package
        import importlib
        armm_module = importlib.import_module("armm.cli")
        # If the module exposes a main() or run() function, call it
        if hasattr(armm_module, "main"):
            old_argv = sys.argv
            sys.argv = ["armm.cli", "evaluator", "--input", str(armm_path)]
            try:
                armm_module.main()
            finally:
                sys.argv = old_argv
        else:
            print("  ARMM module loaded but no main() entry point found.")
            print(f"  Run manually: python -m armm.cli evaluator --input {armm_path}")
    except ImportError as exc:
        print(f"  Could not import armm package: {exc}")
        print(f"  Run manually: python -m armm.cli evaluator --input {armm_path}")
    except SystemExit:
        # ARMM cli called sys.exit() - normal behaviour
        pass
    except (ImportError, AttributeError, json.JSONDecodeError, ValueError) as exc:
        print(f"  ARMM scoring error: {exc}")
        print(f"  Run manually: python -m armm.cli evaluator --input {armm_path}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pipeline.py",
        description="Full pipeline: simulate AI SOC then score with ARMM toolkit.",
    )
    parser.add_argument(
        "--profile",
        required=True,
        metavar="PATH",
        help="Path to SOC capability profile JSON.",
    )
    alert_group = parser.add_mutually_exclusive_group()
    alert_group.add_argument(
        "--alerts",
        metavar="DIR_OR_FILE",
        default="alerts/",
        help="Directory of alert JSON files or a single file (default: alerts/).",
    )
    alert_group.add_argument(
        "--alert",
        metavar="FILE",
        help="Single alert JSON file.",
    )
    parser.add_argument(
        "--output",
        metavar="DIR",
        default="output/",
        help="Output directory (default: output/).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Show per-action detail.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    output_dir = Path(args.output)

    reports, armm_path, profile_name = run_simulation(args, output_dir)
    run_armm_scoring(armm_path)

    print("\n" + "=" * 72)
    print("  Pipeline complete.")
    print(f"  Profile   : {profile_name}")
    print(f"  Reports   : {output_dir}/")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    sys.exit(main())
