"""
ARMM Exporter: converts SOC execution reports into the armm-toolkit
evaluator JSON format for scoring and maturity assessment.
"""

import json
from pathlib import Path
from typing import Dict, List, Any

ACTION_NAMES: Dict[str, str] = {
    "grab_email_sample":      "Grab Email Sample",
    "grab_email_link":        "Grab Email Link",
    "quarantine_email":       "Quarantine Email",
    "submit_to_sandbox":      "Submit File to Sandbox",
    "block_sender":           "Block Sender",
    "revoke_sessions":        "Revoke Sessions",
    "reset_password_std":     "Reset Password (Standard)",
    "isolate_device":         "Isolate Device",
    "kill_processes":         "Kill Processes",
    "collect_memory_dump":    "Collect Memory Dump",
    "initiate_malware_scan":  "Initiate Malware Scan",
    "delete_files":           "Delete Files",
    "disable_user":           "Disable User",
    "snapshot_vm":            "Snapshot VM",
    "quarantine_device_net":  "Quarantine Device",
    "vlan_modification":      "VLAN Modification",
    "remove_user_from_device": "Remove User from Device",
    "rate_limit_traffic":     "Rate Limit Traffic",
    "firewall_rule_creation": "Firewall Rule Creation",
    "label_user":             "Label User (Tagging)",
    "remove_permissions":     "Remove Permissions",
    "delete_sharing_perms":   "Delete Sharing Permissions",
    "grab_file":              "Grab File from Device",
    "stop_resource":          "Stop Resource",
    "remove_files_storage":   "Remove Files from Storage",
    "disable_inbox_rule":     "Disable Malicious Inbox Rule",
    "acl_creation":           "ACL Creation",
    "network_connection_reset": "Network Connection Reset",
    "sinkhole_traffic":       "Sinkhole Traffic",
}

DOMAIN_NAMES: Dict[str, str] = {
    "identity": "Identity Response Plane",
    "network":  "Network Response Plane",
    "endpoint": "Endpoint Response Plane",
    "cloud":    "Cloud Response Plane",
    "saas":     "SaaS Response Plane",
    "general":  "General Options / Usability",
}

# Canonical domain ordering for output
DOMAIN_ORDER = ["identity", "network", "endpoint", "cloud", "saas", "general"]


class ARMMExporter:
    """
    Converts SOC execution reports into armm-toolkit evaluator format.

    The evaluator format allows the ARMM toolkit to score a SOC profile
    against its benchmark definitions.
    """

    def __init__(self, profile_path: str, profile_name: str):
        """
        Initialize the exporter.

        Args:
            profile_path: Path to the profile JSON (used to read capability levels).
            profile_name: Human-readable profile name for the output document.
        """
        path = Path(profile_path)
        if not path.exists():
            raise FileNotFoundError(f"Profile not found: {profile_path}")

        with open(path, "r", encoding="utf-8") as f:
            profile_data = json.load(f)

        self._profile_name = profile_name
        self._capabilities: Dict[str, Dict[str, str]] = profile_data.get(
            "capabilities", {}
        )

    def from_reports(self, reports: List[dict]) -> dict:
        """
        Build an ARMM evaluator document from a list of execution reports.

        Aggregates all (domain, action_id) pairs seen across all reports.
        For each pair, the capability level is read directly from the profile
        (it is constant across alerts for the same profile).

        Args:
            reports: List of execution_report dicts produced by SOCAgent.

        Returns:
            Dict in armm-toolkit evaluator_template.json format.
        """
        # Collect unique (domain, action_id) pairs, preserving insertion order
        seen: Dict[str, Dict[str, None]] = {}  # domain -> {action_id -> None}

        for report in reports:
            for action in report.get("actions", []):
                domain = action["domain"]
                action_id = action["action_id"]
                if domain not in seen:
                    seen[domain] = {}
                seen[domain][action_id] = None

        # Build the domains block
        domains_block: Dict[str, Any] = {}

        for domain in DOMAIN_ORDER:
            if domain not in seen:
                continue

            domain_caps = self._capabilities.get(domain, {})
            actions_list = []

            for action_id in seen[domain]:
                level = domain_caps.get(action_id, "0")
                action_entry = {
                    "action_id": action_id,
                    "name":      ACTION_NAMES.get(action_id, action_id),
                    "score":     level,
                }
                actions_list.append(action_entry)

            domains_block[domain] = {
                "name":    DOMAIN_NAMES.get(domain, domain),
                "actions": actions_list,
            }

        return {
            "name":    f"Mock AI SOC - {self._profile_name}",
            "mode":    "evaluator",
            "domains": domains_block,
        }

    def save(self, output: dict, path: str) -> None:
        """
        Write the evaluator document to a JSON file.

        Args:
            output: The evaluator dict to serialize.
            path:   Destination file path.
        """
        dest = Path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)

        with open(dest, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, ensure_ascii=True)
