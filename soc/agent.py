"""
SOC Agent: processes security alerts and executes playbook actions
based on the capability levels defined in a profile.
"""

import json
import re
from pathlib import Path
from typing import Dict, Any, List

from soc.playbooks import PLAYBOOKS, SEVERITY_COLORS

# Strip ALL ASCII control characters (0x00-0x1F) and DEL (0x7F).
# This includes ESC (0x1B), which is the root of ANSI/VT100 terminal injection.
# Without ESC, remaining bracket sequences like [31m are harmless plain text.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def _sanitize(value: str, max_length: int = 256) -> str:
    """
    Remove all ASCII control characters from user-supplied alert field values
    before they are printed to the terminal or written to output files.

    Prevents terminal escape sequence injection from malicious alert JSON files.
    """
    if not isinstance(value, str):
        return str(value)[:max_length]
    return _CONTROL_CHARS.sub("", value)[:max_length]

# Capability level to human-readable status
LEVEL_STATUS = {
    "2":  "AUTOMATED",
    "1A": "APPROVED",
    "1G": "GUIDED",
    "1C": "COLLABORATIVE",
    "0":  "NOT_AVAILABLE",
}

# Simulated response times per capability level (seconds)
LEVEL_RESPONSE_TIME = {
    "2":  0.5,
    "1A": 8.0,
    "1G": 15.0,
    "1C": 30.0,
    "0":  0.0,
}

# Human-readable messages per (status, domain, action_id) - generic fallback
STATUS_MESSAGES = {
    "AUTOMATED":     "Action executed automatically without human intervention.",
    "APPROVED":      "Action queued for analyst approval before execution.",
    "GUIDED":        "Action requires analyst guidance to complete.",
    "COLLABORATIVE": "Action requires full analyst collaboration and manual steps.",
    "NOT_AVAILABLE": "Action not available - no integration or capability configured.",
}

REQUIRED_PROFILE_FIELDS = {"profile_name", "description", "capabilities"}
REQUIRED_ALERT_FIELDS = {"alert_id", "type", "severity", "timestamp", "summary"}
VALID_DOMAINS = {"identity", "network", "endpoint", "cloud", "saas"}


class ProfileError(Exception):
    """Raised when a profile JSON is invalid."""


class AlertError(Exception):
    """Raised when an alert dict is invalid."""


class SOCAgent:
    """
    Simulated AI SOC Agent.

    Loads a capability profile and processes security alerts by executing
    the corresponding playbook actions based on configured capability levels.
    """

    def __init__(self, profile_path: str):
        """
        Load and validate a SOC capability profile from a JSON file.

        Args:
            profile_path: Path to the profile JSON file.

        Raises:
            ProfileError: If the file is missing, invalid JSON, or missing required fields.
        """
        path = Path(profile_path)
        if not path.exists():
            raise ProfileError(f"Profile file not found: {profile_path}")

        try:
            with open(path, "r", encoding="utf-8") as f:
                self._profile = json.load(f)
        except json.JSONDecodeError as exc:
            raise ProfileError(f"Invalid JSON in profile {profile_path}: {exc}") from exc

        missing = REQUIRED_PROFILE_FIELDS - set(self._profile.keys())
        if missing:
            raise ProfileError(
                f"Profile {profile_path} is missing required fields: {missing}"
            )

        caps = self._profile.get("capabilities", {})
        if not isinstance(caps, dict):
            raise ProfileError("Profile 'capabilities' must be a JSON object.")

        self._capabilities: Dict[str, Dict[str, str]] = caps
        self._profile_name: str = self._profile["profile_name"]

    @property
    def profile_name(self) -> str:
        return self._profile_name

    @property
    def description(self) -> str:
        return self._profile.get("description", "")

    @property
    def capabilities(self) -> Dict[str, Dict[str, str]]:
        return self._capabilities

    def process_alert(self, alert: dict) -> dict:
        """
        Process a single security alert by executing all playbook actions.

        Args:
            alert: Alert dict with required fields.

        Returns:
            execution_report dict.

        Raises:
            AlertError: If the alert is missing required fields or has an unknown type.
        """
        missing = REQUIRED_ALERT_FIELDS - set(alert.keys())
        if missing:
            raise AlertError(f"Alert is missing required fields: {missing}")

        # Validate required fields are strings before any use
        for field in ("alert_id", "type", "severity", "summary"):
            if not isinstance(alert[field], str):
                raise AlertError(f"Alert field '{field}' must be a string.")

        alert_type = alert["type"]
        if alert_type not in PLAYBOOKS:
            raise AlertError(
                f"Unknown alert type '{alert_type}'. "
                f"Valid types: {sorted(PLAYBOOKS.keys())}"
            )

        playbook = PLAYBOOKS[alert_type]
        action_results: List[dict] = []

        for step in playbook:
            domain = step["domain"]
            action_id = step["action_id"]
            result = self._execute_action(domain, action_id, alert)
            action_results.append(result)

        # Aggregate counts
        counts = {
            "automated":      0,
            "approved":       0,
            "guided":         0,
            "collaborative":  0,
            "not_available":  0,
        }
        total_time = 0.0

        status_to_key = {v: v.lower() for v in LEVEL_STATUS.values()}

        for r in action_results:
            key = status_to_key.get(r["status"], "not_available")
            counts[key] += 1
            total_time += r["response_time_s"]

        return {
            "alert_id":             _sanitize(alert["alert_id"]),
            "alert_type":           _sanitize(alert_type),
            "severity":             _sanitize(alert["severity"]),
            "summary":              _sanitize(alert["summary"]),
            "profile_name":         self._profile_name,
            "total_actions":        len(action_results),
            "automated":            counts["automated"],
            "approved":             counts["approved"],
            "guided":               counts["guided"],
            "collaborative":        counts["collaborative"],
            "not_available":        counts["not_available"],
            "total_response_time_s": round(total_time, 2),
            "actions":              action_results,
        }

    def _execute_action(self, domain: str, action_id: str, alert: dict) -> dict:
        """
        Simulate execution of a single playbook action.

        Args:
            domain:    ARMM domain (identity, network, endpoint, cloud, saas).
            action_id: Action identifier string.
            alert:     The alert being processed (for context in messages).

        Returns:
            action_result dict with keys:
              action_id, domain, capability_level, status, response_time_s, message
        """
        domain_caps = self._capabilities.get(domain, {})
        capability_level = domain_caps.get(action_id, "0")

        status = LEVEL_STATUS.get(capability_level, "NOT_AVAILABLE")
        response_time = LEVEL_RESPONSE_TIME.get(capability_level, 0.0)

        message = self._build_message(status, domain, action_id, alert)

        return {
            "action_id":        action_id,
            "domain":           domain,
            "capability_level": capability_level,
            "status":           status,
            "response_time_s":  response_time,
            "message":          message,
        }

    def _build_message(
        self,
        status: str,
        domain: str,
        action_id: str,
        alert: dict,
    ) -> str:
        """Build a contextual human-readable message for an action result."""
        affected = alert.get("affected", {})
        user   = _sanitize(affected.get("user",   "unknown user"))
        device = _sanitize(affected.get("device", "unknown device"))

        templates = {
            "AUTOMATED": {
                "revoke_sessions":      f"Sessions revoked automatically for {user}.",
                "reset_password_std":   f"Password reset link sent automatically to {user}.",
                "initiate_malware_scan": f"Malware scan triggered automatically on {device}.",
                "grab_file":            f"File collected automatically from {device}.",
                "submit_to_sandbox":    f"Sample submitted automatically to sandbox.",
                "grab_email_sample":    f"Email sample grabbed automatically.",
                "grab_email_link":      f"Email link extracted automatically.",
                "quarantine_email":     f"Email quarantined automatically.",
                "block_sender":         f"Sender blocked automatically.",
                "network_connection_reset": "Network connection reset automatically.",
                "rate_limit_traffic":   "Traffic rate limiting applied automatically.",
                "sinkhole_traffic":     "Traffic sinkholed automatically.",
                "group_adherence":      "Group membership enforced automatically.",
                "label_user":           f"User {user} labelled automatically.",
                "delete_email":         f"Malicious email deleted automatically.",
                "isolate_device":       f"Device {device} isolated automatically.",
                "kill_processes":       f"Malicious processes terminated automatically on {device}.",
                "collect_memory_dump":  f"Memory dump collected automatically from {device}.",
                "snapshot_vm":          "VM snapshot taken automatically.",
                "firewall_rule_creation": "Firewall block rule created automatically.",
                "quarantine_device_net": f"Device {device} quarantined on network automatically.",
                "disable_user":         f"User account {user} disabled automatically.",
                "delete_sharing_perms": f"Sharing permissions removed automatically for {user}.",
                "stop_resource":        "Cloud resource stopped automatically.",
                "remove_files_storage": "Files removed from cloud storage automatically.",
                "remove_permissions":   f"Permissions revoked automatically for {user}.",
                "disable_inbox_rule":   f"Malicious inbox rule disabled automatically for {user}.",
                "clear_browser_cache":  f"Browser cache cleared automatically on {device}.",
                "block_file_hash":      "Malicious file hash blocked automatically.",
                "remove_browser_ext":   "Malicious browser extension removed automatically.",
                "enable_diagnostic":    "Diagnostic logging enabled automatically.",
                "apply_resource_lock":  "Resource lock applied automatically.",
                "copy_storage_device":  "Storage device snapshot copied automatically.",
            },
            "APPROVED": {
                "default": (
                    f"[{action_id}] Queued for analyst approval. "
                    "Execution pending sign-off."
                ),
            },
            "GUIDED": {
                "default": (
                    f"[{action_id}] Analyst guidance required. "
                    "Step-by-step instructions generated."
                ),
            },
            "COLLABORATIVE": {
                "default": (
                    f"[{action_id}] Full analyst collaboration required. "
                    "Manual execution with AI assistance."
                ),
            },
            "NOT_AVAILABLE": {
                "default": (
                    f"[{action_id}] Not available - no integration configured "
                    f"for domain '{domain}'."
                ),
            },
        }

        if status == "AUTOMATED":
            automated_map = templates["AUTOMATED"]
            return automated_map.get(
                action_id,
                f"[{action_id}] Executed automatically on domain '{domain}'.",
            )

        status_map = templates.get(status, {})
        return status_map.get("default", STATUS_MESSAGES.get(status, "Unknown status."))

    def format_report_summary(self, report: dict, verbose: bool = False) -> str:
        """Return a formatted ASCII string summarizing an execution report."""
        lines = []
        severity = report["severity"].lower()
        sev_label = SEVERITY_COLORS.get(severity, f"[{severity.upper()}]")

        lines.append(
            f"  Alert {report['alert_id']} {sev_label} - {report['alert_type'].upper()}"
        )
        lines.append(f"  Summary : {_sanitize(report['summary'])}")
        lines.append(
            f"  Actions : {report['total_actions']} total | "
            f"Automated={report['automated']} | "
            f"Approved={report['approved']} | "
            f"Guided={report['guided']} | "
            f"Collaborative={report['collaborative']} | "
            f"N/A={report['not_available']}"
        )
        lines.append(
            f"  Est. response time: {report['total_response_time_s']:.1f}s"
        )

        if verbose:
            lines.append("  Action detail:")
            for act in report["actions"]:
                lines.append(
                    f"    [{act['status']:<13}] {act['domain']:<10} / "
                    f"{act['action_id']:<30} (level {act['capability_level']}) "
                    f"- {act['message']}"
                )

        return "\n".join(lines)
