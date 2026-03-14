"""
SOC Playbooks: defines response actions per alert type.
Each playbook entry maps to a domain and action_id from the ARMM framework.
"""

PLAYBOOKS = {
    "phishing": [
        {"domain": "saas",     "action_id": "grab_email_sample"},
        {"domain": "saas",     "action_id": "grab_email_link"},
        {"domain": "saas",     "action_id": "quarantine_email"},
        {"domain": "endpoint", "action_id": "submit_to_sandbox"},
        {"domain": "saas",     "action_id": "block_sender"},
        {"domain": "identity", "action_id": "revoke_sessions"},
        {"domain": "identity", "action_id": "reset_password_std"},
    ],
    "ransomware": [
        {"domain": "endpoint", "action_id": "isolate_device"},
        {"domain": "endpoint", "action_id": "kill_processes"},
        {"domain": "endpoint", "action_id": "collect_memory_dump"},
        {"domain": "endpoint", "action_id": "initiate_malware_scan"},
        {"domain": "endpoint", "action_id": "submit_to_sandbox"},
        {"domain": "endpoint", "action_id": "delete_files"},
        {"domain": "identity", "action_id": "disable_user"},
        {"domain": "identity", "action_id": "revoke_sessions"},
        {"domain": "cloud",    "action_id": "snapshot_vm"},
    ],
    "lateral_movement": [
        {"domain": "identity", "action_id": "revoke_sessions"},
        {"domain": "identity", "action_id": "disable_user"},
        {"domain": "endpoint", "action_id": "isolate_device"},
        {"domain": "network",  "action_id": "quarantine_device_net"},
        {"domain": "network",  "action_id": "vlan_modification"},
        {"domain": "endpoint", "action_id": "remove_user_from_device"},
        {"domain": "endpoint", "action_id": "collect_memory_dump"},
    ],
    "brute_force": [
        {"domain": "identity", "action_id": "revoke_sessions"},
        {"domain": "identity", "action_id": "reset_password_std"},
        {"domain": "identity", "action_id": "disable_user"},
        {"domain": "network",  "action_id": "rate_limit_traffic"},
        {"domain": "network",  "action_id": "firewall_rule_creation"},
        {"domain": "identity", "action_id": "label_user"},
    ],
    "data_exfiltration": [
        {"domain": "endpoint", "action_id": "isolate_device"},
        {"domain": "network",  "action_id": "quarantine_device_net"},
        {"domain": "identity", "action_id": "revoke_sessions"},
        {"domain": "identity", "action_id": "remove_permissions"},
        {"domain": "identity", "action_id": "delete_sharing_perms"},
        {"domain": "endpoint", "action_id": "collect_memory_dump"},
        {"domain": "endpoint", "action_id": "grab_file"},
        {"domain": "cloud",    "action_id": "stop_resource"},
        {"domain": "cloud",    "action_id": "remove_files_storage"},
    ],
}

ALERT_DESCRIPTIONS = {
    "phishing": (
        "A phishing attack attempts to deceive users into revealing credentials or "
        "clicking malicious links delivered via email."
    ),
    "ransomware": (
        "Ransomware encrypts victim files and demands payment for decryption. "
        "Immediate isolation and forensic collection are critical."
    ),
    "lateral_movement": (
        "An attacker moves through the network from an initial foothold, "
        "compromising additional systems and escalating privileges."
    ),
    "brute_force": (
        "A brute force attack systematically tries credentials to gain unauthorized "
        "access to accounts or services."
    ),
    "data_exfiltration": (
        "Sensitive data is being transferred outside the organization without "
        "authorization, indicating a potential breach or insider threat."
    ),
}

SEVERITY_COLORS = {
    "critical": "[CRITICAL]",
    "high":     "[HIGH]",
    "medium":   "[MEDIUM]",
    "low":      "[LOW]",
}
