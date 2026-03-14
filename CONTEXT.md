# Mock AI SOC - Project Context

## What This Project Does

Mock AI SOC is a simulated Security Operations Center (SOC) that models how an
AI-assisted SOC would respond to security incidents. It is designed as a
companion to the **ARMM Toolkit** (AI Response Maturity Model), which provides
a structured framework for evaluating the autonomy level of AI-assisted actions
across security response domains.

The simulation is fully deterministic and requires no external dependencies.
It can be used to:

- Model how different SOC maturity profiles respond to real-world attack scenarios
- Generate ARMM evaluator files for scoring against the ARMM benchmark
- Understand the impact of capability level on response speed and analyst workload
- Prototype playbooks for new alert types before deploying in production

---

## Integration with armm-toolkit

The ARMM Toolkit (at `../armm-toolkit`) defines a maturity model for AI-assisted
security response. Each action in the toolkit has a capability level:

| Level | Label         | Description                                                    |
|-------|---------------|----------------------------------------------------------------|
| 2     | AUTOMATED     | AI executes the action autonomously, no human needed           |
| 1A    | APPROVED      | AI prepares the action; a human approves before execution      |
| 1G    | GUIDED        | AI provides step-by-step guidance; analyst executes manually   |
| 1C    | COLLABORATIVE | AI assists but analyst leads; full human judgment required     |
| 0     | NOT AVAILABLE | No integration or capability; action cannot be performed       |

Mock AI SOC profiles store these levels per (domain, action_id) pair.
When `exporter.py` generates the ARMM evaluator file, it formats these levels
exactly as the armm-toolkit expects them.

The generated `output/armm_evaluation.json` can be scored by running:

    python -m armm.cli evaluator --input output/armm_evaluation.json

Or use `pipeline.py` to run both steps together automatically.

---

## ARMM Domains

| Domain   | Description                                      |
|----------|--------------------------------------------------|
| identity | User accounts, sessions, permissions, credentials|
| network  | Firewalls, VLANs, traffic control, quarantine    |
| endpoint | Device isolation, process control, file ops      |
| cloud    | VMs, storage, resource management                |
| saas     | Email, collaboration tools, SaaS apps            |

---

## Profiles

Profiles live in `profiles/` and define the capability level for every action
the SOC can perform. Three profiles are included:

### Entry SOC (`profiles/entry_soc.json`)
Early-stage AI SOC with basic integrations. Most actions require analyst
guidance or collaboration. Suitable for organizations just starting their
AI SOC journey.

### Advanced SOC (`profiles/advanced_soc.json`)
Mature AI SOC with solid integrations. Most actions are at Approver level,
meaning the AI prepares the action and an analyst approves. Some low-risk
actions are fully automated.

### Expert SOC (`profiles/expert_soc.json`)
High-maturity AI SOC with autonomous response in most areas. Standard
containment actions (isolate, kill process, revoke sessions) are fully
automated. Minimal analyst intervention required.

---

## Alert Types

| Type               | Playbook Description                                           |
|--------------------|----------------------------------------------------------------|
| phishing           | Email-based attacks targeting credentials or delivering malware|
| ransomware         | File encryption attacks requiring immediate isolation          |
| lateral_movement   | Attacker pivoting across internal network segments             |
| brute_force        | Credential attacks via password spray or stuffing              |
| data_exfiltration  | Unauthorized data transfer to external destinations            |

Alert files live in `alerts/` and each file contains a JSON array of 2-3
realistic alerts with different severities.

---

## How to Extend

### Adding a New Alert Type

1. Add a new entry to `PLAYBOOKS` in `soc/playbooks.py`:

    ```python
    "my_new_type": [
        {"domain": "endpoint", "action_id": "isolate_device"},
        {"domain": "network",  "action_id": "firewall_rule_creation"},
    ]
    ```

2. Add a description to `ALERT_DESCRIPTIONS` in `soc/playbooks.py`.

3. Create a new alert file in `alerts/my_new_type.json`:

    ```json
    [
      {
        "alert_id": "NEW-001",
        "type": "my_new_type",
        "severity": "high",
        "timestamp": "2026-03-14T10:00:00Z",
        "summary": "Description of the incident",
        "affected": {"user": "user@company.com", "device": "DEVICE-01"},
        "indicators": {}
      }
    ]
    ```

4. Run: `python cli.py simulate --profile profiles/advanced_soc.json --alert alerts/my_new_type.json`

### Adding a New Profile

1. Copy an existing profile JSON from `profiles/`.
2. Update `profile_name`, `description`, and the capability levels.
3. Use levels: `"2"`, `"1A"`, `"1G"`, `"1C"`, `"0"`.
4. Run: `python cli.py profile-info --profile profiles/my_profile.json`

### Adding a New Action to a Domain

1. Add the `action_id` to the relevant domain in the profile JSONs.
2. Add a human-readable name to `ACTION_NAMES` in `soc/exporter.py`.
3. Optionally add a contextual AUTOMATED message in `soc/agent.py`.
4. Reference the action in a playbook in `soc/playbooks.py`.

---

## File Structure

```
mock-ai-soc/
  soc/
    __init__.py    - Package init
    agent.py       - SOCAgent class: processes alerts via playbooks
    playbooks.py   - PLAYBOOKS dict, alert descriptions, severity labels
    exporter.py    - ARMMExporter: generates armm-toolkit evaluator JSON
  profiles/        - SOC capability profiles (entry, advanced, expert)
  alerts/          - Sample alert files (one JSON array per alert type)
  output/          - Generated reports (gitignored except .gitkeep)
  cli.py           - Command-line interface (simulate, profile-info)
  pipeline.py      - Full pipeline: simulate + ARMM scoring
  CONTEXT.md       - This file
  README.md        - User-facing documentation
```
