# Mock AI SOC

A simulated AI Security Operations Center (SOC) that models how an AI-assisted
SOC responds to security incidents across five response domains: identity,
network, endpoint, cloud, and SaaS.

This project is a companion to the **ARMM Toolkit** (AI Response Maturity Model),
a framework for evaluating the autonomy and maturity of AI-assisted security
response programs. Together, they allow security teams to simulate SOC responses
and score them against the ARMM benchmark.

---

## What it does

- Loads a **SOC capability profile** (entry / advanced / expert maturity)
- Processes **security alerts** (phishing, ransomware, lateral movement, brute force, data exfiltration)
- Executes a **playbook** for each alert, simulating AI-assisted response actions
- Reports how many actions are automated, require approval, need guidance, or are unavailable
- Exports results as an **ARMM evaluator file** ready to be scored by the ARMM toolkit

---

## Requirements

- Python 3.8 or later
- No external dependencies

---

## Quick Start

```bash
# Clone and enter the project
git clone https://github.com/ID1D/mock-ai-soc.git
cd mock-ai-soc

# Run a simulation with the Advanced SOC profile against all alert types
python cli.py simulate --profile profiles/advanced_soc.json --alerts alerts/ --verbose

# Show capabilities of the Entry SOC profile
python cli.py profile-info --profile profiles/entry_soc.json

# Process a single alert file
python cli.py simulate --profile profiles/expert_soc.json --alert alerts/ransomware.json
```

---

## Run the Full Pipeline (Simulation + ARMM Scoring)

If you have the ARMM toolkit checked out at `../armm-toolkit`:

```bash
python pipeline.py --profile profiles/advanced_soc.json --alerts alerts/
```

If the ARMM toolkit is not present, the pipeline will still run the simulation
and print the command to score manually:

```bash
python -m armm.cli evaluator --input output/armm_evaluation.json
```

---

## Output Files

After running a simulation, two files are written to the `output/` directory:

| File                          | Description                                           |
|-------------------------------|-------------------------------------------------------|
| `output/execution_report.json`| Full action-by-action report for all processed alerts |
| `output/armm_evaluation.json` | ARMM evaluator file for scoring with the ARMM toolkit |

---

## Profiles

| Profile                        | Description                                           |
|--------------------------------|-------------------------------------------------------|
| `profiles/entry_soc.json`      | Early-stage, mostly guided/collaborative actions      |
| `profiles/advanced_soc.json`   | Mature SOC, mostly approved-level with some automation|
| `profiles/expert_soc.json`     | High-maturity SOC, most standard actions automated    |

Capability levels per action:

| Level | Meaning                                                        |
|-------|----------------------------------------------------------------|
| 2     | Fully automated - no human needed                              |
| 1A    | Approver model - AI acts, human approves                       |
| 1G    | Guided - AI provides steps, analyst executes                   |
| 1C    | Collaborative - analyst leads, AI assists                      |
| 0     | Not available - no integration configured                      |

---

## Alert Types

| File                           | Type               |
|--------------------------------|--------------------|
| `alerts/phishing.json`         | phishing           |
| `alerts/ransomware.json`       | ransomware         |
| `alerts/lateral_movement.json` | lateral_movement   |
| `alerts/brute_force.json`      | brute_force        |
| `alerts/data_exfiltration.json`| data_exfiltration  |

Each file contains 2-3 realistic alerts at different severities.

---

## Creating Custom Profiles

1. Copy an existing profile from `profiles/`.
2. Edit the `profile_name`, `description`, and capability levels.
3. Levels must be one of: `"2"`, `"1A"`, `"1G"`, `"1C"`, `"0"`.
4. Verify: `python cli.py profile-info --profile profiles/my_profile.json`

---

## Adding New Alert Types

1. Add a playbook to `PLAYBOOKS` in `soc/playbooks.py`.
2. Add a description to `ALERT_DESCRIPTIONS`.
3. Create an alert file in `alerts/my_type.json` (JSON array format).
4. Run: `python cli.py simulate --profile profiles/advanced_soc.json --alert alerts/my_type.json`

See `CONTEXT.md` for detailed extension instructions.

---

## Credits

**Project built by:**

| Author | GitHub |
|--------|--------|
| Diego Andrade | [@ID1D](https://github.com/ID1D) |

**ARMM Framework** (AI Response Maturity Model) **created by:**

- **Andrei Cotaie**
- **Cristian Miron**
- **Filip Stojkovski**

The ARMM framework defines the capability levels, domain taxonomy, and action
vocabulary used throughout this project.

---

## Project Structure

```
mock-ai-soc/
  soc/
    __init__.py       Package init
    agent.py          SOCAgent - processes alerts via playbooks
    playbooks.py      PLAYBOOKS, alert descriptions, severity labels
    exporter.py       ARMMExporter - generates armm-toolkit evaluator JSON
  profiles/           SOC capability profiles (JSON)
  alerts/             Sample alert files (JSON arrays)
  output/             Generated reports (gitignored)
  cli.py              Command-line interface
  pipeline.py         Full pipeline: simulate + ARMM scoring
  CONTEXT.md          Technical context and extension guide
  README.md           This file
```
