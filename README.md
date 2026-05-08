# Windows Registry Change Monitoring System

A Python-based Blue Team toolkit that monitors sensitive Windows Registry keys for unauthorized or suspicious changes, detects malware-like behavior patterns, and generates structured change reports.

Built for educational and defensive security purposes as part of a cybersecurity project.

---

## What It Does

- Captures a clean **baseline snapshot** of critical registry keys
- **Polls monitored keys** at regular intervals to detect additions, deletions, and modifications
- **Classifies changes** by severity (HIGH / MEDIUM / LOW) using known malware behavior patterns
- **Logs all changes** with timestamps and full key paths
- **Generates a consolidated report** of all findings at the end of a session

---

## Project Structure

```
windows-registry-monitor/
│
├── baseline.py      # Step 1 — Capture clean registry snapshot
├── monitor.py       # Step 2 — Live polling and change detection
├── analyzer.py      # Step 3 — Malware pattern classification (imported by monitor.py)
├── reporter.py      # Step 4 — Final report generation
│
├── registry_baseline.json   # Created by baseline.py (auto-generated)
├── baseline_hash.txt        # SHA-256 hash of baseline for integrity check (auto-generated)
├── registry_changes.log     # Change log created by monitor.py (auto-generated)
└── registry_report.txt      # Final report created by reporter.py (auto-generated)
```

---

## Requirements

- **OS:** Windows 10 / Windows 11
- **Python:** 3.8 or above
- **Privileges:** Run as Administrator (required to read some HKEY_LOCAL_MACHINE paths)
- **Dependencies:** None — uses only Python standard library (`winreg`, `hashlib`, `json`, `datetime`)

> **Note:** This toolkit does not run on Linux or macOS. The `winreg` module is Windows-only.

---

## How to Use

### Step 1 — Capture Baseline

Run this **once** on a clean, trusted system state before any monitoring begins.

```bash
python baseline.py
```

This creates:
- `registry_baseline.json` — snapshot of all monitored registry keys
- `baseline_hash.txt` — SHA-256 hash of the baseline for tamper detection

---

### Step 2 — Start the Monitor

```bash
python monitor.py
```

- Runs an integrity check on startup (compares current state to baseline)
- Then polls all monitored keys every **60 seconds** (configurable in `monitor.py`)
- Prints alerts to the console and writes all changes to `registry_changes.log`
- Stop with `Ctrl+C`

---

### Step 3 — Generate the Report

After stopping the monitor, run:

```bash
python reporter.py
```

This reads `registry_changes.log` and produces a structured report in `registry_report.txt`, grouped by severity.

---

## Monitored Registry Keys

| Label | Registry Path | Risk |
|---|---|---|
| HKCU_Run | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | Autorun persistence |
| HKLM_Run | `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` | Autorun persistence |
| HKCU_RunOnce | `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce` | One-time persistence |
| HKLM_RunOnce | `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce` | One-time persistence |
| Defender_Policy | `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` | Defense evasion |
| UAC_Policy | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` | Privilege escalation |
| Winlogon | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` | Shell hijacking |
| Explorer_Run | `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run` | Persistence |
| Screensaver | `HKCU\Control Panel\Desktop` | Screensaver persistence |

---

## Severity Levels

| Level | Meaning |
|---|---|
| **HIGH** | Matches a known malware behavior pattern (e.g., Defender disabled, new autorun entry) |
| **MEDIUM** | Change in a high-risk key with no specific pattern match |
| **LOW** | Change in a monitored key outside the high-risk list |

---

## Sample Output

**Monitor alert — new autorun entry detected:**
```
[2024-11-15T14:32:07] [HIGH] HKCU_Run | Software\Microsoft\Windows\CurrentVersion\Run
  | ADDED | Value: TestMalware | Old: None | New: C:\Users\User\AppData\malware.exe
  [!!!] MALWARE PATTERN MATCH — New autorun entry in HKCU\Run — review carefully
```

**Report summary:**
```
======================================================================
    WINDOWS REGISTRY CHANGE MONITORING — FINAL REPORT
======================================================================
  Report Generated : 2024-11-15 15:00:00
  Total Changes    : 3
  HIGH Severity    : 2
  MEDIUM Severity  : 1
  LOW Severity     : 0
======================================================================
```

---

## MITRE ATT&CK Coverage

| Technique | ID |
|---|---|
| Boot or Logon Autostart Execution: Registry Run Keys | T1547.001 |
| Impair Defenses: Disable or Modify Tools | T1562.001 |
| Modify Registry | T1112 |

---

## Ethical Disclaimer

This toolkit is built for **educational and defensive purposes only**.

- It does **not** modify, write, or delete any registry values
- It is a **detection-only** tool
- Only use it on systems you **own** or have **explicit permission** to monitor
- All test changes used during development were performed in an isolated virtual machine

---

## Future Enhancements

- Integration with Windows Event Log (Event ID 4657) for real-time detection
- HTML/PDF report export
- Automated email or Slack alerts for HIGH severity findings
- MITRE ATT&CK tag labeling per detected pattern
- GUI dashboard for live monitoring
