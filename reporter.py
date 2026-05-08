# reporter.py — Generates a consolidated registry change report from logs
#
# Run this after stopping monitor.py to get a structured summary
# of all detected registry changes, grouped by severity.
#
# Usage:
#   python reporter.py

import datetime
import os

LOG_FILE    = "registry_changes.log"
REPORT_FILE = "registry_report.txt"

# ─── FUNCTIONS ────────────────────────────────────────────────────────────────

def parse_log():
    """
    Read the log file and group entries by severity.
    Returns a dict: { "HIGH": [...], "MEDIUM": [...], "LOW": [...] }
    """
    entries = {"HIGH": [], "MEDIUM": [], "LOW": []}

    if not os.path.exists(LOG_FILE):
        print(f"[!] Log file '{LOG_FILE}' not found. Run monitor.py first.")
        return entries

    with open(LOG_FILE, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            for sev in ["HIGH", "MEDIUM", "LOW"]:
                if f"[{sev}]" in line:
                    entries[sev].append(line)
                    break

    return entries


def generate_report():
    """Build and write the final report file."""
    entries = parse_log()
    total   = sum(len(v) for v in entries.values())
    now     = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = []
    lines.append("=" * 70)
    lines.append("    WINDOWS REGISTRY CHANGE MONITORING — FINAL REPORT")
    lines.append("=" * 70)
    lines.append(f"  Report Generated : {now}")
    lines.append(f"  Log File         : {LOG_FILE}")
    lines.append(f"  Total Changes    : {total}")
    lines.append(f"  HIGH Severity    : {len(entries['HIGH'])}")
    lines.append(f"  MEDIUM Severity  : {len(entries['MEDIUM'])}")
    lines.append(f"  LOW Severity     : {len(entries['LOW'])}")
    lines.append("=" * 70)

    if total == 0:
        lines.append("\n  No changes detected during the monitoring session.")
    else:
        for sev in ["HIGH", "MEDIUM", "LOW"]:
            if entries[sev]:
                lines.append(f"\n[{sev} SEVERITY FINDINGS]")
                lines.append("-" * 50)
                for entry in entries[sev]:
                    lines.append(f"  {entry}")

    lines.append("\n" + "=" * 70)
    lines.append("  END OF REPORT")
    lines.append("=" * 70)

    report_text = "\n".join(lines)

    # Print to console
    print(report_text)

    # Save to file
    with open(REPORT_FILE, "w") as f:
        f.write(report_text)

    print(f"\n[+] Report saved to: {REPORT_FILE}")


# ─── ENTRY POINT ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    generate_report()
