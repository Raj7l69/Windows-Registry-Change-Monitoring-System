# monitor.py — Polls registry keys and detects changes in real time
#
# Loads the baseline created by baseline.py, then polls all monitored
# registry keys every N seconds. Any addition, modification, or deletion
# is logged and passed to the analyzer for severity classification.
#
# Usage:
#   python monitor.py
#
# Stop with: Ctrl+C

import winreg
import json
import time
import datetime
from baseline import MONITORED_KEYS, read_key, BASELINE_FILE
from analyzer import analyze_change

LOG_FILE      = "registry_changes.log"
POLL_INTERVAL = 60   # seconds between each scan — change as needed

# ─── FUNCTIONS ────────────────────────────────────────────────────────────────

def load_baseline():
    """Load the saved baseline snapshot into memory."""
    try:
        with open(BASELINE_FILE, "r") as f:
            data = json.load(f)
        # Flatten to: { label: { value_name: value } }
        return {label: entry["values"] for label, entry in data["keys"].items()}
    except FileNotFoundError:
        print("[!] Baseline not found. Run baseline.py first.")
        exit(1)


def get_current_state():
    """Read all monitored registry keys and return current state."""
    state = {}
    for label, (hive, path) in MONITORED_KEYS.items():
        state[label] = read_key(hive, path)
    return state


def compare_states(old, new, label):
    """
    Compare old and new state for a given label.
    Returns a list of detected changes (dicts).
    """
    changes   = []
    old_vals  = old.get(label, {})
    new_vals  = new.get(label, {})

    # Detect added or modified values
    for key, val in new_vals.items():
        if key == "__status__":
            continue
        if key not in old_vals:
            changes.append({
                "type": "ADDED",
                "key":  key,
                "old":  None,
                "new":  val
            })
        elif old_vals[key] != val:
            changes.append({
                "type": "MODIFIED",
                "key":  key,
                "old":  old_vals[key],
                "new":  val
            })

    # Detect deleted values
    for key in old_vals:
        if key == "__status__":
            continue
        if key not in new_vals:
            changes.append({
                "type": "DELETED",
                "key":  key,
                "old":  old_vals[key],
                "new":  None
            })

    return changes


def log_change(label, path, change, severity):
    """Write a change entry to the log file and print to console."""
    ts   = datetime.datetime.now().isoformat()
    line = (
        f"[{ts}] [{severity}] {label} | {path} | "
        f"{change['type']} | Value: {change['key']} | "
        f"Old: {change['old']} | New: {change['new']}"
    )
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")
    print(line)


def integrity_check(baseline):
    """
    On startup, compare baseline against current live state.
    Flags anything that changed while the monitor was not running.
    """
    print("\n[*] Running integrity check against baseline...")
    current = get_current_state()
    found   = False

    for label, (_, path) in MONITORED_KEYS.items():
        changes = compare_states(baseline, current, label)
        for change in changes:
            found    = True
            severity = analyze_change(label, change)
            print(f"  [!] Mismatch in {label}: {change['type']} | "
                  f"Value: {change['key']} | Old: {change['old']} | New: {change['new']}")
            log_change(label, path, change, severity)

    if not found:
        print("[+] Integrity check passed — no changes from baseline.\n")
    else:
        print()


def run_monitor():
    """Main monitoring loop."""
    print("[*] Registry monitor started. Press Ctrl+C to stop.")
    print(f"[*] Poll interval: {POLL_INTERVAL} seconds")
    print(f"[*] Log file     : {LOG_FILE}\n")

    baseline = load_baseline()
    integrity_check(baseline)

    previous = get_current_state()

    while True:
        time.sleep(POLL_INTERVAL)
        print(f"[*] Scanning... {datetime.datetime.now().strftime('%H:%M:%S')}")
        current = get_current_state()

        for label, (_, path) in MONITORED_KEYS.items():
            changes = compare_states(previous, current, label)
            for change in changes:
                severity = analyze_change(label, change)
                log_change(label, path, change, severity)

        previous = current


# ─── ENTRY POINT ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    try:
        run_monitor()
    except KeyboardInterrupt:
        print("\n[*] Monitor stopped by user.")
        print(f"[*] Log saved to: {LOG_FILE}")
