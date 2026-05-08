# baseline.py — Captures a clean registry snapshot for integrity comparison
#
# Run this FIRST on a clean, trusted Windows system.
# It saves all monitored registry key values to registry_baseline.json
# and stores a SHA-256 hash of that file for tamper detection.
#
# Usage:
#   python baseline.py

import winreg
import json
import hashlib
import datetime
import os

# ─── MONITORED REGISTRY KEYS ─────────────────────────────────────────────────
# Format: "label": (hive_constant, "registry\\path")

MONITORED_KEYS = {
    "HKCU_Run": (
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run"
    ),
    "HKLM_Run": (
        winreg.HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\Run"
    ),
    "HKCU_RunOnce": (
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
    ),
    "HKLM_RunOnce": (
        winreg.HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
    ),
    "Defender_Policy": (
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows Defender"
    ),
    "UAC_Policy": (
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    ),
    "Winlogon": (
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    ),
    "Explorer_Run": (
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
    ),
    "Screensaver": (
        winreg.HKEY_CURRENT_USER,
        r"Control Panel\Desktop"
    ),
}

BASELINE_FILE = "registry_baseline.json"
HASH_FILE     = "baseline_hash.txt"

# ─── FUNCTIONS ────────────────────────────────────────────────────────────────

def read_key(hive, path):
    """Read all values from a registry key. Returns dict of {name: value}."""
    values = {}
    try:
        key = winreg.OpenKey(hive, path, 0, winreg.KEY_READ)
        i = 0
        while True:
            try:
                name, data, _ = winreg.EnumValue(key, i)
                values[name] = str(data)
                i += 1
            except OSError:
                break
        winreg.CloseKey(key)
    except FileNotFoundError:
        values["__status__"] = "KEY_NOT_FOUND"
    except PermissionError:
        values["__status__"] = "ACCESS_DENIED"
    return values


def capture_baseline():
    """Read all monitored keys and save to baseline JSON file."""
    snapshot = {
        "captured_at": datetime.datetime.now().isoformat(),
        "keys": {}
    }

    for label, (hive, path) in MONITORED_KEYS.items():
        snapshot["keys"][label] = {
            "path": path,
            "values": read_key(hive, path)
        }

    # Save baseline
    with open(BASELINE_FILE, "w") as f:
        json.dump(snapshot, f, indent=4)

    # Compute SHA-256 hash of the baseline file for integrity verification
    with open(BASELINE_FILE, "rb") as f:
        file_hash = hashlib.sha256(f.read()).hexdigest()
    with open(HASH_FILE, "w") as f:
        f.write(file_hash)

    print(f"[+] Baseline captured at: {snapshot['captured_at']}")
    print(f"[+] Saved to           : {BASELINE_FILE}")
    print(f"[+] Integrity hash     : {file_hash}")
    return snapshot


def verify_baseline_integrity():
    """Check if the baseline file has been tampered with since creation."""
    if not os.path.exists(BASELINE_FILE) or not os.path.exists(HASH_FILE):
        print("[!] Baseline or hash file missing.")
        return False

    with open(BASELINE_FILE, "rb") as f:
        current_hash = hashlib.sha256(f.read()).hexdigest()
    with open(HASH_FILE, "r") as f:
        saved_hash = f.read().strip()

    if current_hash == saved_hash:
        print("[+] Baseline integrity verified — file not tampered.")
        return True
    else:
        print("[!!!] WARNING: Baseline file hash mismatch — possible tampering!")
        return False


# ─── ENTRY POINT ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    capture_baseline()
