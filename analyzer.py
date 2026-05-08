# analyzer.py — Classifies registry changes by malware behavior patterns
#
# This module is imported by monitor.py.
# It compares each detected change against a known malware behavior dictionary
# and returns a severity level: HIGH / MEDIUM / LOW
#
# Pattern source: MITRE ATT&CK techniques T1547.001, T1562.001, T1112

# ─── MALWARE BEHAVIOR PATTERNS ───────────────────────────────────────────────
#
# Format:
#   "registry_label": {
#       "value_name": ("malicious_value_or_None", "human description")
#   }
#
# Use None as malicious_value to flag ANY change to that value name.
# Use "__any__" as value_name to flag ANY new addition to that key.

MALWARE_PATTERNS = {

    # --- Windows Defender disable keys ---
    "Defender_Policy": {
        "DisableAntiSpyware":           ("1", "Windows Defender AntiSpyware disabled"),
        "DisableRealtimeMonitoring":    ("1", "Defender real-time monitoring disabled"),
        "DisableAntiVirus":             ("1", "Windows Defender AntiVirus disabled"),
        "DisableBehaviorMonitoring":    ("1", "Defender behavior monitoring disabled"),
        "DisableOnAccessProtection":    ("1", "Defender on-access protection disabled"),
        "DisableIOAVProtection":        ("1", "Defender IOAV protection disabled"),
    },

    # --- UAC bypass and privilege escalation ---
    "UAC_Policy": {
        "EnableLUA":                    ("0", "UAC completely disabled — privilege escalation risk"),
        "ConsentPromptBehaviorAdmin":   ("0", "UAC prompt bypassed for admins"),
        "PromptOnSecureDesktop":        ("0", "UAC secure desktop prompt disabled"),
    },

    # --- Shell and logon hijacking ---
    "Winlogon": {
        "Shell":     (None, "Shell replacement detected — may indicate rootkit or persistence"),
        "Userinit":  (None, "Userinit path modified — possible malware persistence"),
    },

    # --- Autorun persistence — HKCU (current user) ---
    "HKCU_Run": {
        "__any__": (None, "New autorun entry added in HKCU\\Run — review carefully"),
    },

    # --- Autorun persistence — HKLM (all users, higher risk) ---
    "HKLM_Run": {
        "__any__": (None, "New autorun entry added in HKLM\\Run — high persistence risk"),
    },

    # --- RunOnce persistence ---
    "HKCU_RunOnce": {
        "__any__": (None, "New RunOnce entry in HKCU — one-time execution on next login"),
    },
    "HKLM_RunOnce": {
        "__any__": (None, "New RunOnce entry in HKLM — one-time execution on next login"),
    },

    # --- Screensaver persistence vector ---
    "Screensaver": {
        "SCRNSAVE.EXE": (None, "Screensaver executable path changed — known persistence vector"),
    },
}

# Keys that are HIGH risk regardless of specific pattern match
HIGH_RISK_LABELS = {
    "HKLM_Run",
    "HKLM_RunOnce",
    "Winlogon",
    "UAC_Policy",
    "Defender_Policy",
}

# ─── FUNCTIONS ────────────────────────────────────────────────────────────────

def analyze_change(label, change):
    """
    Analyze a single registry change and return its severity.

    Parameters:
        label  (str) : Registry key label (from MONITORED_KEYS)
        change (dict): { type, key, old, new }

    Returns:
        str: "HIGH" | "MEDIUM" | "LOW"
    """
    value_name  = change.get("key", "")
    new_value   = str(change.get("new", ""))
    change_type = change.get("type", "")

    if label in MALWARE_PATTERNS:
        patterns = MALWARE_PATTERNS[label]

        # Wildcard — any new addition to this key is suspicious
        if "__any__" in patterns and change_type == "ADDED":
            _, desc = patterns["__any__"]
            print(f"  [!!!] MALWARE PATTERN MATCH — {desc}")
            return "HIGH"

        # Specific value name match
        if value_name in patterns:
            expected_val, desc = patterns[value_name]
            # Match if expected is None (any change) or value matches
            if expected_val is None or new_value == expected_val:
                print(f"  [!!!] MALWARE PATTERN MATCH — {desc}")
                return "HIGH"

    # High-risk key modified but no specific pattern matched
    if label in HIGH_RISK_LABELS:
        return "MEDIUM"

    return "LOW"
