"""Single source of truth for event -> MITRE ATT&CK technique rules.

LEGACY_RECONSTRUCT mirrors the rules that previously lived inline in routers/incidents.py so existing
scenario ground truth is unchanged. REAL_WORLD adds rules for the Phase 11 sensors. Each predicate takes
``(event_type, evidence)``; a rule only fires on observable facts, never on guesses.
"""
from __future__ import annotations

from collections import namedtuple

Rule = namedtuple("Rule", "technique_id name tactic predicate")


def _meta(evidence: dict) -> dict:
    return (evidence or {}).get("metadata") or {}


def _ev(evidence: dict, key: str, default=None):
    return (evidence or {}).get(key, default)


def _credential_decoy(evidence: dict) -> bool:
    return ("credential" in str(_ev(evidence, "decoy_type", "")).lower()
            or "credential" in str(_ev(evidence, "decoy_name", "")).lower())


T1083 = Rule("T1083", "File and Directory Discovery", "Discovery",
             lambda t, e: t == "file_enumeration" or (t == "file_read" and _ev(e, "action") == "enumerate"))
T1005 = Rule("T1005", "Data from Local System", "Collection",
             lambda t, e: t == "file_read" and _ev(e, "action") in {"read", "copy"})
T1552_001 = Rule("T1552.001", "Credentials In Files", "Credential Access",
                 lambda t, e: t == "file_read" and _credential_decoy(e))
T1078 = Rule("T1078", "Valid Accounts", "Defense Evasion / Persistence",
             lambda t, e: t == "auth_attempt" and bool(_ev(e, "credential_evidence")) and _meta(e).get("success") is not False)
T1021_002 = Rule("T1021.002", "SMB/Windows Admin Shares", "Lateral Movement", lambda t, e: t == "simulated_smb")
T1021_004 = Rule("T1021.004", "SSH", "Lateral Movement", lambda t, e: t == "simulated_ssh")
T1213 = Rule("T1213", "Data from Information Repositories", "Collection", lambda t, e: t == "database_query")
T1074 = Rule("T1074", "Data Staged", "Collection", lambda t, e: t == "bulk_copy")
T1041 = Rule("T1041", "Exfiltration Over C2 Channel", "Exfiltration", lambda t, e: t == "simulated_upload")

# ---- Phase 11 real-sensor rules -------------------------------------------------------------
T1595_002 = Rule("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance",
                 lambda t, e: t == "endpoint_activity" and _meta(e).get("source") == "honey_endpoint")
T1078_004 = Rule("T1078.004", "Valid Accounts: Cloud Accounts", "Defense Evasion / Persistence",
                 lambda t, e: t == "auth_attempt" and _meta(e).get("source") == "honey_account"
                 and _meta(e).get("service") == "cloud" and _meta(e).get("success") is True)
T1110_001 = Rule("T1110.001", "Brute Force: Password Guessing", "Credential Access",
                 lambda t, e: t == "auth_attempt" and _meta(e).get("success") is False
                 and int(_meta(e).get("failed_attempts_5m", 0) or 0) >= 5)
T1565_001 = Rule("T1565.001", "Data Manipulation: Stored Data Manipulation", "Impact",
                 lambda t, e: t == "file_modify")
T1485 = Rule("T1485", "Data Destruction", "Impact", lambda t, e: t == "file_delete")

LEGACY_RECONSTRUCT = [T1083, T1005, T1552_001, T1078, T1021_002, T1021_004, T1213, T1074, T1041]
# The incremental session builder historically used slightly broader predicates; keep them verbatim.
S_T1552_001 = Rule("T1552.001", "Credentials In Files", "Credential Access",
                   lambda t, e: t == "file_read" and "credential" in str(_ev(e, "decoy_type", "")).lower())
S_T1078 = Rule("T1078", "Valid Accounts", "Defense Evasion / Persistence",
               lambda t, e: (t == "auth_attempt" or bool(_ev(e, "credential_evidence"))) and _meta(e).get("success") is not False)
LEGACY_SESSION = [S_T1552_001, S_T1078, T1021_004]
REAL_WORLD = [T1595_002, T1078_004, T1110_001, T1565_001, T1485]

RULES_RECONSTRUCT = LEGACY_RECONSTRUCT + REAL_WORLD
RULES_SESSION = LEGACY_SESSION + REAL_WORLD
TACTIC_BY_ID = {r.technique_id: r.tactic for r in RULES_RECONSTRUCT}


def techniques_for(event_type: str, evidence: dict, rules=None) -> list[Rule]:
    return [r for r in (rules or RULES_RECONSTRUCT) if r.predicate(event_type, evidence or {})]


def as_event_rules(rules):
    """Adapt rules to the ``(technique_id, name, predicate(event))`` shape used by the incident builders."""
    return [(r.technique_id, r.name, (lambda p: lambda e: bool(p(e.event_type, e.evidence or {})))(r.predicate))
            for r in rules]
