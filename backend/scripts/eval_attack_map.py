"""Regression harness for the ATT&CK rule table (Phase 12).

Generates seeded, synthetic labelled sessions from behaviour templates and checks that the rules in
``app.services.attack_map`` recover exactly the techniques each template is *defined* to exhibit.

Honest scope: the labels are authored together with the rules, so this guards against regressions and
over-triggering (false techniques); it is NOT independent evidence of real-world mapping accuracy.

Usage:  python scripts/eval_attack_map.py [--sessions 200] [--seed 42]
"""
from __future__ import annotations

import argparse
import random
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.services.attack_map import RULES_RECONSTRUCT, techniques_for  # noqa: E402

CRED_READ = ("file_read", {"action": "read", "decoy_type": "credential_note"})
PLAIN_READ = ("file_read", {"action": "read", "decoy_type": "finance_document"})
LIST_DIR = ("file_enumeration", {"action": "enumerate"})
LOGIN_OK = ("auth_attempt", {"credential_evidence": 1.0, "metadata": {"success": True}})
CLOUD_OK = ("auth_attempt", {"credential_evidence": 1.0,
                             "metadata": {"source": "honey_account", "service": "cloud", "success": True}})
FAIL_BURST = ("auth_attempt", {"credential_evidence": 1.0, "metadata": {"success": False, "failed_attempts_5m": 7}})
FAIL_ONE = ("auth_attempt", {"credential_evidence": 1.0, "metadata": {"success": False, "failed_attempts_5m": 1}})
SSH_HOP = ("simulated_ssh", {})
SMB_HOP = ("simulated_smb", {})
DB_QUERY = ("database_query", {})
STAGE = ("bulk_copy", {})
UPLOAD = ("simulated_upload", {})
PROBE = ("endpoint_activity", {"metadata": {"source": "honey_endpoint"}})
CANARY = ("canary_trigger", {})
TAMPER = ("file_modify", {})
WIPE = ("file_delete", {})

TEMPLATES = {
    "insider_theft": ([LIST_DIR, PLAIN_READ, STAGE, UPLOAD], {"T1083", "T1005", "T1074", "T1041"}),
    "stolen_credential_lateral": ([CRED_READ, LOGIN_OK, SSH_HOP, DB_QUERY], {"T1005", "T1552.001", "T1078", "T1021.004", "T1213"}),
    "smb_pivot": ([LIST_DIR, SMB_HOP, PLAIN_READ], {"T1083", "T1021.002", "T1005"}),
    "web_recon": ([PROBE, PROBE, CANARY], {"T1595.002"}),
    "password_guessing": ([FAIL_BURST, FAIL_BURST, LOGIN_OK], {"T1110.001", "T1078"}),
    "single_typo": ([FAIL_ONE], set()),
    "cloud_key_abuse": ([CLOUD_OK], {"T1078", "T1078.004"}),
    "ransom_like": ([PLAIN_READ, TAMPER, WIPE], {"T1005", "T1565.001", "T1485"}),
    "canary_only": ([CANARY], set()),
}


def generate(sessions: int, seed: int):
    rng = random.Random(seed)
    names = sorted(TEMPLATES)
    for i in range(sessions):
        name = rng.choice(names)
        events, truth = TEMPLATES[name]
        events = list(events)
        for _ in range(rng.randint(0, 2)):      # unmapped noise must never add techniques
            events.insert(rng.randint(0, len(events)), CANARY)
        yield f"s{i:04d}", name, events, set(truth)


def evaluate(sessions: int = 200, seed: int = 42) -> dict:
    tp, fp, fn = Counter(), Counter(), Counter()
    exact = 0
    total = 0
    for _, _, events, truth in generate(sessions, seed):
        predicted = {r.technique_id for et, ev in events for r in techniques_for(et, ev, RULES_RECONSTRUCT)}
        total += 1
        exact += predicted == truth
        for t in predicted & truth:
            tp[t] += 1
        for t in predicted - truth:
            fp[t] += 1
        for t in truth - predicted:
            fn[t] += 1
    per = {}
    for t in sorted(set(tp) | set(fp) | set(fn)):
        p = tp[t] / (tp[t] + fp[t]) if tp[t] + fp[t] else 1.0
        r = tp[t] / (tp[t] + fn[t]) if tp[t] + fn[t] else 1.0
        per[t] = {"precision": round(p, 3), "recall": round(r, 3), "support": tp[t] + fn[t]}
    micro_p = sum(tp.values()) / max(1, sum(tp.values()) + sum(fp.values()))
    micro_r = sum(tp.values()) / max(1, sum(tp.values()) + sum(fn.values()))
    return {"sessions": total, "exact_match_rate": round(exact / total, 4),
            "micro_precision": round(micro_p, 4), "micro_recall": round(micro_r, 4), "per_technique": per}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--sessions", type=int, default=200)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    report = evaluate(args.sessions, args.seed)
    print(f"sessions={report['sessions']} exact={report['exact_match_rate']:.1%} "
          f"precision={report['micro_precision']:.1%} recall={report['micro_recall']:.1%}")
    for tech, row in report["per_technique"].items():
        print(f"  {tech:<10} P={row['precision']:.2f} R={row['recall']:.2f} n={row['support']}")
