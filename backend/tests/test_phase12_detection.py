"""Phase 12: identity, allow-list, scoring config, feedback tuning, ATT&CK rules."""
from datetime import datetime, timedelta, timezone

import pytest

from app.services.allowlist import Entry, escape_fnmatch, find_match, validate_entry
from app.services.attack_map import RULES_RECONSTRUCT, RULES_SESSION, techniques_for
from app.services.feedback import suggest_weights
from app.services.identity import derive_actor_id
from app.services.scoring import confidence_score, severity_for
from app.services.scoring_config import DEFAULTS, validate_config

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)


def test_actor_derivation_priority_and_length():
    assert derive_actor_id(ip="203.0.113.7") == "ip:203.0.113.7"
    assert derive_actor_id(user="alice", host_id="ws-01", ip="1.1.1.1") == "user:alice@ws-01"
    assert derive_actor_id(host_id="fs-01") == "host:fs-01"
    assert derive_actor_id() == "unknown:telemetry"
    assert len(derive_actor_id(user="u" * 500, host_id="h" * 500)) <= 80
    assert " " not in derive_actor_id(user="a b;c", host_id="x")


def test_allowlist_matching_rules():
    entries = [Entry("1", "ip", "198.51.100.4"), Entry("2", "cidr", "10.20.0.0/16"),
               Entry("3", "process", "restic*"), Entry("4", "user", "svc-backup"),
               Entry("5", "actor", "ip:9.9.9.9", expires_at=NOW - timedelta(hours=1)),
               Entry("6", "user_agent", "internal-scanner/*", active=False)]
    assert find_match(entries, ip="198.51.100.4")["id"] == "1"
    assert find_match(entries, ip="10.20.30.40")["id"] == "2"
    assert find_match(entries, ip="10.21.0.1") is None
    assert find_match(entries, process="/usr/bin/restic")["id"] == "3"
    assert find_match(entries, user="SVC-Backup")["id"] == "4"
    assert find_match(entries, actor_id="ip:9.9.9.9", now=NOW) is None          # expired
    assert find_match(entries, user_agent="internal-scanner/1.0") is None        # inactive


def test_builtin_link_preview_agents_are_allowlisted():
    hit = find_match([], user_agent="Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)")
    assert hit and hit["builtin"]
    assert find_match([], user_agent="Mozilla/5.0 (X11; Linux x86_64)") is None
    assert find_match([], user_agent="Slackbot 1.0", include_builtin=False) is None


def test_allowlist_validation_and_escaping():
    assert validate_entry("ip", "2001:db8::1") == "2001:db8::1"
    assert validate_entry("cidr", "10.0.0.5/8") == "10.0.0.0/8"
    for kind, value in [("ip", "999.1.1.1"), ("cidr", "nope"), ("bogus", "x"), ("user_agent", "***")]:
        with pytest.raises(ValueError):
            validate_entry(kind, value)
    literal = "weird[agent]*"
    assert find_match([Entry("1", "user_agent", escape_fnmatch(literal))], user_agent=literal)
    assert find_match([Entry("1", "user_agent", escape_fnmatch(literal))], user_agent="weirdaagent") is None


def test_scoring_config_validation():
    assert validate_config({}) == {k: round(v, 4) for k, v in DEFAULTS.items()}
    ok = validate_config({"w_decoy": 0.4, "w_novelty": 0.2, "w_credential": 0.2, "w_progress": 0.2})
    assert ok["w_decoy"] == 0.4
    for bad in [{"w_decoy": 0.9}, {"high_threshold": 0.4, "medium_threshold": 0.6},
                {"benign_penalty": 1.5}, {"w_decoy": "abc"}]:
        with pytest.raises(ValueError):
            validate_config(bad)


def test_tunable_scoring_changes_outcome_and_defaults_unchanged():
    assert confidence_score(1, 1, 1, 1) == pytest.approx(1.0)
    assert confidence_score(1, 0, 0, 0) == pytest.approx(0.35)
    assert confidence_score(1, 0, 0, 0, weights={"w_decoy": 0.6}) == pytest.approx(0.6)
    assert confidence_score(1, 1, 1, 1, benign_allowlisted=True, weights={"benign_penalty": 0.9}) == pytest.approx(0.1)
    assert severity_for(0.7, high=0.7) == "high" and severity_for(0.8) == "high"


def _sample(verdict, d, n, u, p):
    return {"verdict": verdict, "factors": {"D": d, "N": n, "U": u, "P": p}}


def test_feedback_suggestion_needs_enough_labels():
    assert suggest_weights([_sample("true_positive", 1, 1, 1, 1)], DEFAULTS)["ready"] is False


def test_feedback_suggestion_upweights_discriminating_factor():
    samples = ([_sample("true_positive", 0.9, 0.5, 1.0, 0.6) for _ in range(5)]
               + [_sample("false_positive", 0.3, 0.5, 0.0, 0.0) for _ in range(5)])
    result = suggest_weights(samples, DEFAULTS)
    assert result["ready"] is True
    s = result["suggested"]
    assert sum(s.values()) == pytest.approx(1.0, abs=1e-6)
    assert s["w_credential"] > DEFAULTS["w_credential"]          # U separates TP from FP
    assert s["w_novelty"] < DEFAULTS["w_novelty"] + 1e-9 or s["w_novelty"] < s["w_credential"]
    validate_config({**DEFAULTS, **s})                           # suggestion must itself be valid


def test_attack_rules_preserve_legacy_and_add_real_world_mappings():
    ids = lambda t, e, rules=None: {r.technique_id for r in techniques_for(t, e, rules)}
    assert ids("file_read", {"action": "read", "decoy_type": "credential_note"}) == {"T1005", "T1552.001"}
    assert ids("file_enumeration", {}) == {"T1083"}
    assert ids("auth_attempt", {"credential_evidence": 1.0}) == {"T1078"}
    assert ids("simulated_ssh", {}) == {"T1021.004"}
    assert ids("endpoint_activity", {"metadata": {"source": "honey_endpoint"}}) == {"T1595.002"}
    assert ids("file_modify", {}) == {"T1565.001"} and ids("file_delete", {}) == {"T1485"}
    failed = {"credential_evidence": 1.0, "metadata": {"success": False, "failed_attempts_5m": 6}}
    assert ids("auth_attempt", failed) == {"T1110.001"}           # not mislabelled as a valid account
    assert ids("auth_attempt", {"credential_evidence": 1.0, "metadata": {"success": False, "failed_attempts_5m": 1}}) == set()
    cloud = {"credential_evidence": 1.0, "metadata": {"source": "honey_account", "service": "cloud", "success": True}}
    assert ids("auth_attempt", cloud) == {"T1078", "T1078.004"}
    assert ids("canary_trigger", {}) == set()                      # no technique is claimed without evidence
    assert len({r.technique_id for r in RULES_RECONSTRUCT}) == len(RULES_RECONSTRUCT)
    assert ids("auth_attempt", {"credential_evidence": 1.0}, RULES_SESSION) == {"T1078"}


def test_attack_map_regression_harness_is_exact_and_deterministic():
    import importlib.util, pathlib
    path = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "eval_attack_map.py"
    spec = importlib.util.spec_from_file_location("eval_attack_map", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    report = module.evaluate(300, 7)
    assert report["exact_match_rate"] == 1.0 and report["micro_precision"] == 1.0
    assert module.evaluate(300, 7) == report
