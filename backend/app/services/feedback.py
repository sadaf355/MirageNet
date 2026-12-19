"""Turn analyst true/false-positive verdicts into an advisory weight suggestion (Phase 12).

The suggestion is deterministic and explainable: a factor that is higher on confirmed alerts than on
false positives is up-weighted, the opposite is down-weighted, then weights are re-normalised.
It never changes live settings by itself.
"""
from __future__ import annotations

FACTOR_KEYS = (("D", "w_decoy"), ("N", "w_novelty"), ("U", "w_credential"), ("P", "w_progress"))
NEGATIVE = {"false_positive", "benign_expected"}
MIN_SAMPLES, MIN_PER_CLASS = 10, 3


def _mean(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def suggest_weights(samples: list[dict], current: dict[str, float]) -> dict:
    positives = [s for s in samples if s.get("verdict") == "true_positive"]
    negatives = [s for s in samples if s.get("verdict") in NEGATIVE]
    if len(samples) < MIN_SAMPLES or len(positives) < MIN_PER_CLASS or len(negatives) < MIN_PER_CLASS:
        return {"ready": False, "samples": len(samples), "true_positive": len(positives),
                "false_positive": len(negatives),
                "reason": f"Need at least {MIN_SAMPLES} labelled alerts with {MIN_PER_CLASS}+ of each verdict."}
    stats, raw = {}, {}
    for factor, weight_key in FACTOR_KEYS:
        tp = _mean([float(s.get("factors", {}).get(factor, 0.0)) for s in positives])
        fp = _mean([float(s.get("factors", {}).get(factor, 0.0)) for s in negatives])
        lift = tp - fp
        stats[factor] = {"mean_true_positive": round(tp, 4), "mean_false_positive": round(fp, 4), "lift": round(lift, 4)}
        raw[weight_key] = max(0.05, current[weight_key] * (1.0 + 0.5 * lift))
    total = sum(raw.values())
    suggested = {k: round(v / total, 4) for k, v in raw.items()}
    drift = round(1.0 - sum(suggested.values()), 4)
    biggest = max(suggested, key=suggested.get)
    suggested[biggest] = round(suggested[biggest] + drift, 4)
    return {"ready": True, "samples": len(samples), "true_positive": len(positives),
            "false_positive": len(negatives), "current": {k: current[k] for k in suggested},
            "suggested": suggested, "stats": stats,
            "note": "Advisory only. Review, then apply with PUT /api/settings/scoring."}
