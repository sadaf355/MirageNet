"""Tunable scoring weights and thresholds, persisted in ``app_settings`` (Phase 12)."""
from __future__ import annotations

from datetime import datetime, timezone

DEFAULTS: dict[str, float] = {
    "w_decoy": 0.35, "w_novelty": 0.25, "w_credential": 0.20, "w_progress": 0.20,
    "benign_penalty": 0.40, "high_threshold": 0.80, "medium_threshold": 0.50, "rotate_threshold": 0.80,
}
KEY = "scoring"


def validate_config(raw: dict) -> dict[str, float]:
    cfg = {**DEFAULTS}
    for name in DEFAULTS:
        if name in raw and raw[name] is not None:
            try:
                cfg[name] = float(raw[name])
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{name} must be a number") from exc
    for name, value in cfg.items():
        if not 0.0 <= value <= 1.0:
            raise ValueError(f"{name} must be between 0 and 1")
    total = cfg["w_decoy"] + cfg["w_novelty"] + cfg["w_credential"] + cfg["w_progress"]
    if abs(total - 1.0) > 0.01:
        raise ValueError(f"weights must sum to 1.0 (got {total:.3f})")
    if not 0.0 < cfg["medium_threshold"] < cfg["high_threshold"] <= 1.0:
        raise ValueError("thresholds must satisfy 0 < medium < high <= 1")
    return {k: round(v, 4) for k, v in cfg.items()}


def get_scoring_config(db) -> dict[str, float]:
    from app.models import AppSetting

    row = db.get(AppSetting, KEY)
    if row is None:
        return dict(DEFAULTS)
    try:
        return validate_config(row.value or {})
    except ValueError:
        return dict(DEFAULTS)  # never let a bad stored value break detection


def set_scoring_config(db, raw: dict, updated_by: str) -> dict[str, float]:
    from app.models import AppSetting

    cfg = validate_config(raw)
    row = db.get(AppSetting, KEY)
    if row is None:
        db.add(AppSetting(key=KEY, value=cfg, updated_at=datetime.now(timezone.utc), updated_by=updated_by))
    else:
        row.value, row.updated_at, row.updated_by = cfg, datetime.now(timezone.utc), updated_by
    db.commit()
    return cfg


def reset_scoring_config(db) -> dict[str, float]:
    return set_scoring_config(db, dict(DEFAULTS), "reset")
