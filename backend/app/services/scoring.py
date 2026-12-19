DEFAULT_WEIGHTS = {"w_decoy": .35, "w_novelty": .25, "w_credential": .20, "w_progress": .20, "benign_penalty": .40}


def confidence_score(decoy_sensitivity: float, actor_novelty: float,
                     credential_evidence: float, breadcrumb_progress: float,
                     benign_allowlisted: bool = False, weights: dict | None = None) -> float:
    """PRD baseline: C0=.35D+.25N+.20U+.20P; benign adjustment=.40*Ib. Weights are tunable (Phase 12)."""
    values = [decoy_sensitivity, actor_novelty, credential_evidence, breadcrumb_progress]
    if any(v < 0 or v > 1 for v in values):
        raise ValueError("All score inputs must be between 0 and 1")
    w = {**DEFAULT_WEIGHTS, **(weights or {})}
    base = (w["w_decoy"] * decoy_sensitivity + w["w_novelty"] * actor_novelty
            + w["w_credential"] * credential_evidence + w["w_progress"] * breadcrumb_progress)
    return max(0.0, min(1.0, base - (w["benign_penalty"] if benign_allowlisted else 0.0)))


def severity_for(confidence: float, high: float = .8, medium: float = .5) -> str:
    if confidence >= high:
        return "high"
    if confidence >= medium:
        return "medium"
    return "low"
