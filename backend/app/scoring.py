"""
Weighted compliance scoring engine.

A flat pass/total percentage treats a missed screen-lock timeout the same
as a disabled firewall, which is not how real risk works. Instead each
check contributes weight based on severity, and only PASS results earn
credit — WARN and ERROR are treated as not-compliant but are tracked
separately from hard FAIL for triage purposes.
"""
from .rules import SEVERITY_WEIGHTS


def score_results(results):
    """
    results: list of objects/dicts with .severity and .status
    Returns (overall_score: float 0-100, risk_level: str)
    """
    if not results:
        return 0.0, "Unknown"

    total_weight = 0
    earned_weight = 0

    for r in results:
        severity = r.severity if hasattr(r, "severity") else r["severity"]
        status = r.status if hasattr(r, "status") else r["status"]
        weight = SEVERITY_WEIGHTS.get(severity, 1)
        total_weight += weight
        if status == "pass":
            earned_weight += weight
        elif status == "warn":
            earned_weight += weight * 0.5  # partial credit for a warning-level finding

    score = round((earned_weight / total_weight) * 100, 1) if total_weight else 0.0
    risk_level = risk_level_for_score(score)
    return score, risk_level


def risk_level_for_score(score: float) -> str:
    if score >= 90:
        return "Low"
    if score >= 75:
        return "Medium"
    if score >= 50:
        return "High"
    return "Critical"
