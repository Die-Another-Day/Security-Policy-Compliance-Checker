"""
Weighted compliance scoring engine.

Each check contributes weight based on its server-known severity
(critical=10, high=7, medium=4, low=2). The denominator is the FULL
canonical control set for the device's OS (see rules.checks_for_os):
a check that is missing from a submission earns no credit and is
counted as unevaluated, exactly like a check submitted with status
"unevaluated".

Only status "pass" earns credit. "warn", "error", "fail" and
"unevaluated" all earn 0 credit — a warning is a finding, not a
partial pass. (An earlier version of this module gave warn 50%
credit while its docstring said only pass earns credit; the code now
matches the docstring.)

Risk bands: >=90 Low, >=75 Medium, >=50 High, else Critical.
"""
from .rules import SEVERITY_WEIGHTS, checks_for_os

VALID_STATUSES = ("pass", "fail", "warn", "error", "unevaluated")


def _status_of(result):
    return result.status if hasattr(result, "status") else result["status"]


def _severity_of(result):
    return result.severity if hasattr(result, "severity") else result["severity"]


def _check_id_of(result):
    return result.check_id if hasattr(result, "check_id") else result["check_id"]


def score_results(results, os_type=None):
    """
    Score a list of check results.

    results: list of objects/dicts with .check_id/.severity/.status
    os_type: "linux" | "windows" | None. When given, the denominator is
        the full canonical set for that OS and any canonical check absent
        from `results` counts as unevaluated (0 credit). When None, the
        denominator is just the submitted results (legacy behaviour,
        kept for callers that score an arbitrary result list).

    Returns (overall_score: float 0-100, risk_level: str, counts: dict)
    where counts has keys pass/fail/warn/error/unevaluated/total.
    """
    counts = {"pass": 0, "fail": 0, "warn": 0, "error": 0, "unevaluated": 0, "total": 0}

    if os_type is not None:
        canonical = checks_for_os(os_type)
        by_id = {}
        for r in results:
            by_id[_check_id_of(r)] = r
        total_weight = 0
        earned_weight = 0
        for check in canonical:
            weight = SEVERITY_WEIGHTS.get(check["severity"], 1)
            total_weight += weight
            counts["total"] += 1
            submitted = by_id.get(check["check_id"])
            if submitted is None:
                counts["unevaluated"] += 1
                continue
            status = _status_of(submitted)
            if status in VALID_STATUSES:
                counts[status] += 1
            else:
                counts["unevaluated"] += 1
            if status == "pass":
                earned_weight += weight
        # Unknown (non-canonical) results are ignored here; the agent
        # router rejects them at submission time (422).
    else:
        total_weight = 0
        earned_weight = 0
        for r in results:
            weight = SEVERITY_WEIGHTS.get(_severity_of(r), 1)
            total_weight += weight
            counts["total"] += 1
            status = _status_of(r)
            if status in VALID_STATUSES:
                counts[status] += 1
            else:
                counts["unevaluated"] += 1
            if status == "pass":
                earned_weight += weight

    score = round((earned_weight / total_weight) * 100, 1) if total_weight else 0.0
    return score, risk_level_for_score(score), counts


def risk_level_for_score(score: float) -> str:
    if score >= 90:
        return "Low"
    if score >= 75:
        return "Medium"
    if score >= 50:
        return "High"
    return "Critical"
