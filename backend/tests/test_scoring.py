"""Scoring engine: only 'pass' earns credit; denominator is the full
canonical set for the device's OS; counts include unevaluated."""
from app.rules import SEVERITY_WEIGHTS, checks_for_os
from app.scoring import risk_level_for_score, score_results


def _result(check_id, severity, status):
    return {"check_id": check_id, "severity": severity, "status": status}


def test_all_pass_is_100_low():
    results = [_result(c["check_id"], c["severity"], "pass") for c in checks_for_os("linux")]
    score, risk, counts = score_results(results, os_type="linux")
    assert score == 100.0
    assert risk == "Low"
    assert counts == {"pass": 31, "fail": 0, "warn": 0, "error": 0, "unevaluated": 0, "total": 31}


def test_warn_earns_zero_credit():
    # One critical check warned: score must drop by exactly its weight.
    results = []
    for c in checks_for_os("linux"):
        status = "warn" if c["check_id"] == "AUTH-04" else "pass"  # AUTH-04 is critical (10)
        results.append(_result(c["check_id"], c["severity"], status))
    total = sum(SEVERITY_WEIGHTS[c["severity"]] for c in checks_for_os("linux"))
    score, risk, counts = score_results(results, os_type="linux")
    assert score == round((total - 10) / total * 100, 1)
    assert counts["warn"] == 1
    assert counts["pass"] == 30


def test_error_fail_and_unevaluated_all_earn_zero():
    results = []
    for c in checks_for_os("windows"):
        results.append(_result(c["check_id"], c["severity"], "pass"))
    results[0]["status"] = "fail"
    results[1]["status"] = "error"
    results[2]["status"] = "unevaluated"
    score, risk, counts = score_results(results, os_type="windows")
    # Only 3 checks lose credit; all non-pass statuses cost their weight.
    lost = sum(SEVERITY_WEIGHTS[results[i]["severity"]] for i in (0, 1, 2))
    total = sum(SEVERITY_WEIGHTS[c["severity"]] for c in checks_for_os("windows"))
    assert score == round((total - lost) / total * 100, 1)
    assert counts == {"pass": 28, "fail": 1, "warn": 0, "error": 1, "unevaluated": 1, "total": 31}


def test_missing_canonical_check_counts_as_unevaluated():
    # Submit only 30 of 31: the missing one is unevaluated, 0 credit,
    # and the denominator still covers the full canonical set.
    canonical = checks_for_os("linux")
    results = [_result(c["check_id"], c["severity"], "pass") for c in canonical[:-1]]
    score, risk, counts = score_results(results, os_type="linux")
    total = sum(SEVERITY_WEIGHTS[c["severity"]] for c in canonical)
    assert counts["unevaluated"] == 1
    assert counts["total"] == 31
    assert score == round((total - SEVERITY_WEIGHTS[canonical[-1]["severity"]]) / total * 100, 1)


def test_empty_submission_scores_zero_critical():
    score, risk, counts = score_results([], os_type="linux")
    assert score == 0.0
    assert risk == "Critical"
    assert counts["unevaluated"] == 31
    assert counts["total"] == 31


def test_risk_bands():
    assert risk_level_for_score(100.0) == "Low"
    assert risk_level_for_score(90.0) == "Low"
    assert risk_level_for_score(89.9) == "Medium"
    assert risk_level_for_score(75.0) == "Medium"
    assert risk_level_for_score(74.9) == "High"
    assert risk_level_for_score(50.0) == "High"
    assert risk_level_for_score(49.9) == "Critical"
    assert risk_level_for_score(0.0) == "Critical"


def test_scoring_without_os_uses_submitted_results_only():
    results = [_result("X-1", "critical", "pass"), _result("X-2", "critical", "warn")]
    score, risk, counts = score_results(results)
    assert score == 50.0  # warn earns 0 even without an OS denominator
    assert counts == {"pass": 1, "fail": 0, "warn": 1, "error": 0, "unevaluated": 0, "total": 2}
