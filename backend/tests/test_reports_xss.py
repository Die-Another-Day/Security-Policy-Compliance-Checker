"""XSS tests for the HTML report builder (C9).

Agent-supplied strings (device name/hostname, check titles, categories,
expected/actual values, remediations, references) must never reach the
HTML output unescaped. The PDF builder is intentionally not covered here:
fpdf2 writes literal text into the PDF stream and never interprets markup.
"""
import datetime
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.reports import build_html_report  # noqa: E402

SCRIPT = "<script>alert(1)</script>"
IMG_ONERROR = '<img src=x onerror="alert(2)">'
QUOTE_BREAKOUT = '"><svg onload=alert(3)>'

PAYLOADS = [SCRIPT, IMG_ONERROR, QUOTE_BREAKOUT]


def _make_scan(results):
    return SimpleNamespace(
        id="scan-123",
        started_at=datetime.datetime(2026, 12, 4, 10, 0, 0),
        overall_score=75,
        risk_level="Medium",
        passed_checks=1,
        total_checks=2,
        results=results,
    )


def _make_result(**overrides):
    data = dict(
        category="Authentication",
        check_id="AUTH-01",
        title="Password complexity policy",
        severity="high",
        status="fail",
        expected="min length 12",
        actual="min length 6",
        remediation="Set a stronger password policy.",
        reference="CIS 5.4.1",
    )
    data.update(overrides)
    return SimpleNamespace(**data)


def _make_device(**overrides):
    data = dict(
        id="DEV-001",
        name="Finance Laptop 04",
        os_type="linux",
        hostname="finance-laptop",
    )
    data.update(overrides)
    return SimpleNamespace(**data)


def _assert_no_unescaped_payload(html_out, escaped_fragments=()):
    for payload in PAYLOADS:
        assert payload not in html_out, f"unescaped payload in report: {payload!r}"
    # Escaped forms of the payloads that were rendered must still be present
    # (data is shown, not dropped).
    for fragment in escaped_fragments:
        assert fragment in html_out, f"escaped payload missing: {fragment!r}"


def test_device_name_and_hostname_escaped():
    scan = _make_scan([_make_result()])
    device = _make_device(name=SCRIPT, hostname=IMG_ONERROR)
    html_out = build_html_report(scan, device)
    _assert_no_unescaped_payload(
        html_out,
        ["&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;img src=x onerror="],
    )


def test_check_title_remediation_expected_actual_reference_escaped():
    result = _make_result(
        title=SCRIPT,
        remediation=IMG_ONERROR,
        expected=QUOTE_BREAKOUT,
        actual=SCRIPT,
        reference=IMG_ONERROR,
    )
    html_out = build_html_report(_make_scan([result]), _make_device())
    _assert_no_unescaped_payload(
        html_out,
        ["&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;img src=x onerror=",
         "&quot;&gt;&lt;svg onload=alert(3)&gt;"],
    )


def test_category_and_check_id_escaped():
    result = _make_result(category=SCRIPT, check_id=IMG_ONERROR)
    html_out = build_html_report(_make_scan([result]), _make_device())
    _assert_no_unescaped_payload(html_out)


def test_severity_and_status_escaped():
    result = _make_result(severity=SCRIPT, status=IMG_ONERROR)
    html_out = build_html_report(_make_scan([result]), _make_device())
    _assert_no_unescaped_payload(
        html_out,
        ["&lt;Script&gt;Alert(1)&lt;/Script&gt;", "&lt;img src=x onerror="],
    )


def test_multiple_results_all_escaped():
    results = [
        _make_result(title=SCRIPT, check_id="AUTH-01"),
        _make_result(title=IMG_ONERROR, remediation=QUOTE_BREAKOUT, check_id="AUTH-02"),
    ]
    html_out = build_html_report(_make_scan(results), _make_device(name=QUOTE_BREAKOUT))
    _assert_no_unescaped_payload(
        html_out,
        ["&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;img src=x onerror=",
         "&quot;&gt;&lt;svg onload=alert(3)&gt;"],
    )


def test_clean_values_still_render():
    html_out = build_html_report(_make_scan([_make_result()]), _make_device())
    assert "Finance Laptop 04" in html_out
    assert "Password complexity policy" in html_out
    assert "Set a stronger password policy." in html_out
    assert "CIS 5.4.1" in html_out
    assert "<script>" not in html_out
