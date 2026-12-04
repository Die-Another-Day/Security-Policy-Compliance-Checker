"""Canonical registry (control set v2.0.0) and scan-submission enforcement."""
from app.rules import (
    CONTROL_SET_VERSION,
    CHECKS,
    CHECKS_BY_ID,
    canonical_ids_for_os,
    checks_for_os,
)
from .conftest import agent_headers, canonical_scan_payload


def test_control_set_version():
    assert CONTROL_SET_VERSION == "2.0.0"


def test_each_os_has_31_controls():
    assert len(checks_for_os("linux")) == 31
    assert len(checks_for_os("windows")) == 31
    assert len(CHECKS) == 34  # 31 shared/overlapping + 3 OS-specific per side


def test_os_field_values():
    assert all(c["os"] in ("linux", "windows", "both") for c in CHECKS)
    assert {c["check_id"] for c in CHECKS if c["os"] == "linux"} == {"NET-03", "NET-04", "AUTH-06"}
    assert {c["check_id"] for c in CHECKS if c["os"] == "windows"} == {"NET-07", "NET-08", "AUTH-11"}


def test_windows_only_checks_defined():
    assert "NET-07" in canonical_ids_for_os("windows")
    assert "NET-08" in canonical_ids_for_os("windows")
    assert "AUTH-11" in canonical_ids_for_os("windows")
    assert "NET-07" not in canonical_ids_for_os("linux")
    assert "NET-03" in canonical_ids_for_os("linux")
    assert "NET-03" not in canonical_ids_for_os("windows")
    assert CHECKS_BY_ID["NET-07"]["title"] == "Legacy SMBv1 protocol disabled"
    assert CHECKS_BY_ID["NET-08"]["title"] == "RDP requires Network Level Authentication"
    assert CHECKS_BY_ID["AUTH-11"]["title"] == "Minimal local Administrators group"


def test_rules_endpoint_exposes_version(client):
    r = client.get("/api/rules")
    assert r.status_code == 200
    assert r.json()["control_set_version"] == "2.0.0"
    assert len(r.json()["checks"]) == 34


def test_full_canonical_scan_accepted_and_scored(client, device):
    r = client.post(
        "/api/agent/scan",
        json=canonical_scan_payload("linux"),
        headers=agent_headers(device),
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["overall_score"] == 100.0
    assert body["risk_level"] == "Low"
    assert body["control_set_version"] == "2.0.0"
    assert body["total_checks"] == 31
    assert body["passed_checks"] == 31
    assert body["unevaluated_checks"] == 0


def test_windows_scan_uses_windows_canonical_set(client, windows_device):
    r = client.post(
        "/api/agent/scan",
        json=canonical_scan_payload("windows"),
        headers=agent_headers(windows_device),
    )
    assert r.status_code == 200, r.text
    assert r.json()["total_checks"] == 31


def test_missing_canonical_check_rejected_422(client, device):
    payload = canonical_scan_payload("linux")
    payload["results"] = payload["results"][:-1]  # drop one canonical check
    r = client.post("/api/agent/scan", json=payload, headers=agent_headers(device))
    assert r.status_code == 422
    assert "Missing canonical" in r.json()["detail"]


def test_unknown_check_id_rejected_422(client, device):
    payload = canonical_scan_payload("linux")
    payload["results"].append({
        "category": "Network", "check_id": "NET-99", "title": "Fake",
        "severity": "high", "status": "pass",
    })
    r = client.post("/api/agent/scan", json=payload, headers=agent_headers(device))
    assert r.status_code == 422
    assert "Unknown check_id" in r.json()["detail"]


def test_linux_check_rejected_on_windows_device(client, windows_device):
    payload = canonical_scan_payload("windows")
    payload["results"].append({
        "category": "Network", "check_id": "NET-03", "title": "SSH",
        "severity": "high", "status": "pass",
    })
    r = client.post("/api/agent/scan", json=payload, headers=agent_headers(windows_device))
    assert r.status_code == 422


def test_duplicate_check_id_rejected_422(client, device):
    payload = canonical_scan_payload("linux")
    payload["results"].append(dict(payload["results"][0]))
    r = client.post("/api/agent/scan", json=payload, headers=agent_headers(device))
    assert r.status_code == 422
    assert "Duplicate" in r.json()["detail"]


def test_server_overwrites_agent_supplied_strings(client, device, auth_headers):
    payload = canonical_scan_payload("linux", junk_strings=True)
    r = client.post("/api/agent/scan", json=payload, headers=agent_headers(device))
    assert r.status_code == 200, r.text
    scan_id = r.json()["id"]
    detail = client.get(f"/api/scans/{scan_id}", headers=auth_headers)
    assert detail.status_code == 200
    auth04 = next(x for x in detail.json()["results"] if x["check_id"] == "AUTH-04")
    assert auth04["title"] == CHECKS_BY_ID["AUTH-04"]["title"]
    assert auth04["severity"] == "critical"  # agent sent "low"
    assert auth04["category"] == "Authentication"  # agent sent "JUNK"
    assert auth04["title"] != "JUNK TITLE"


def test_invalid_status_rejected_422(client, device):
    payload = canonical_scan_payload("linux", status_map={"AUTH-01": "maybe"})
    r = client.post("/api/agent/scan", json=payload, headers=agent_headers(device))
    assert r.status_code == 422


def test_results_must_be_a_list(client, device):
    payload = {"hostname": "h", "results": "not-a-list"}
    r = client.post("/api/agent/scan", json=payload, headers=agent_headers(device))
    assert r.status_code == 422


def test_unevaluated_status_accepted_and_scored_zero(client, device):
    payload = canonical_scan_payload("linux", status_map={"AUTH-04": "unevaluated"})
    r = client.post("/api/agent/scan", json=payload, headers=agent_headers(device))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["unevaluated_checks"] == 1
    assert body["passed_checks"] == 30
    assert body["overall_score"] < 100.0
