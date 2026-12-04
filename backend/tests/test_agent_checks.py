"""Unit tests for the Linux and Windows agent check scripts.

Loads each agent template as a module (placeholders replaced with dummy
values) and exercises the check functions with mocked subprocess / OS
calls. Focus: the fail-closed fixes — a missing tool, empty output, or
missing privilege must yield "error" or "unevaluated", never "pass"
(and never "warn" for "could not evaluate").

Run:  python -m pytest backend/tests/test_agent_checks.py -v
"""
import importlib.util
import re
import sys
from pathlib import Path
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
TEMPLATE_DIR = REPO_ROOT / "backend" / "app" / "agent_templates"
ALLOWED_STATUSES = {"pass", "fail", "warn", "error", "unevaluated"}

LINUX_IDS = {
    "SFT-01", "DATA-01", "AUTH-01", "AUTH-02", "AUTH-03", "AUTH-04",
    "AUTH-05", "AUTH-06", "AUTH-07", "AUTH-08", "AUTH-09", "AUTH-10",
    "NET-01", "NET-02", "NET-03", "NET-04", "NET-05", "NET-06",
    "LOG-01", "LOG-02", "LOG-03", "LOG-04",
    "SYS-01", "SYS-02", "SYS-03", "SYS-04", "SYS-05",
    "MAL-01", "MAL-02", "MAL-03", "BKP-01",
}
# Windows uses the same 31 controls except the three Linux-specific
# meanings, which are renamed: NET-03->NET-07, NET-04->NET-08, AUTH-06->AUTH-11.
WINDOWS_IDS = (LINUX_IDS - {"NET-03", "NET-04", "AUTH-06"}) | {"NET-07", "NET-08", "AUTH-11"}
RENAMED_TITLES = {
    "NET-07": "Legacy SMBv1 protocol disabled",
    "NET-08": "RDP requires Network Level Authentication",
    "AUTH-11": "Minimal local Administrators group",
}
RESULT_KEYS = {"check_id", "category", "title", "severity", "status", "expected",
               "actual", "remediation", "reference"}


def _load_module(name, filename):
    text = (TEMPLATE_DIR / filename).read_text()
    text = (text.replace("__TOKEN__", "dummy-token")
                .replace("__DEVICE_ID__", "dummy-device")
                .replace("__BACKEND_URL__", "http://127.0.0.1:9"))
    spec = importlib.util.spec_from_loader(name, loader=None)
    mod = importlib.util.module_from_spec(spec)
    mod.__name__ = name
    exec(compile(text, filename, "exec"), mod.__dict__)
    return mod


@pytest.fixture(scope="module")
def linux():
    return _load_module("agent_linux_test", "agent_linux.py.template")


@pytest.fixture(scope="module")
def windows():
    return _load_module("agent_windows_test", "agent_windows.py.template")


@pytest.fixture(scope="module")
def rules():
    spec = importlib.util.spec_from_file_location(
        "rules_ref", REPO_ROOT / "backend" / "app" / "rules.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def fake_cmd(mapping, default=("", 127)):
    """Build a run_cmd fake: first (substring, (out, rc)) whose substring
    appears in the command wins; anything else returns `default`."""
    def _run(cmd):
        for needle, value in mapping:
            if needle in cmd:
                return value
        return default
    return _run


def fake_ps(mapping, default=""):
    def _run(cmd):
        for needle, value in mapping:
            if needle in cmd:
                return value
        return default
    return _run


# ===========================================================================
# Shared shape / control-set invariants
# ===========================================================================
def test_templates_in_sync_with_stale_copies():
    for name in ("agent_linux.py.template", "agent_windows.py.template"):
        assert (TEMPLATE_DIR / name).read_bytes() == (
            REPO_ROOT / "agent" / name).read_bytes(), f"{name} out of sync"


def test_result_shape(linux, windows):
    for mod, fn_name in ((linux, "check_uid0_accounts"),
                         (windows, "check_smb1")):
        with mock.patch.object(mod, "run_cmd", return_value=("", 127)) if hasattr(mod, "run_cmd") \
                else mock.patch.object(mod, "run_ps", return_value=""):
            result = getattr(mod, fn_name)()
        assert set(result) == RESULT_KEYS
        assert result["status"] in ALLOWED_STATUSES


def test_linux_control_set(linux, rules):
    # The registry holds 34 distinct IDs (31 per OS); compare against the
    # Linux canonical set, not the whole registry (which also has the
    # Windows-only NET-07/NET-08/AUTH-11).
    assert {c["check_id"] for c in rules.checks_for_os("linux")} == LINUX_IDS
    assert len(linux.ALL_CHECKS) == 31
    with mock.patch.object(linux, "run_cmd", return_value=("", 127)), \
         mock.patch.object(linux, "is_root", return_value=False), \
         mock.patch.object(linux.os.path, "exists", return_value=False):
        results = linux.collect_results()
    assert len(results) == 31
    assert {r["check_id"] for r in results} == LINUX_IDS
    for r in results:
        assert r["title"] == rules.CHECKS_BY_ID[r["check_id"]]["title"], r["check_id"]
        assert r["status"] in ALLOWED_STATUSES


def test_windows_control_set(windows, rules):
    assert len(windows.ALL_CHECKS) == 31
    with mock.patch.object(windows, "run_ps", return_value=""), \
         mock.patch.object(windows, "is_admin", return_value=False):
        results = windows.collect_results()
    assert len(results) == 31
    assert {r["check_id"] for r in results} == WINDOWS_IDS
    for r in results:
        if r["check_id"] in RENAMED_TITLES:
            assert r["title"] == RENAMED_TITLES[r["check_id"]], r["check_id"]
        else:
            assert r["title"] == rules.CHECKS_BY_ID[r["check_id"]]["title"], r["check_id"]
        assert r["status"] in ALLOWED_STATUSES


def test_linux_fail_closed_sweep_no_pass_when_every_tool_fails(linux):
    """Every command fails, not root, no log files: nothing may pass."""
    with mock.patch.object(linux, "run_cmd", return_value=("", 127)), \
         mock.patch.object(linux, "is_root", return_value=False), \
         mock.patch.object(linux.os.path, "exists", return_value=False):
        results = linux.collect_results()
    passes = [r["check_id"] for r in results if r["status"] == "pass"]
    assert passes == [], f"fail-open passes with all tools missing: {passes}"


def test_windows_fail_closed_sweep_no_pass_when_every_query_fails(windows):
    """Every PowerShell query returns nothing, not elevated: nothing may pass."""
    with mock.patch.object(windows, "run_ps", return_value=""), \
         mock.patch.object(windows, "is_admin", return_value=False):
        results = windows.collect_results()
    passes = [r["check_id"] for r in results if r["status"] == "pass"]
    assert passes == [], f"fail-open passes with all queries failing: {passes}"


# ===========================================================================
# LINUX — named fixes
# ===========================================================================
class TestLinuxSshProtocol:
    def test_tool_missing_returns_error_not_pass(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("", 127)):
            r = linux.check_ssh_protocol()
        assert r["check_id"] == "NET-03" and r["status"] == "error"

    def test_empty_output_returns_error(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("", 0)):
            assert linux.check_ssh_protocol()["status"] == "error"

    def test_weak_cipher_fails(self, linux):
        out = "ciphers chacha20-poly1305@openssh.com,aes128-cbc\nmacs hmac-sha2-256"
        with mock.patch.object(linux, "run_cmd", return_value=(out, 0)):
            assert linux.check_ssh_protocol()["status"] == "fail"

    def test_clean_crypto_passes(self, linux):
        out = "ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\nmacs hmac-sha2-512-etm@openssh.com"
        with mock.patch.object(linux, "run_cmd", return_value=(out, 0)):
            assert linux.check_ssh_protocol()["status"] == "pass"


class TestLinuxFirewall:
    def test_bare_iptables_chains_fail(self, linux):
        # ufw/firewalld/nft all absent; iptables has only -P chain headers.
        mapping = [("iptables -S", ("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n", 0))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            r = linux.check_firewall()
        assert r["status"] == "fail" and "zero rules" in r["actual"]

    def test_iptables_with_rules_passes(self, linux):
        mapping = [("iptables -S", ("-P INPUT DROP\n-A INPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n", 0))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_firewall()["status"] == "pass"

    def test_ufw_active_with_rules_passes(self, linux):
        mapping = [("ufw status", ("Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n", 0))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_firewall()["status"] == "pass"

    def test_ufw_active_zero_rules_fails(self, linux):
        mapping = [("ufw status", ("Status: active\n\nTo                         Action      From\n--                         ------      ----\n", 0))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_firewall()["status"] == "fail"

    def test_no_firewall_tool_is_error(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("", 127)):
            assert linux.check_firewall()["status"] == "error"


class TestLinuxAutorun:
    def test_headless_is_unevaluated_not_pass(self, linux):
        mapping = [("gsettings", ("", 127)), ("xsessions", ("", 2))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            r = linux.check_autorun_disabled()
        assert r["status"] == "unevaluated"

    def test_gnome_autorun_never_true_passes(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("true\n", 0)):
            assert linux.check_autorun_disabled()["status"] == "pass"

    def test_gnome_autorun_never_false_fails(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("false\n", 0)):
            assert linux.check_autorun_disabled()["status"] == "fail"


class TestLinuxAuthLogs:
    def test_journald_recent_entries_pass(self, linux):
        mapping = [("journalctl", ("Dec  4 10:00:01 host sshd[1]: Accepted publickey for user\n", 0))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_auth_logs()["status"] == "pass"

    def test_recent_log_file_with_entries_passes(self, linux):
        mapping = [
            ("journalctl", ("", 0)),  # journald works but silent for 7 days
            ("find /var/log/auth.log", ("/var/log/auth.log\n", 0)),
            ("grep -cE", ("42\n", 0)),
        ]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_auth_logs()["status"] == "pass"

    def test_existing_but_stale_log_file_fails(self, linux):
        # File exists on disk but find -mtime -7 finds nothing recent.
        mapping = [("journalctl", ("", 0)), ("find ", ("", 0))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_auth_logs()["status"] == "fail"

    def test_no_evidence_fails_not_passes(self, linux):
        mapping = [("journalctl", ("", 127)), ("find ", ("", 0))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_auth_logs()["status"] == "fail"


class TestLinuxLogRotation:
    def test_logrotate_13_weekly_passes(self, linux):
        # 13 rotations x weekly (7d) = 91 days >= 90.
        mapping = [
            ("MaxRetentionSec", ("", 1)),
            ("logrotate", ("/etc/logrotate.conf:weekly\n/etc/logrotate.conf:rotate 13\n", 0)),
        ]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            r = linux.check_log_rotation()
        assert r["status"] == "pass" and "91" in r["actual"]

    def test_logrotate_4_weekly_fails(self, linux):
        mapping = [
            ("MaxRetentionSec", ("", 1)),
            ("logrotate", ("/etc/logrotate.d/rsyslog:weekly\n/etc/logrotate.d/rsyslog:rotate 4\n", 0)),
        ]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            r = linux.check_log_rotation()
        assert r["status"] == "fail" and "28" in r["actual"]

    def test_journald_90day_passes(self, linux):
        mapping = [
            ("MaxRetentionSec", ("MaxRetentionSec=90day\n", 0)),
            ("logrotate", ("", 1)),
        ]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_log_rotation()["status"] == "pass"

    def test_journald_7day_fails(self, linux):
        mapping = [
            ("MaxRetentionSec", ("MaxRetentionSec=7day\n", 0)),
            ("logrotate", ("", 1)),
        ]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_log_rotation()["status"] == "fail"

    def test_config_file_existence_alone_is_not_a_pass(self, linux):
        # No rotate directive and no MaxRetentionSec anywhere.
        mapping = [("MaxRetentionSec", ("", 1)), ("logrotate", ("", 1))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_log_rotation()["status"] == "fail"


class TestLinuxPasswordComplexity:
    def test_pam_line_minlen_wins_over_empty_conf(self, linux):
        # Stock Debian/Ubuntu shape: enforcement on the PAM line, conf
        # minlen commented out. Old code read only the conf and failed.
        mapping = [
            ("pam_pwquality.so", ("password requisite pam_pwquality.so retry=3 minlen=12\n", 0)),
            ("pwquality.conf", ("", 1)),
        ]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            r = linux.check_password_complexity()
        assert r["status"] == "pass" and "minlen=12" in r["actual"]

    def test_conf_minlen_applies_when_pam_line_has_none(self, linux):
        mapping = [
            ("pam_pwquality.so", ("password requisite pam_pwquality.so retry=3\n", 0)),
            ("pwquality.conf", ("minlen = 12\n", 0)),
        ]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_password_complexity()["status"] == "pass"

    def test_no_pwquality_module_fails(self, linux):
        mapping = [
            ("pam_pwquality.so", ("", 1)),
            ("ls /etc/pam.d", ("/etc/pam.d/common-password\n", 0)),
        ]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_password_complexity()["status"] == "fail"

    def test_no_pam_stack_is_error(self, linux):
        mapping = [("pam_pwquality.so", ("", 1)), ("ls /etc/pam.d", ("", 2))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_password_complexity()["status"] == "error"

    def test_default_minlen_8_warns(self, linux):
        mapping = [
            ("pam_pwquality.so", ("password requisite pam_pwquality.so retry=3\n", 0)),
            ("pwquality.conf", ("# minlen = 8\n", 0)),
        ]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            r = linux.check_password_complexity()
        assert r["status"] == "warn" and "minlen=8" in r["actual"]


class TestLinuxScreenLock:
    @pytest.mark.parametrize("value,expected", [
        ("uint32 900\n", "pass"),
        ("uint32 90\n", "pass"),   # old substring test failed this: "0" in "90"
        ("uint32 0\n", "fail"),   # never locks
        ("uint32 1200\n", "fail"),
    ])
    def test_gsettings_value_parsed_numerically(self, linux, value, expected):
        with mock.patch.object(linux, "run_cmd", return_value=(value, 0)):
            assert linux.check_screen_lock()["status"] == expected

    def test_tmout_fallback(self, linux):
        mapping = [("gsettings", ("", 127)), ("TMOUT", ("export TMOUT=600\n", 0))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            r = linux.check_screen_lock()
        assert r["status"] == "pass" and "TMOUT=600" in r["actual"]

    def test_no_timeout_configured_fails(self, linux):
        mapping = [("gsettings", ("", 127)), ("TMOUT", ("", 1))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_screen_lock()["status"] == "fail"


class TestLinuxUpdatesSecurityOnly:
    def test_apt_check_security_count(self, linux):
        # apt-check prints TOTAL;SECURITY — 3 security updates => warn.
        with mock.patch.object(linux, "run_cmd", return_value=("12;3\n", 0)):
            r = linux.check_updates()
        assert r["status"] == "warn" and "3 pending security updates" in r["actual"]

    def test_apt_check_zero_security_passes(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("9;0\n", 0)):
            assert linux.check_updates()["status"] == "pass"

    def test_apt_without_apt_check_is_unevaluated(self, linux):
        mapping = [
            ("apt-check", ("", 1)),
            ("command -v apt-get", ("/usr/bin/apt-get\n", 0)),
        ]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_updates()["status"] == "unevaluated"

    def test_dnf_security_check_update(self, linux):
        mapping = [
            ("apt-check", ("", 1)),
            ("command -v apt-get", ("", 1)),
            ("dnf --security", ("kernel.x86_64  6.8.5  updates\nopenssl.x86_64  3.0.0  updates\n", 100)),
        ]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            r = linux.check_updates()
        assert r["status"] == "warn" and "2 pending security updates" in r["actual"]

    def test_dnf_no_security_updates_passes(self, linux):
        mapping = [
            ("apt-check", ("", 1)),
            ("command -v apt-get", ("", 1)),
            ("dnf --security", ("", 0)),
        ]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_updates()["status"] == "pass"

    def test_no_supported_manager_is_unevaluated(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("", 127)):
            assert linux.check_updates()["status"] == "unevaluated"


class TestLinuxPrivilegeGating:
    def test_empty_passwords_non_root_unevaluated(self, linux):
        with mock.patch.object(linux, "is_root", return_value=False):
            r = linux.check_empty_passwords()
        assert r["status"] == "unevaluated"

    def test_unique_passwords_non_root_unevaluated(self, linux):
        with mock.patch.object(linux, "is_root", return_value=False):
            r = linux.check_unique_passwords()
        assert r["status"] == "unevaluated"

    def test_unique_passwords_duplicate_hash_fails(self, linux):
        hashes = "$6$abc\n$6$def\n$6$abc\n"
        with mock.patch.object(linux, "is_root", return_value=True), \
             mock.patch.object(linux, "run_cmd", return_value=(hashes, 0)):
            assert linux.check_unique_passwords()["status"] == "fail"

    def test_unique_passwords_no_duplicates_passes(self, linux):
        with mock.patch.object(linux, "is_root", return_value=True), \
             mock.patch.object(linux, "run_cmd", return_value=("$6$abc\n$6$def\n", 0)):
            assert linux.check_unique_passwords()["status"] == "pass"


class TestLinuxOtherFailClosed:
    def test_open_ports_tool_missing_is_error(self, linux):
        mapping = [("ss -tuln", ("", 127)), ("netstat", ("", 127))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_open_ports()["status"] == "error"

    def test_open_ports_counts_sockets(self, linux):
        out = "Netid State Recv-Q Send-Q Local Address:Port\ntcp LISTEN 0 4096 0.0.0.0:22\ntcp LISTEN 0 4096 127.0.0.1:631\n"
        with mock.patch.object(linux, "run_cmd", return_value=(out, 0)):
            r = linux.check_open_ports()
        assert r["status"] == "pass" and "2 listening sockets" in r["actual"]

    def test_antimalware_inactive_daemon_does_not_pass(self, linux):
        # Old compound command passed on the literal word "inactive".
        mapping = [("which clamscan", ("", 1)), ("clamav-daemon", ("inactive\n", 3))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_antimalware_deployed()["status"] == "fail"

    def test_antimalware_binary_found_passes(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("/usr/bin/clamscan\n", 0)):
            assert linux.check_antimalware_deployed()["status"] == "pass"

    def test_dormant_accounts_tool_missing_is_error(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("", 127)):
            assert linux.check_dormant_accounts()["status"] == "error"

    def test_software_inventory_zero_is_error(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("0\n", 0)):
            assert linux.check_software_inventory()["status"] == "error"

    def test_password_expiration_missing_file_is_error(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("", 2)):
            assert linux.check_password_expiration()["status"] == "error"

    def test_log_permissions_missing_file_is_unevaluated(self, linux):
        with mock.patch.object(linux.os.path, "exists", return_value=False):
            assert linux.check_log_permissions()["status"] == "unevaluated"

    def test_root_login_effective_no_passes(self, linux):
        mapping = [("sshd -T", ("permitrootlogin no\npasswordauthentication no\n", 0))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_root_login()["status"] == "pass"

    def test_root_login_prohibit_password_fails(self, linux):
        mapping = [("sshd -T", ("permitrootlogin prohibit-password\n", 0))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_root_login()["status"] == "fail"

    def test_root_login_unavailable_is_error(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("", 127)):
            assert linux.check_root_login()["status"] == "error"

    def test_ssh_password_auth_effective(self, linux):
        mapping = [("sshd -T", ("passwordauthentication no\n", 0))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_ssh_password_auth()["status"] == "pass"
        mapping = [("sshd -T", ("passwordauthentication yes\n", 0))]
        with mock.patch.object(linux, "run_cmd", side_effect=fake_cmd(mapping)):
            assert linux.check_ssh_password_auth()["status"] == "warn"

    def test_unnecessary_services_tool_missing_is_error(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("", 127)):
            assert linux.check_unnecessary_services()["status"] == "error"

    def test_dns_no_nameserver_fails(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("# resolv.conf\n", 0)):
            assert linux.check_dns_filtering()["status"] == "fail"

    def test_dns_filtering_resolver_passes(self, linux):
        with mock.patch.object(linux, "run_cmd", return_value=("nameserver 9.9.9.9\nnameserver 8.8.8.8\n", 0)):
            assert linux.check_dns_filtering()["status"] == "pass"

    def test_duration_parser(self, linux):
        assert linux._duration_to_days("90day") == 90
        assert linux._duration_to_days("3month") == 90
        assert linux._duration_to_days("7776000") == 90
        assert linux._duration_to_days("1year") == 365
        assert linux._duration_to_days("nonsense") is None


# ===========================================================================
# WINDOWS — named fixes
# ===========================================================================
class TestWindowsSmb1Renamed:
    def test_empty_output_is_error_not_pass(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            r = windows.check_smb1()
        assert r["check_id"] == "NET-07" and r["status"] == "error"

    def test_disabled_passes(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="Disabled"):
            r = windows.check_smb1()
        assert r["check_id"] == "NET-07" and r["status"] == "pass"

    def test_enabled_fails(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="Enabled"):
            assert windows.check_smb1()["status"] == "fail"

    def test_unexpected_state_is_error(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="EnablePending"):
            assert windows.check_smb1()["status"] == "error"


class TestWindowsRdpNlaRenamed:
    def test_nla_on_passes(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="1"):
            r = windows.check_rdp_nla()
        assert r["check_id"] == "NET-08" and r["status"] == "pass"

    def test_nla_off_fails_not_warns(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="0"):
            assert windows.check_rdp_nla()["status"] == "fail"

    def test_unreadable_setting_is_error(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_rdp_nla()["status"] == "error"


class TestWindowsAdminGroupRenamed:
    def test_two_admins_pass(self, windows):
        out = "DESKTOP\\Administrator\nDESKTOP\\Admin2\nADMIN-ENUM-OK"
        with mock.patch.object(windows, "run_ps", return_value=out):
            r = windows.check_admin_accounts()
        assert r["check_id"] == "AUTH-11" and r["status"] == "pass"

    def test_many_admins_warns(self, windows):
        out = "A\nB\nC\nD\nADMIN-ENUM-OK"
        with mock.patch.object(windows, "run_ps", return_value=out):
            assert windows.check_admin_accounts()["status"] == "warn"

    def test_failed_enumeration_is_error_not_pass(self, windows):
        # Old code passed on empty output (0 members <= 2).
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_admin_accounts()["status"] == "error"


class TestWindowsPasswordComplexity:
    NET_ACCOUNTS = (
        "Force user logoff how long after time expires?:       No limit\n"
        "Minimum password age (days):                          1\n"
        "Maximum password age (days):                          12\n"
        "Minimum password length:                              7\n"
        "Length of password history maintained:                24\n"
        "Lockout threshold:                                    5\n"
    )

    def test_substring_12_elsewhere_does_not_pass(self, windows):
        # Old code passed because "12" appears in "Maximum password age: 12"
        # while the actual minimum length is 7.
        with mock.patch.object(windows, "run_ps", return_value=self.NET_ACCOUNTS):
            r = windows.check_password_complexity()
        assert r["status"] == "fail" and "length=7" in r["actual"]

    def test_length_14_passes(self, windows):
        out = self.NET_ACCOUNTS.replace("length:                              7",
                                        "length:                              14")
        with mock.patch.object(windows, "run_ps", return_value=out):
            assert windows.check_password_complexity()["status"] == "pass"

    def test_no_output_is_error(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_password_complexity()["status"] == "error"


class TestWindowsPasswordExpiration:
    def test_42_days_passes(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="Maximum password age (days): 42"):
            assert windows.check_password_expiration()["status"] == "pass"

    def test_365_days_fails(self, windows):
        # Old code passed on the mere presence of the line.
        with mock.patch.object(windows, "run_ps", return_value="Maximum password age (days): 365"):
            assert windows.check_password_expiration()["status"] == "fail"

    def test_unlimited_fails(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="Maximum password age (days): Unlimited"):
            assert windows.check_password_expiration()["status"] == "fail"

    def test_no_output_is_error(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_password_expiration()["status"] == "error"


class TestWindowsLockout:
    def test_threshold_5_passes(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="Lockout threshold: 5"):
            assert windows.check_account_lockout()["status"] == "pass"

    def test_threshold_10_fails(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="Lockout threshold: 10"):
            assert windows.check_account_lockout()["status"] == "fail"

    def test_never_fails(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="Lockout threshold: Never"):
            assert windows.check_account_lockout()["status"] == "fail"

    def test_zero_disabled_fails(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="Lockout threshold: 0"):
            assert windows.check_account_lockout()["status"] == "fail"


class TestWindowsUniquePasswords:
    def test_non_admin_is_unevaluated_not_warn(self, windows):
        with mock.patch.object(windows, "is_admin", return_value=False):
            r = windows.check_unique_passwords()
        assert r["status"] == "unevaluated"

    def test_admin_without_sam_access_is_unevaluated(self, windows):
        mapping = [("reg query", "ERROR: Access is denied.\n")]
        with mock.patch.object(windows, "is_admin", return_value=True), \
             mock.patch.object(windows, "run_ps", side_effect=fake_ps(mapping)):
            r = windows.check_unique_passwords()
        assert r["status"] == "unevaluated" and "SYSTEM" in r["actual"]

    def test_admin_with_sam_readable_is_still_unevaluated(self, windows):
        # Even readable SAM needs a hive parser this agent does not bundle.
        mapping = [("reg query", "HKEY_LOCAL_MACHINE\\SAM\\SAM\\Domains\\Account\n")]
        with mock.patch.object(windows, "is_admin", return_value=True), \
             mock.patch.object(windows, "run_ps", side_effect=fake_ps(mapping)):
            r = windows.check_unique_passwords()
        assert r["status"] == "unevaluated" and "hive parser" in r["actual"]

    def test_title_is_canonical(self, windows):
        with mock.patch.object(windows, "is_admin", return_value=False):
            assert windows.check_unique_passwords()["title"] == "No shared password hashes between accounts"


class TestWindowsPrivilegeGating:
    def test_empty_passwords_non_admin_unevaluated(self, windows):
        with mock.patch.object(windows, "is_admin", return_value=False):
            assert windows.check_empty_passwords()["status"] == "unevaluated"

    def test_empty_passwords_admin_with_flagged_user_fails(self, windows):
        out = "GuestUser\nEMPTY-PW-ENUM-OK"
        with mock.patch.object(windows, "is_admin", return_value=True), \
             mock.patch.object(windows, "run_ps", return_value=out):
            assert windows.check_empty_passwords()["status"] == "fail"

    def test_empty_passwords_admin_clean_passes(self, windows):
        with mock.patch.object(windows, "is_admin", return_value=True), \
             mock.patch.object(windows, "run_ps", return_value="EMPTY-PW-ENUM-OK"):
            assert windows.check_empty_passwords()["status"] == "pass"


class TestWindowsOtherFailClosed:
    def test_log_access_empty_is_error_not_pass(self, windows):
        # Old code passed: "Everyone" not in "" is True.
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_log_access()["status"] == "error"

    def test_log_access_everyone_fails(self, windows):
        out = "Everyone Allow  FullControl\nNT AUTHORITY\\SYSTEM Allow  FullControl"
        with mock.patch.object(windows, "run_ps", return_value=out):
            assert windows.check_log_access()["status"] == "fail"

    def test_open_ports_unparsable_is_error(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="not-a-number"):
            assert windows.check_open_ports()["status"] == "error"

    def test_unnecessary_services_empty_is_error(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_unnecessary_services()["status"] == "error"

    def test_firewall_one_profile_off_fails(self, windows):
        out = "Domain  True\nPrivate  True\nPublic  False"
        with mock.patch.object(windows, "run_ps", return_value=out):
            assert windows.check_firewall()["status"] == "fail"

    def test_firewall_empty_is_error(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_firewall()["status"] == "error"

    def test_firewall_all_on_passes(self, windows):
        out = "Domain  True\nPrivate  True\nPublic  True"
        with mock.patch.object(windows, "run_ps", return_value=out):
            assert windows.check_firewall()["status"] == "pass"

    def test_updates_unavailable_is_unevaluated_not_warn(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_updates()["status"] == "unevaluated"

    def test_updates_security_count(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="3"):
            r = windows.check_updates()
        assert r["status"] == "warn" and "3 pending security updates" in r["actual"]

    def test_updates_zero_security_passes(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="0"):
            assert windows.check_updates()["status"] == "pass"

    def test_antimalware_updates_interval_zero_fails(self, windows):
        mapping = [("SignatureUpdateInterval", "0")]
        with mock.patch.object(windows, "run_ps", side_effect=fake_ps(mapping)):
            assert windows.check_antimalware_updates()["status"] == "fail"

    def test_antimalware_updates_fresh_passes(self, windows):
        mapping = [
            ("SignatureUpdateInterval", "8"),
            ("AntivirusSignatureAge", "1"),
        ]
        with mock.patch.object(windows, "run_ps", side_effect=fake_ps(mapping)):
            r = windows.check_antimalware_updates()
        assert r["status"] == "pass" and "SignatureUpdateInterval=8h" in r["actual"]

    def test_antimalware_updates_interval_unreadable_is_unevaluated(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_antimalware_updates()["status"] == "unevaluated"

    def test_log_retention_unparsable_is_error(self, windows):
        mapping = [("MaximumSizeInBytes", "not-a-number")]
        with mock.patch.object(windows, "run_ps", side_effect=fake_ps(mapping)):
            assert windows.check_log_retention()["status"] == "error"

    def test_log_retention_big_circular_warns(self, windows):
        mapping = [
            ("MaximumSizeInBytes", str(300 * 1024 * 1024)),
            ("LogMode", "Circular"),
        ]
        with mock.patch.object(windows, "run_ps", side_effect=fake_ps(mapping)):
            assert windows.check_log_retention()["status"] == "warn"

    def test_log_retention_big_retain_passes(self, windows):
        mapping = [
            ("MaximumSizeInBytes", str(300 * 1024 * 1024)),
            ("LogMode", "Retain"),
        ]
        with mock.patch.object(windows, "run_ps", side_effect=fake_ps(mapping)):
            assert windows.check_log_retention()["status"] == "pass"

    def test_screen_lock_zero_fails(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="0"):
            assert windows.check_screen_lock()["status"] == "fail"

    def test_screen_lock_900_passes(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="900"):
            assert windows.check_screen_lock()["status"] == "pass"

    def test_screen_lock_unreadable_is_error(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_screen_lock()["status"] == "error"

    def test_sam_unreadable_is_unevaluated_not_warn(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_sam_permissions()["status"] == "unevaluated"

    def test_dormant_accounts_failed_enum_is_error(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_dormant_accounts()["status"] == "error"

    def test_dns_failed_enum_is_error(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_dns_filtering()["status"] == "error"

    def test_dns_no_servers_fails(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="DNS-ENUM-OK"):
            assert windows.check_dns_filtering()["status"] == "fail"

    def test_audit_logging_empty_is_error(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_audit_logging()["status"] == "error"

    def test_security_log_zero_records_fails(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="0"):
            assert windows.check_security_log()["status"] == "fail"

    def test_software_inventory_empty_is_error(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_software_inventory()["status"] == "error"

    def test_auto_updates_empty_is_unevaluated(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_auto_updates_enabled()["status"] == "unevaluated"

    def test_insecure_services_failed_enum_is_error(self, windows):
        with mock.patch.object(windows, "run_ps", return_value=""):
            assert windows.check_insecure_services()["status"] == "error"

    def test_insecure_services_not_installed_passes(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="SVC-ENUM-OK"):
            assert windows.check_insecure_services()["status"] == "pass"

    def test_admin_account_disabled_passes(self, windows):
        with mock.patch.object(windows, "run_ps", return_value="False\nADMIN-ACCT-ENUM-OK"):
            r = windows.check_admin_account()
        assert r["status"] == "pass" and r["title"] == "Direct root/administrator login disabled"
