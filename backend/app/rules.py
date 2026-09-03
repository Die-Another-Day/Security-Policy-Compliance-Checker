"""
Canonical compliance checklist definitions.

Each entry describes a control the agent is expected to evaluate. Severity
drives the weighted scoring engine (see scoring.py). References map loosely
to CIS Benchmarks / NIST 800-53 families so results read like something a
SOC analyst would actually triage, not a toy pass/fail list.
"""

SEVERITY_WEIGHTS = {
    "critical": 10,
    "high": 7,
    "medium": 4,
    "low": 2,
}

CHECKS = [
        # ---------------- Asset & Software Inventory (CIS Controls v8) ----------------
    {"check_id": "SFT-01", "category": "Asset & Software Inventory", "title": "Installed software inventory available",
     "severity": "low", "reference": "CIS Controls v8 - 2.1",
     "remediation": "Ensure a package manager reports installed software so it can be inventoried and reviewed."},

    # ---------------- Data Protection ----------------
    {"check_id": "DATA-01", "category": "Data Protection", "title": "Disk encryption enabled",
     "severity": "high", "reference": "CIS Controls v8 - 3.6",
     "remediation": "Enable full-disk encryption (LUKS on Linux, BitLocker on Windows) on volumes with sensitive data."},

    # ---------------- Authentication (new IG1 additions) ----------------
    {"check_id": "AUTH-07", "category": "Authentication", "title": "Default/system accounts have no login shell",
     "severity": "medium", "reference": "CIS Controls v8 - 4.7",
     "remediation": "Set system accounts' shell to nologin/false; disable the built-in Guest account on Windows."},
    {"check_id": "AUTH-08", "category": "Authentication", "title": "Local account inventory",
     "severity": "low", "reference": "CIS Controls v8 - 5.1",
     "remediation": "Review the full local account list regularly and remove accounts no longer needed."},
    {"check_id": "AUTH-09", "category": "Authentication", "title": "No dormant accounts (90+ days inactive)",
     "severity": "medium", "reference": "CIS Controls v8 - 5.3",
     "remediation": "Disable or remove accounts unused for 90+ days."},
    {"check_id": "AUTH-10", "category": "Authentication", "title": "No shared password hashes between accounts",
     "severity": "high", "reference": "CIS Controls v8 - 5.2",
     "remediation": "Reset the password for any account found sharing a hash with another account."},

    # ---------------- Network (new IG1 addition) ----------------
    {"check_id": "NET-06", "category": "Network", "title": "DNS filtering service configured",
     "severity": "medium", "reference": "CIS Controls v8 - 9.2",
     "remediation": "Point DNS at a filtering resolver, e.g. Quad9 (9.9.9.9) or Cloudflare for Families (1.1.1.2)."},

    # ---------------- Malware Defense ----------------
    {"check_id": "MAL-01", "category": "Malware Defense", "title": "Anti-malware software deployed",
     "severity": "high", "reference": "CIS Controls v8 - 10.1",
     "remediation": "Install and enable ClamAV (Linux) or confirm Windows Defender / managed AV is active."},
    {"check_id": "MAL-02", "category": "Malware Defense", "title": "Anti-malware signatures auto-update",
     "severity": "medium", "reference": "CIS Controls v8 - 10.2",
     "remediation": "Enable automatic signature updates (freshclam / Windows Defender update)."},
    {"check_id": "MAL-03", "category": "Malware Defense", "title": "Autorun/Autoplay disabled for removable media",
     "severity": "low", "reference": "CIS Controls v8 - 10.3",
     "remediation": "Set NoDriveTypeAutoRun to 255 via Group Policy (Windows); default-safe on Linux."},

    # ---------------- Data Recovery ----------------
    {"check_id": "BKP-01", "category": "Data Recovery", "title": "Automated backup job configured",
     "severity": "high", "reference": "CIS Controls v8 - 11.2",
     "remediation": "Configure a scheduled backup (cron/systemd timer/Windows Server Backup) for critical data."},

    # ---------------- System (new IG1 addition) ----------------
    {"check_id": "SYS-05", "category": "System", "title": "Automatic OS patch management enabled",
     "severity": "high", "reference": "CIS Controls v8 - 7.3",
     "remediation": "Enable unattended-upgrades (Linux) or set Windows Update service to Automatic."},
    # ---------------- Authentication ----------------
    {"check_id": "AUTH-01", "category": "Authentication", "title": "Password complexity policy",
     "severity": "high", "reference": "CIS 5.4.1 / NIST IA-5",
     "remediation": "Enforce minimum length 12+, mixed case, digits and symbols via pam_pwquality or the local security policy."},
    {"check_id": "AUTH-02", "category": "Authentication", "title": "Password expiration policy",
     "severity": "medium", "reference": "CIS 5.4.1 / NIST IA-5",
     "remediation": "Set maximum password age (e.g. 90 days) in /etc/login.defs or the domain password policy."},
    {"check_id": "AUTH-03", "category": "Authentication", "title": "Account lockout threshold",
     "severity": "high", "reference": "CIS 5.4.2 / NIST AC-7",
     "remediation": "Configure pam_faillock (Linux) or the account lockout policy (Windows) to lock accounts after 5 failed attempts."},
    {"check_id": "AUTH-04", "category": "Authentication", "title": "Direct root/administrator login disabled",
     "severity": "critical", "reference": "CIS 5.2.10 / NIST AC-6",
     "remediation": "Disable PermitRootLogin in sshd_config, or disable the built-in Administrator account and require named accounts + sudo/UAC elevation."},
    {"check_id": "AUTH-05", "category": "Authentication", "title": "No accounts with empty passwords",
     "severity": "critical", "reference": "CIS 5.2.9 / NIST IA-5",
     "remediation": "Lock or remove any account with an empty password field, and enforce PAM null-password rejection."},
    {"check_id": "AUTH-06", "category": "Authentication", "title": "No unauthorized UID 0 accounts",
     "severity": "critical", "reference": "CIS 6.2.9 / NIST AC-6",
     "remediation": "Ensure only 'root' has UID 0; investigate and remove any other UID 0 accounts immediately."},

    # ---------------- Network ----------------
    {"check_id": "NET-01", "category": "Network", "title": "Host firewall enabled",
     "severity": "critical", "reference": "CIS 3.5 / NIST SC-7",
     "remediation": "Enable ufw/firewalld/iptables (Linux) or Windows Defender Firewall for all profiles."},
    {"check_id": "NET-02", "category": "Network", "title": "Minimal open listening ports",
     "severity": "high", "reference": "CIS 9.1 / NIST CM-7",
     "remediation": "Disable or firewall off listening services that are not required for the host's role."},
    {"check_id": "NET-03", "category": "Network", "title": "SSH protocol hardened (v2, no weak ciphers)",
     "severity": "high", "reference": "CIS 5.2 / NIST SC-8",
     "remediation": "Set Protocol 2, disable weak ciphers/MACs, and disable SSH v1 in sshd_config."},
    {"check_id": "NET-04", "category": "Network", "title": "SSH password authentication restricted",
     "severity": "medium", "reference": "CIS 5.2.4 / NIST IA-2",
     "remediation": "Prefer key-based authentication; if password auth is required, pair it with MFA."},
    {"check_id": "NET-05", "category": "Network", "title": "Insecure legacy services disabled",
     "severity": "high", "reference": "CIS 2.1 / NIST CM-7",
     "remediation": "Disable telnet, ftp, rsh, rlogin and other cleartext/legacy protocol daemons."},

    # ---------------- Logging ----------------
    {"check_id": "LOG-01", "category": "Logging", "title": "Audit logging service enabled",
     "severity": "high", "reference": "CIS 4.1.1 / NIST AU-2",
     "remediation": "Enable and start auditd (Linux) or Windows Event Log / Advanced Audit Policy (Windows)."},
    {"check_id": "LOG-02", "category": "Logging", "title": "Authentication events are logged",
     "severity": "high", "reference": "CIS 4.1.3 / NIST AU-2",
     "remediation": "Confirm auth.log/secure (Linux) or Security event log (Windows) is capturing logon success/failure events."},
    {"check_id": "LOG-03", "category": "Logging", "title": "Log rotation and retention configured",
     "severity": "medium", "reference": "CIS 4.2 / NIST AU-11",
     "remediation": "Configure logrotate (Linux) or Event Log retention policy (Windows) to retain at least 90 days of logs."},
    {"check_id": "LOG-04", "category": "Logging", "title": "Log file permissions restricted",
     "severity": "medium", "reference": "CIS 4.2.4 / NIST AU-9",
     "remediation": "Restrict log files to root/Administrators read/write only; disallow world-readable logs."},

    # ---------------- System ----------------
    {"check_id": "SYS-01", "category": "System", "title": "System is fully patched",
     "severity": "critical", "reference": "CIS 1.1 / NIST SI-2",
     "remediation": "Apply all pending OS and security updates; enable automatic security updates where policy allows."},
    {"check_id": "SYS-02", "category": "System", "title": "No unnecessary services running",
     "severity": "medium", "reference": "CIS 2.2 / NIST CM-7",
     "remediation": "Disable services that are not required for the host's function to reduce attack surface."},
    {"check_id": "SYS-03", "category": "System", "title": "Sensitive file permissions restricted",
     "severity": "high", "reference": "CIS 6.1 / NIST AC-6",
     "remediation": "Ensure /etc/shadow, /etc/passwd (Linux) or SAM/registry hives (Windows) have restrictive ACLs."},
    {"check_id": "SYS-04", "category": "System", "title": "Automatic screen lock / session timeout configured",
     "severity": "low", "reference": "CIS 1.9 / NIST AC-11",
     "remediation": "Set an idle session timeout (e.g. 15 minutes) that locks the session automatically."},
]

CHECKS_BY_ID = {c["check_id"]: c for c in CHECKS}
CATEGORIES = sorted({c["category"] for c in CHECKS})
