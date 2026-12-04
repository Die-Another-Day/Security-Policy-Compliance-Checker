# Thresholds — Security Policy Compliance Checker (v2.0.0)

Every number the scoring engine and the agents use, in one place, with the
file and function where each lives. If a number is a judgement call rather
than a standard, it says so — do not treat an arbitrary threshold as a
CIS/NIST requirement.

Control set: **31 controls, 8 categories**, version **v2.0.0**
(`backend/app/rules.py`). Categories: Asset & Software Inventory,
Authentication, Data Protection, Data Recovery, Logging, Malware Defense,
Network, System.

---

## 1. Risk bands

**Where:** `backend/app/scoring.py` — `risk_level_for_score(score)`

| Score | Risk level |
|---|---|
| ≥ 90 | Low |
| ≥ 75 | Medium |
| ≥ 50 | High |
| < 50 | Critical |

No results at all scores `0.0` with risk level `"Unknown"`.

## 2. Severity weights

**Where:** `backend/app/rules.py` — `SEVERITY_WEIGHTS`

| Severity | Weight |
|---|---|
| critical | 10 |
| high | 7 |
| medium | 4 |
| low | 2 |

## 3. How the score is computed

**Where:** `backend/app/scoring.py` — `score_results(results)`

```
score = round(earned_weight / total_weight * 100, 1)
```

- Only a `pass` result earns its full severity weight.
- **`warn` and `error` (unevaluated) results earn 0 credit** in v2.0.0.
  A warning means "could not verify" or "partially compliant" — it is not
  evidence of compliance, so it contributes nothing to the score. This is a
  breaking change from v1.x, where `warn` earned half credit (0.5 × weight).
- `fail` earns 0 credit.
- An unknown severity defaults to weight 1 (`SEVERITY_WEIGHTS.get(severity, 1)`).

> **Alignment note (pre-merge copy):** the `scoring.py` in this workstream
> copy still contains the v1.x `warn` half-credit line
> (`earned_weight += weight * 0.5`). The 0-credit rule above is the v2.0.0
> behaviour the scoring workstream is landing; do not ship v2.0.0 until
> that line is removed and the merged test run confirms it.

## 4. Per-check numeric thresholds

All thresholds live in the agent templates, which are the only place a
check is actually evaluated:
`backend/app/agent_templates/agent_linux.py.template` and
`backend/app/agent_templates/agent_windows.py.template`.

### Authentication

| Check | Threshold | Where |
|---|---|---|
| **AUTH-01** Password complexity | Linux: `minlen >= 12` → pass, `>= 8` → warn, else fail (reads `pwquality.conf`). Windows: minimum password length `>= 12` → pass. | Linux `check_password_complexity()`; Windows `check_password_complexity()` |
| **AUTH-02** Password expiration | Maximum password age `<= 90` days → pass, else fail (`PASS_MAX_DAYS` in `/etc/login.defs` on Linux; `net accounts` on Windows). | Linux/Windows `check_password_expiration()` |
| **AUTH-03** Account lockout | Lock after **5** failed attempts (`pam_faillock deny=5` on Linux; lockout threshold policy on Windows). | Linux/Windows `check_account_lockout()` |
| **AUTH-09** Dormant accounts | No non-root account inactive for **90+ days** → pass, else warn (`lastlog -b 90` on Linux; last-logon check on Windows). | Linux/Windows `check_dormant_accounts()` |

The **12-character** minimum password length and the **90-day** maximum
password age / dormancy window are policy choices aligned with common
CIS/NIST guidance (CIS 5.4.1 / NIST IA-5, CIS Controls v8 5.3) — they are
not values CIS or NIST mandate exactly. The **5-attempt** lockout follows
the CIS 5.4.2 / NIST AC-7 recommendation. All three are
policy-configurable future work: they are currently hard-coded in the
agent templates, not read from a server-side policy file.

### Network

| Check | Threshold | Where |
|---|---|---|
| **NET-02** Open listening ports | Linux: `<= 6` listening sockets → pass, `<= 12` → warn, else fail. Windows: `<= 8` listening TCP ports → pass, `<= 15` → warn, else fail. | Linux/Windows `check_open_ports()` |

The NET-02 limits are **arbitrary** — there is no CIS/NIST rule that says
"6 open ports is compliant". They encode one opinion: a hardened host
should expose very few listening services, and the warn band gives room
for a normal workstation. The Linux and Windows limits differ because a
stock Windows host legitimately listens on more ports than a minimal Linux
server. Treat these as policy-configurable future work: a host's role
(e.g. web server vs. laptop) should eventually set its own limit.

### Logging

| Check | Threshold | Where |
|---|---|---|
| **LOG-03** Log rotation / retention | Retain **at least 90 days** of logs (logrotate config on Linux; Event Log retention policy on Windows). | Linux `check_log_rotation()`; Windows equivalent |

Note the Linux check currently only verifies that logrotate is configured
(`/etc/logrotate.conf` or `/etc/logrotate.d` exists); it does not parse the
retention period. The 90-day figure is the remediation target, aligned
with CIS 4.2 / NIST AU-11, and is a policy choice, not a hard-coded
pass/fail boundary in the Linux agent. Making the agent verify the actual
retention period is future work.

### System

| Check | Threshold | Where |
|---|---|---|
| **SYS-02** Unnecessary services | Linux: `<= 25` running services → pass, `<= 40` → warn, else fail. Windows: `<= 80` → pass, `<= 120` → warn, else fail. | Linux/Windows `check_unnecessary_services()` |
| **SYS-04** Screen lock / session timeout | Windows: screen-saver timeout `<= 900 s` (15 minutes) with lock enabled → pass, else warn. Linux: any idle timeout configured (desktop `idle-delay` or shell `TMOUT`) → pass; no numeric limit is enforced. | Windows `check_screen_lock()`; Linux `check_screen_lock()` |

The SYS-02 limits are **arbitrary** and role-dependent — a minimal Linux
server runs ~20 services, a Windows desktop legitimately runs 80+. They
are starting points for triage, not compliance absolutes, and are
policy-configurable future work. The **15-minute** screen-lock timeout
follows CIS 1.9 / NIST AC-11 guidance and is a policy choice.

## 5. Agent timing thresholds

| Value | Where |
|---|---|
| Heartbeat / scan-request poll interval: **5 seconds** | Both agent templates, `HEARTBEAT_INTERVAL_SECONDS = 5` |
| Agent HTTP request timeout: **15 seconds** | Both agent templates (`urlopen(..., timeout=15)` / equivalent) |

## 6. Token thresholds (device auth)

| Value | Where |
|---|---|
| Device token: 256-bit random (`secrets.token_urlsafe(32)`) | `backend/app/security.py` — `generate_token()` |
| Token hash: PBKDF2-HMAC-SHA256, **100,000 iterations**, unique 16-byte salt per device | `backend/app/security.py` — `hash_token()`, `new_salt()` |
| Device token expiry: **90 days**; rotation via `POST /api/devices/{id}/rotate-token` | v2.0.0 — see `SECURITY_FEATURES.md` §1 |

## 7. What is deliberately NOT a threshold

- **No check is graded on a curve.** Every threshold above is absolute;
  scores are never normalised against other devices.
- **Drift has no threshold.** Any status change between two scans is
  reported (`/api/scans/{id}/drift`); there is no "ignore changes smaller
  than X" filter.
- **Unknown severities** fall back to weight 1 rather than failing the
  scan — a defensive default, not a policy decision.
