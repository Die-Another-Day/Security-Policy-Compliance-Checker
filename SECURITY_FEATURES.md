# Security Features — Security Policy Compliance Checker

This document lists the security mechanisms actually implemented in this
project, why each exists, and their known limitations. It is written for
capstone review — every item below is present in the shipped source code,
not aspirational.

---

## 1. Agent authentication (token-based, per device)

**Where:** `backend/app/security.py`, `backend/app/routers/agent.py`

- Every device gets a unique **256-bit random token** (`secrets.token_urlsafe(32)`)
  generated at registration.
- The token is shown to the browser **exactly once**, at creation time. The
  backend never stores it in plaintext or reversible form.
- Storage uses **PBKDF2-HMAC-SHA256 with 100,000 iterations** and a unique
  16-byte random salt per device (`hash_token()` / `new_salt()`), the same
  class of KDF used for password storage — chosen because a device token is
  functionally a long-lived credential, not a session ID.
- Every agent request (`/api/agent/heartbeat`, `/api/agent/scan`) must
  present both `X-Device-Id` and `Authorization: Bearer <token>`. The
  backend re-derives the hash from the presented token and compares it to
  the stored hash using `hmac.compare_digest()` — a constant-time
  comparison that prevents timing side-channel attacks on the check itself.
- A request with a wrong or missing token returns `401` before touching any
  device data (verified in testing — see Test Results, §2).

**Limitation:** no token rotation or expiry is implemented — a leaked
token remains valid until the device is deleted. Documented as a
known gap, not hidden.

## 2. Least-disclosure agent script generation

**Where:** `backend/app/routers/devices.py` (`get_agent_script`)

- Generating a ready-to-run agent script requires the caller to
  **re-submit the plaintext token**, which the backend verifies against
  the stored hash before building the script. The backend cannot generate
  a valid agent script for a device without proof the caller already holds
  that device's credential — it has no plaintext copy to hand out on
  request.

## 3. Principle of least privilege in the agent itself

**Where:** `agent/agent_linux.py.template`, `agent/agent_windows.py.template`

- The agent **only reads** local configuration (files, service status,
  `ss`/`netstat`, PowerShell `Get-*` cmdlets). It never writes to, modifies,
  or remediates the target system — reducing the blast radius if an agent
  script or its token were ever compromised.
- Checks that require elevated privilege to answer definitively
  (`/etc/shadow` contents, SAM hive ACLs, empty-password enumeration)
  **degrade to an honest `WARNING`** rather than silently failing open or
  fabricating a pass — the agent does not claim more visibility than it
  actually has.

## 4. Input validation at the API boundary

**Where:** `backend/app/schemas.py`

- All request/response bodies are typed and validated through **Pydantic
  models** (`DeviceCreate`, `ScanSubmit`, `CheckResultIn`, etc.) before any
  handler logic runs. `os_type` is constrained to a strict pattern
  (`^(linux|windows)$`), rejecting anything else at the framework level.
- Malformed or missing fields are rejected with a `422` before reaching
  business logic or the database layer.

## 5. Parameterized database access (SQL injection prevention)

**Where:** `backend/app/models.py`, all routers

- All database access goes through **SQLAlchemy's ORM query interface**
  (`db.query(Device).filter(...)`) — no raw/string-concatenated SQL exists
  anywhere in the codebase, which structurally rules out SQL injection via
  device names, hostnames, or any other user-supplied field.

## 6. CORS as an explicit, documented control (not an oversight)

**Where:** `backend/app/main.py`

- Cross-Origin Resource Sharing is deliberately open (`allow_origins=["*"]`)
  for local development, **and this is flagged in the README as something
  that must be restricted to the real frontend origin before any public
  deployment** — treated as a config decision to make consciously, not a
  default to leave unexamined.

## 7. Transport security is delegated, deliberately

- The app does not implement its own TLS termination. In every deployment
  path documented (Render, Docker + Caddy/Nginx), TLS is handled by the
  platform/reverse proxy in front of the app. This is the standard,
  recommended pattern for a service at this scale rather than a gap —
  rolling your own TLS termination inside the app is the higher-risk choice.

## 8. Auditability by design

**Where:** `backend/app/routers/scans.py` (`get_drift`), `models.py`

- Every scan result is retained (never overwritten), giving a permanent,
  timestamped history per device.
- The **drift detection** feature (`/api/scans/{id}/drift`) is itself a
  security control: it surfaces exactly which controls regressed between
  two points in time, which is the mechanism a real SOC would use to catch
  a configuration change that silently weakened a host's posture.

---

## Explicitly out of scope (documented, not hidden)

| Not implemented | Why it's acceptable for this project's scope |
|---|---|
| Multi-user auth / RBAC on the web UI | Single-operator tool, not a SaaS — see README §8 "Possible extensions" |
| Token rotation/revocation UI | Deletion of the device revokes it; rotation is a documented future item |
| Rate limiting on the API | Would be required before public multi-tenant exposure; not required for a lab/demo deployment |
| Signed/verified agent binaries | Agent is distributed as readable source (arguably a *transparency* feature — anyone can audit exactly what it does before running it) |

This table exists so a reviewer sees these as conscious scoping decisions
made under a deadline, with a stated reason, rather than gaps discovered
during review.
