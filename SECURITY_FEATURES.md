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
- **Token lifecycle (v2.0.0):** device tokens **expire 90 days** after
  creation/rotation. Rotate with `POST /api/devices/{id}/rotate-token` —
  rotation immediately invalidates the old token and returns a new
  show-once token; the agent script must then be re-downloaded, since it
  embeds the token. Deleting the device revokes its token immediately.
  Devices created before v2.0.0 have no expiry recorded (`token_expires_at
  = NULL`) and are treated as expired: their agents get `401` and the
  device must be re-registered under a user account.

**Limitation:** rotation is per device and manual — there is no automatic
rotation schedule and no bulk-rotation endpoint. An agent whose token
expires stops reporting until someone rotates it and re-downloads the
agent.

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

## 4. Input validation at the API boundary — and canonical-set enforcement

**Where:** `backend/app/schemas.py`, `backend/app/routers/agent.py`,
`backend/app/rules.py`

Two layers, both server-side:

1. **Pydantic shape validation.** All request/response bodies are typed
   and validated through **Pydantic models** (`DeviceCreate`,
   `ScanSubmit`, `CheckResultIn`, etc.) before any handler logic runs.
   `os_type` is constrained to a strict pattern (`^(linux|windows)$`),
   rejecting anything else at the framework level. Malformed or missing
   fields are rejected with a `422` before reaching business logic or the
   database layer.
2. **Canonical-set validation (v2.0.0, implemented in this release).**
   A scan submission is not trusted just because it is well-formed.
   Every submitted result is checked against the canonical 31-control
   set for the device's OS in `backend/app/rules.py`: the submission must
   contain exactly that set — missing, unknown, duplicate, or wrong-OS
   `check_id`s are rejected with a `422` and no scan is recorded. For
   results that do refer to a real canonical check, the submitted
   `category`, `title`, `severity`, `reference`, and `remediation` are
   **overwritten from the canonical registry** (not rejected): an agent
   cannot relabel a critical failure as low severity, because the server
   never uses the agent's severity. This is what makes the score
   meaningful: an agent (or an attacker with a stolen device token)
   cannot invent a passing control or submit results for checks the agent
   never ran. Agents older than v2.0.0 — which submit the old 19-control
   shape — are rejected for the missing checks and must be re-downloaded.

**Limitation:** validation is syntactic + canonical, not semantic. The
server cannot independently verify that a host really has its firewall
enabled — it verifies that the *claim* is well-formed and refers to a
real control. A compromised agent with a valid token could still submit
false `pass` results for real controls; that is why device tokens are
90-day expiring, rotatable, and revocable (§1), and why the agent script
is checksum-verified before it is run (§10).

## 5. Parameterized database access (SQL injection prevention)

**Where:** `backend/app/models.py`, all routers

- All database access goes through **SQLAlchemy's ORM query interface**
  (`db.query(Device).filter(...)`) — no raw/string-concatenated SQL exists
  anywhere in the codebase, which structurally rules out SQL injection via
  device names, hostnames, or any other user-supplied field.

## 6. CORS as an explicit, documented control (not an oversight)

**Where:** `backend/app/main.py`

- Cross-Origin Resource Sharing is **restricted to the deployed frontend
  origin**: `allow_origins=["https://compliancity.vercel.app"]`. Only the
  Vercel-hosted frontend may call the API cross-origin. Local development
  needs no extra origin because the backend serves the frontend itself
  (same origin).
- The earlier wide-open (`allow_origins=["*"]`) setting was a local-dev
  convenience that caused a real production incident (see Test Results,
  PROD-03): the split Vercel/Render deployment failed until the origin
  was set to the exact Vercel domain. The restricted setting is the fix
  for that incident, and any additional frontend origin must be added
  deliberately — never by reopening to `*`.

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

## 9. User authentication (JWT) and device ownership — v2.0.0

**Where:** `backend/app/routers/auth.py` (new in v2.0.0),
`backend/app/security.py`

- The dashboard is no longer single-operator-anonymous. Users create an
  account and sign in; sign-in issues a **JWT** signed with the
  `JWT_SECRET` environment variable (generated by Render in `render.yaml`,
  or set by hand in a manual deploy — see `docs/RENDER_DEPLOY.md`).
- **Every dashboard API requires that JWT.** A request without a valid
  token gets `401`; a request for another user's device gets `404`
  (indistinguishable from "does not exist", so device IDs cannot be
  enumerated across accounts).
- **Devices are owned.** A device belongs to the user who registered it,
  and a user can only list, view, scan, rotate, or delete their own
  devices. Agent endpoints (`/api/agent/heartbeat`, `/api/agent/scan`)
  are unchanged — they authenticate with the per-device token (§1), not
  the user JWT — so agents keep working without a user session.
- **Legacy ownerless devices are quarantined.** Devices created before
  v2.0.0 have no owner. They are hidden from every dashboard, their
  agents cannot submit scans, and they do not appear in any user's device
  list until they are re-registered under a user account. Quarantine is
  the safe default: an unowned device must never be silently adopted by
  the first user who asks for it.
- **Session handling:** the JWT and the show-once device token are kept
  in the browser's `sessionStorage` only — closing the tab (or refreshing
  after device creation) discards them. Nothing auth-related is written
  to `localStorage` or cookies.

**Limitation:** there is no role model yet — every user is equal, and
there is no org/team sharing. Rotating `JWT_SECRET` invalidates **all**
user sessions at once (see `docs/RENDER_DEPLOY.md`); there is no
per-session revocation list.

## 10. Agent-script checksum verification — v2.0.0

**Where:** device download flow (`backend/app/routers/devices.py`,
dashboard add-device page)

- The agent is a plain-text Python script with a device token embedded
  in it, downloaded over HTTPS and then executed with elevated privilege.
  That makes a tampered download a direct path to host compromise — so
  the dashboard shows the **SHA256 checksum** of the exact script it
  generated, next to the download button, and the operator is expected
  to verify it before running the script:
  ```bash
  # Linux
  sha256sum ~/Downloads/agent_linux.py

  # Windows (PowerShell)
  Get-FileHash ~/Downloads/agent_windows.py -Algorithm SHA256
  ```
- The printed hash must match the dashboard value **exactly**. A
  mismatch means the file was altered in transit, corrupted, or replaced
  — delete it, re-download, and if the mismatch repeats, treat the
  download path as untrusted and investigate before running anything.
- This is a manual, human-checked step, not an automated signature
  check: the agent is distributed as readable source (see the
  out-of-scope table below), so anyone can audit exactly what it does
  before running it — the checksum only proves the file you run is the
  file the backend generated.

---

## 11. Canonical control set and scoring — v2.0.0

**Where:** `backend/app/rules.py`, `backend/app/routers/agent.py`,
`backend/app/scoring.py`

- The canonical registry (`CONTROL_SET_VERSION = "2.0.0"`) defines **31
  controls per OS** (34 distinct IDs; Linux-only NET-03/NET-04/AUTH-06,
  Windows-only NET-07/NET-08/AUTH-11, the rest shared across 8 categories).
  Scan submissions must contain exactly that set for the device's OS:
  missing or unknown `check_id`s are rejected with `422`.
- Title, severity, category, reference and remediation are taken from the
  server registry on submit, never from agent-supplied strings.
- Scoring: the denominator is the full canonical set for the OS, weighted
  by server-known severity (critical 10, high 7, medium 4, low 2);
  **only `pass` earns credit** — `warn`/`error`/`fail`/`unevaluated` earn
  0. Risk bands: ≥90 Low, ≥75 Medium, ≥50 High, else Critical.

**Limitation:** validation is syntactic + canonical, not semantic. The
server cannot independently verify that a host really has its firewall
enabled — it verifies that the *claim* is well-formed and refers to a real
control. A compromised agent with a valid token could still submit false
`pass` results for real controls; that is why device tokens are 90-day
expiring, rotatable, and revocable (§1), and why the agent script is
checksum-verified before it is run (§10).

---

## Explicitly out of scope (documented, not hidden)

| Not implemented | Why it's acceptable for this project's scope |
|---|---|
| Multi-user orgs / RBAC on the web UI | v2.0.0 added per-user JWT auth (§9); organisations, teams, and roles are still future — see README §8 "Possible extensions" |
| Rate limiting on the API | Would be required before public multi-tenant exposure; not required for a lab/demo deployment |
| Signed/verified agent binaries | Agent is distributed as readable source (arguably a *transparency* feature — anyone can audit exactly what it does before running it). The SHA256 checksum step (§10) covers integrity of the generated file; code signing would be the next step |

This table exists so a reviewer sees these as conscious scoping decisions
made under a deadline, with a stated reason, rather than gaps discovered
during review.
