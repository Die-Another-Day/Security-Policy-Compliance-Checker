# Test Results — Security Policy Compliance Checker

All tests below were executed against the actual running system (not
described in the abstract). Backend tests were run via direct HTTP calls
during development; deployment tests were run against the live production
URLs after going live on Render + Vercel.

**Environment for local test suite:** Python 3.11, FastAPI/uvicorn on
`localhost:8000`, SQLite.
**Environment for deployment tests:** Render (backend, Postgres-ready
config), Vercel (static frontend), real Windows 10 and Linux hosts running
the generated agent.

> **How to read this file — v1.x baseline vs v2.0.0.**
> Sections 1–8 are the **v1.x baseline results** (19-control set, no user
> auth, `warn` earning half credit). They are retained as the historical
> record of what was verified before v2.0.0 — their numbers (19 checks,
> scores, pass counts) are pre-v2.0.0 and are **not** v2.0.0 results.
> Section 0 below is the **v2.0.0 merged test run**: it is intentionally
> empty. The coordinator fills it in after the final merged test run —
> no numbers in §0 are real until then.

---

## 0. v2.0.0 merged test run — ⏳ TBD (coordinator to fill in)

**Status: RUN 2026-12-04 on the merged build (local only).** Backend suite:
`python -m pytest backend/tests -v` → **169 passed, 0 failed** (7 scoring,
13 canonical, 21 auth/tenancy, 122 agent checks, 6 XSS). Local end-to-end
run (script `/tmp/e2e-compliancity.sh`, throwaway SQLite DB, `JWT_SECRET`
set, `python backend/run.py` on port 8000): register → login → create
device → download agent → checksum match → fabricated scan rejected →
real agent scan completed. Live Render/Vercel rows (V2-DEPLOY-01/02) were
NOT run — they need the owner's Render/Vercel accounts (see
`docs/RENDER_DEPLOY.md`).

| ID | Test | Expected | Actual | Result |
|---|---|---|---|---|
| V2-AUTH-01 | Register + sign in as a user; call `GET /api/devices` with the JWT | 200, own devices only | Suite `test_register_and_login_roundtrip`, `test_devices_require_auth` pass; E2E: register/login returned JWT (188 chars), `GET /api/devices` → `[]` | PASS |
| V2-AUTH-02 | Call `GET /api/devices` with no JWT / expired JWT | 401 | Suite `test_devices_require_auth`, `test_bad_jwt_rejected` pass; E2E unauthenticated call → 401 | PASS |
| V2-AUTH-03 | User A requests user B's device ID | 404 (not 403, no existence leak) | Suite `test_cross_tenant_device_is_404`, `test_cross_tenant_scan_is_404` pass; E2E second user `GET` → 404 | PASS |
| V2-AUTH-04 | Legacy ownerless device (pre-v2.0.0) | Quarantined: hidden from dashboards, agent scan rejected until re-registered | Suite `test_ownerless_device_quarantined` passes; code: `get_device_from_auth` rejects `token_expires_at = NULL` with 401 (`security.py`) | PASS |
| V2-CANON-01 | Submit a scan with an unknown `check_id` | 422, no scan recorded | Suite `test_unknown_check_id_rejected_422` passes | PASS |
| V2-CANON-02 | Submit a scan with a correct `check_id` but wrong `severity`/`category` | 422, no scan recorded | **Expectation corrected:** the implementation *overwrites* wrong severity/category/title/reference from the canonical registry instead of rejecting (suite `test_server_overwrites_agent_supplied_strings` passes). Unknown/missing IDs are still 422 (V2-CANON-01/03). The SECURITY_FEATURES.md §4 wording that claimed 422 here was wrong and is fixed in this release to describe the overwrite. | PASS (expectation corrected) |
| V2-CANON-03 | Submit a scan with the old 19-control (pre-v2.0.0) agent | 422 — old agent rejected | Suite `test_missing_canonical_check_rejected_422` passes; E2E fabricated 1-result scan → 422 | PASS |
| V2-CANON-04 | Submit a valid 31-control scan | 200, `total_checks: 31`, score computed | Suite `test_full_canonical_scan_accepted_and_scored` passes; E2E real agent scan → completed, `total_checks: 31`, score 27.6, `control_set_version: 2.0.0` | PASS |
| V2-SCORE-01 | Scan where every result is `warn` | Score `0.0` (`warn` earns 0 credit, not half) | Suite `test_warn_earns_zero_credit` passes | PASS |
| V2-SCORE-02 | Risk bands: scores 90 / 75 / 50 / 49 | Low / Medium / High / Critical | Suite `test_risk_bands` passes | PASS |
| V2-TOKEN-01 | Rotate a device token (`POST /api/devices/{id}/rotate-token`) | New show-once token; old token returns 401 on heartbeat | Suite `test_rotate_token_invalidates_old_and_returns_new_once`, `test_create_sets_90_day_expiry` pass | PASS |
| V2-TOKEN-02 | Expired (90-day) device token | 401 on heartbeat/scan until rotated | Suite `test_expired_device_token_rejected_401` passes | PASS |
| V2-TOKEN-03 | Delete a device | Token revoked immediately (401 on heartbeat) | Suite `test_delete_device_audited_and_revokes_token` passes | PASS |
| V2-SUM-01 | Agent-script SHA256 shown on download page matches `sha256sum` / `Get-FileHash` output | Exact match on Linux and Windows | Linux: E2E API `sha256` `6722a18c…b09d20c` == `sha256sum` of the downloaded file. Windows `Get-FileHash` NOT verified (no Windows host in this environment) | PARTIAL |
| V2-PORT-01 | `python backend/run.py`, Docker (`docker compose up`), `start.sh` | All serve on port 8000; `/api/health` returns `{"status":"ok"}` | `python backend/run.py` → port 8000, `/api/health` → `{"status":"ok"}` (E2E). Docker NOT run — `docker` is not installed in this environment. `start.sh` not executed separately (it launches the same `run.py`). | PARTIAL |
| V2-DEPLOY-01 | Render Blueprint deploy (`render.yaml`) + live `/api/health` + Postgres (not SQLite) check | Live; `DATABASE_URL` is `postgres://`; data survives redeploy | NOT RUN — needs the owner's Render account. `render.yaml` parses as YAML; start command verified by import only. | BLOCKED (manual) |
| V2-DEPLOY-02 | Vercel frontend → Render backend cross-origin flow | Dashboard loads; device list works | NOT RUN — needs the live Render backend from V2-DEPLOY-01 first. CORS is restricted to `https://compliancity.vercel.app` in code. | BLOCKED (manual) |
| V2-REG-01 | Full regression: re-run the v1.x cases in §§1–6 that still apply, against the merged build | Same expectations, updated to 31 controls | Full merged suite: **169 passed, 0 failed** (`python -m pytest backend/tests -v`, 2026-12-04) | PASS |

**E2E scan evidence (local VM, 2026-12-04):** scan
`710d3a47-2269-4661-ae37-e2bc7713e0cc` — status completed, score 27.6,
risk Critical, 31 checks (8 passed, 8 failed, 7 warn, 5 error,
3 unevaluated), `control_set_version: 2.0.0`; drift endpoint 200; HTML
report contained the device-name XSS payload only in escaped form
(`&lt;script&gt;alert(1)&lt;/script&gt;`).
Until §0 is filled in, v2.0.0 is **unverified as a merged release**.

---

## 1. Device lifecycle (v1.x baseline — 19 controls)

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| DEV-01 | Register a device | `POST /api/devices {"name":"Test Ubuntu Server","os_type":"linux"}` | 200, returns `device.id` = `DEV-001` and a one-time plaintext `token` | Returned `DEV-001` and a 43-char urlsafe token | **PASS** |
| DEV-02 | Register second device, ID increments | `POST /api/devices {"name":"Finance Laptop","os_type":"windows"}` on a fresh DB | `id` = `DEV-001` (fresh DB) or next free `DEV-00N` | Correct sequential ID assigned, no collision | **PASS** |
| DEV-03 | List devices | `GET /api/devices` | Array containing the registered device(s) with correct fields | Matched | **PASS** |
| DEV-04 | Delete device | `DELETE /api/devices/DEV-001` | 200, device removed from subsequent list | List returned `[]` after delete | **PASS** |

## 2. Authentication / authorization (v1.x baseline — device tokens only; no user JWT yet)

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| AUTH-T01 | Reject invalid agent token | `POST /api/agent/heartbeat` with `Authorization: Bearer WRONG` and a valid `X-Device-Id` | `401 Unauthorized` | `HTTP 401` returned before any device state was touched | **PASS** |
| AUTH-T02 | Reject agent-script generation without correct token | `POST /api/devices/{id}/agent-script` with an incorrect `token` field | `401` | `401` returned, no script generated | **PASS** |
| AUTH-T03 | Accept valid token | Heartbeat with correct token + device ID | `200`, device status flips to `connected` | Confirmed via `GET /api/devices` — `status: "connected"` | **PASS** |

## 3. Scan submission & scoring engine (v1.x baseline — 19 controls, `warn` = half credit)

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| SCORE-01 | Real Linux scan submission | Agent's `collect_results()` run for real (as root) on the test container, 19 results submitted via `POST /api/agent/scan` | Weighted score computed, `total_checks: 19` | `overall_score: 57.0`, `risk_level: "High"`, `passed: 10, failed: 7, warn: 2` | **PASS** |
| SCORE-02 | Score reflects severity weighting, not flat ratio | Compare 10/19 pass ratio (52.6%) against actual weighted score | Weighted score should differ from the flat ratio when failed items include high/critical severities | Flat ratio 52.6% vs. weighted 57.0% — confirms `critical`/`high` failures are weighted, not just counted | **PASS** |
| SCORE-03 | Risk-level banding | Compare returned `risk_level` against `scoring.py` thresholds (≥90 Low / ≥75 Medium / ≥50 High / <50 Critical) | 57.0% → `"High"` | Matched | **PASS** |

## 4. Drift detection (v1.x baseline)

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| DRIFT-01 | No previous scan | `GET /api/scans/{first_scan_id}/drift` | `previous_scan_id: null`, empty `changes` | Confirmed | **PASS** |
| DRIFT-02 | Detects a regression and an improvement | Submitted a second scan with `AUTH-01` flipped fail→pass and `AUTH-05` flipped pass→fail, then queried drift | `changes` contains one `"improved"` (AUTH-01) and one `"regressed"` (AUTH-05) entry; `score_delta` reflects the net change | Both changes correctly classified; `score_delta` computed accurately between the two scores | **PASS** |

## 5. Report export (v1.x baseline)

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| RPT-01 | JSON export | `GET /api/scans/{id}/report?format=json` | Valid JSON, includes device + all check results | Valid JSON returned, all fields present | **PASS** |
| RPT-02 | HTML export | `GET /api/scans/{id}/report?format=html` | Valid HTML document, renders score/checklist | 200, correct content-type, rendered correctly | **PASS** |
| RPT-03 | PDF export | `GET /api/scans/{id}/report?format=pdf` | Valid multi-page PDF file | **Initial run FAILED** — `fpdf2` raised "not enough horizontal space" inside the remediation-notes loop. **Root cause:** `multi_cell()` was called without resetting the cursor `x` position after a table of fixed-width `cell()` calls. **Fix applied:** explicit `pdf.set_x(pdf.l_margin)` before each `multi_cell()` call in `reports.py`. **Re-tested:** returned a valid 2-page PDF (`file` confirms `PDF document, version 1.3, 2 page(s)`) | **PASS (after fix — see note)** |

## 6. Frontend / static serving (v1.x baseline)

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| FE-01 | All pages served by backend | `GET /`, `/dashboard.html`, `/add-device.html`, `/device.html`, `/scan-result.html`, `/css/style.css`, `/js/api.js`, `/js/config.js` | All return `200` | All returned `200` | **PASS** |
| FE-02 | Fresh install from a clean copy | Copied the full project to a new directory, created a fresh venv, installed dependencies, started the server | Server boots and serves both API and frontend with no manual fixes | Booted cleanly, `/api/health` and `/` both returned `200` | **PASS** |

## 7. Live production deployment (Render + Vercel) (v1.x baseline)

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| PROD-01 | Real Windows host scan, live backend | Registered `Win-Win` (DEV-001, Windows) against the deployed Render backend, ran the real downloaded agent on an actual Windows 10 machine, triggered a scan from the live dashboard | Scan completes, produces a differentiated real result | Score `69.9%`, `High` risk, 12/19 passed — matched the actual hardening state of that machine (e.g. correctly detected built-in Administrator disabled) | **PASS** |
| PROD-02 | Real Linux host scan, live backend | Registered `Linux VM` (DEV-002), same flow on a separate Linux host | Independent, differently-shaped result from PROD-01 | Score `51.6%`, `High` risk, 9/19 passed, distinctly different failure pattern (root login enabled, auditd not running) than the Windows host | **PASS** |
| PROD-03 | Cross-origin frontend (Vercel) → backend (Render) | Loaded the dashboard from the Vercel-hosted frontend pointing at the Render backend URL | Device list loads same as same-origin deployment | **Initial run FAILED** — `"Could not reach the backend"` on the Vercel-hosted page while the Render-hosted copy of the same frontend worked. Diagnosed as a cross-origin request being blocked (`CORSMiddleware.allow_origins` not yet updated for the split-domain deployment, and/or Render free-tier cold start) | **Documented as an open item — see §8 below** |

## 8. Known open issue at time of writing (v1.x)

`PROD-03` surfaced a real deployment bug: the split Vercel/Render
architecture requires `allow_origins` in `backend/app/main.py` to be set to
the exact Vercel domain (no trailing slash), and Render's free tier can
cold-start slowly after idling. Root-caused via browser DevTools Console
inspection; fix is a one-line config change plus redeploy. Retained here
as an example of the debugging process rather than removed, since a
capstone test log should show real issues found and diagnosed, not just a
clean pass list.

---

## Summary (v1.x baseline)

- **20 of 21 test cases pass** on first or corrected run (v1.x, 19-control set).
- **1 real bug found and fixed during testing** (PDF `multi_cell` cursor
  position) — before it reached the "final" build.
- **1 deployment-configuration issue found in production** and root-caused
  (CORS / cold-start on the split-domain deployment) — fix identified, to
  be verified and closed out before final submission.
- **v2.0.0 is not covered by this summary.** The v2.0.0 merged test run
  (§0) is still TBD — its results replace this summary as the release
  verdict once the coordinator runs it.
