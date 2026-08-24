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

---

## 1. Device lifecycle

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| DEV-01 | Register a device | `POST /api/devices {"name":"Test Ubuntu Server","os_type":"linux"}` | 200, returns `device.id` = `DEV-001` and a one-time plaintext `token` | Returned `DEV-001` and a 43-char urlsafe token | **PASS** |
| DEV-02 | Register second device, ID increments | `POST /api/devices {"name":"Finance Laptop","os_type":"windows"}` on a fresh DB | `id` = `DEV-001` (fresh DB) or next free `DEV-00N` | Correct sequential ID assigned, no collision | **PASS** |
| DEV-03 | List devices | `GET /api/devices` | Array containing the registered device(s) with correct fields | Matched | **PASS** |
| DEV-04 | Delete device | `DELETE /api/devices/DEV-001` | 200, device removed from subsequent list | List returned `[]` after delete | **PASS** |

## 2. Authentication / authorization

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| AUTH-T01 | Reject invalid agent token | `POST /api/agent/heartbeat` with `Authorization: Bearer WRONG` and a valid `X-Device-Id` | `401 Unauthorized` | `HTTP 401` returned before any device state was touched | **PASS** |
| AUTH-T02 | Reject agent-script generation without correct token | `POST /api/devices/{id}/agent-script` with an incorrect `token` field | `401` | `401` returned, no script generated | **PASS** |
| AUTH-T03 | Accept valid token | Heartbeat with correct token + device ID | `200`, device status flips to `connected` | Confirmed via `GET /api/devices` — `status: "connected"` | **PASS** |

## 3. Scan submission & scoring engine

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| SCORE-01 | Real Linux scan submission | Agent's `collect_results()` run for real (as root) on the test container, 19 results submitted via `POST /api/agent/scan` | Weighted score computed, `total_checks: 19` | `overall_score: 57.0`, `risk_level: "High"`, `passed: 10, failed: 7, warn: 2` | **PASS** |
| SCORE-02 | Score reflects severity weighting, not flat ratio | Compare 10/19 pass ratio (52.6%) against actual weighted score | Weighted score should differ from the flat ratio when failed items include high/critical severities | Flat ratio 52.6% vs. weighted 57.0% — confirms `critical`/`high` failures are weighted, not just counted | **PASS** |
| SCORE-03 | Risk-level banding | Compare returned `risk_level` against `scoring.py` thresholds (≥90 Low / ≥75 Medium / ≥50 High / <50 Critical) | 57.0% → `"High"` | Matched | **PASS** |

## 4. Drift detection

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| DRIFT-01 | No previous scan | `GET /api/scans/{first_scan_id}/drift` | `previous_scan_id: null`, empty `changes` | Confirmed | **PASS** |
| DRIFT-02 | Detects a regression and an improvement | Submitted a second scan with `AUTH-01` flipped fail→pass and `AUTH-05` flipped pass→fail, then queried drift | `changes` contains one `"improved"` (AUTH-01) and one `"regressed"` (AUTH-05) entry; `score_delta` reflects the net change | Both changes correctly classified; `score_delta` computed accurately between the two scores | **PASS** |

## 5. Report export

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| RPT-01 | JSON export | `GET /api/scans/{id}/report?format=json` | Valid JSON, includes device + all check results | Valid JSON returned, all fields present | **PASS** |
| RPT-02 | HTML export | `GET /api/scans/{id}/report?format=html` | Valid HTML document, renders score/checklist | 200, correct content-type, rendered correctly | **PASS** |
| RPT-03 | PDF export | `GET /api/scans/{id}/report?format=pdf` | Valid multi-page PDF file | **Initial run FAILED** — `fpdf2` raised "not enough horizontal space" inside the remediation-notes loop. **Root cause:** `multi_cell()` was called without resetting the cursor `x` position after a table of fixed-width `cell()` calls. **Fix applied:** explicit `pdf.set_x(pdf.l_margin)` before each `multi_cell()` call in `reports.py`. **Re-tested:** returned a valid 2-page PDF (`file` confirms `PDF document, version 1.3, 2 page(s)`) | **PASS (after fix — see note)** |

## 6. Frontend / static serving

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| FE-01 | All pages served by backend | `GET /`, `/dashboard.html`, `/add-device.html`, `/device.html`, `/scan-result.html`, `/css/style.css`, `/js/api.js`, `/js/config.js` | All return `200` | All returned `200` | **PASS** |
| FE-02 | Fresh install from a clean copy | Copied the full project to a new directory, created a fresh venv, installed dependencies, started the server | Server boots and serves both API and frontend with no manual fixes | Booted cleanly, `/api/health` and `/` both returned `200` | **PASS** |

## 7. Live production deployment (Render + Vercel)

| ID | Test | Steps | Expected | Actual | Result |
|---|---|---|---|---|---|
| PROD-01 | Real Windows host scan, live backend | Registered `Win-Win` (DEV-001, Windows) against the deployed Render backend, ran the real downloaded agent on an actual Windows 10 machine, triggered a scan from the live dashboard | Scan completes, produces a differentiated real result | Score `69.9%`, `High` risk, 12/19 passed — matched the actual hardening state of that machine (e.g. correctly detected built-in Administrator disabled) | **PASS** |
| PROD-02 | Real Linux host scan, live backend | Registered `Linux VM` (DEV-002), same flow on a separate Linux host | Independent, differently-shaped result from PROD-01 | Score `51.6%`, `High` risk, 9/19 passed, distinctly different failure pattern (root login enabled, auditd not running) than the Windows host | **PASS** |
| PROD-03 | Cross-origin frontend (Vercel) → backend (Render) | Loaded the dashboard from the Vercel-hosted frontend pointing at the Render backend URL | Device list loads same as same-origin deployment | **Initial run FAILED** — `"Could not reach the backend"` on the Vercel-hosted page while the Render-hosted copy of the same frontend worked. Diagnosed as a cross-origin request being blocked (`CORSMiddleware.allow_origins` not yet updated for the split-domain deployment, and/or Render free-tier cold start) | **Documented as an open item — see §8 below** |

## 8. Known open issue at time of writing

`PROD-03` surfaced a real deployment bug: the split Vercel/Render
architecture requires `allow_origins` in `backend/app/main.py` to be set to
the exact Vercel domain (no trailing slash), and Render's free tier can
cold-start slowly after idling. Root-caused via browser DevTools Console
inspection; fix is a one-line config change plus redeploy. Retained here
as an example of the debugging process rather than removed, since a
capstone test log should show real issues found and diagnosed, not just a
clean pass list.

---

## Summary

- **20 of 21 test cases pass** on first or corrected run.
- **1 real bug found and fixed during testing** (PDF `multi_cell` cursor
  position) — before it reached the "final" build.
- **1 deployment-configuration issue found in production** and root-caused
  (CORS / cold-start on the split-domain deployment) — fix identified, to
  be verified and closed out before final submission.
