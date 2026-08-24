# Security Policy Compliance Checker

A full-stack, agent-based platform that scans Linux and Windows hosts
against a 19-control security checklist mapped to CIS Benchmarks / NIST
800-53, produces a **severity-weighted compliance score**, tracks
**configuration drift** between scans, and exports the result as PDF, HTML,
or JSON.


## Live Demo

**Live application:** [https://compliancity.vercel.app/](https://compliancity.vercel.app/)

> The deployed web application is available at the link above. The project can also be run locally using the instructions below.

```
Browser (light UI)  ──HTTP──▶  FastAPI backend  ◀──HTTP(polling)──  Agent
  register device        (SQLite, scoring,          (Linux / Windows,
  trigger scans           drift, PDF/HTML/JSON        stdlib-only Python)
  view reports             report generation)
```

---

## 1. What makes this different

Most "compliance checker" tutorials stop at a pass/fail counter. This
project is built around three ideas that actually matter for a SOC-style
workflow:

- **Severity-weighted scoring, not a flat percentage.** A disabled
  firewall (critical) and a missing screen-lock timeout (low) are not
  equally important. `backend/app/scoring.py` weights every one of the 19
  controls by severity (critical=10 … low=2) before computing the score,
  so the number on screen reflects actual risk, not just "how many boxes
  are checked."
- **Configuration drift detection.** Every scan is automatically diffed
  against the *previous* scan for that device. The result is a compact,
  git-diff-style ledger — `+ AUTH-01 FAIL → PASS` / `- AUTH-05 PASS → FAIL`
  — so you immediately see what regressed since last time, not just the
  current state in isolation. This turns a one-off checklist into an
  ongoing posture history, which is the part real compliance tooling
  actually needs and toy versions skip.
- **A genuinely agentless-feeling agent.** The downloadable script is a
  single, dependency-free Python file (stdlib only — no `pip install`
  needed on the target host) with that device's credentials already
  embedded. It polls for a scan request, runs real checks (reads
  `/etc/ssh/sshd_config`, queries `auditd`, checks `/etc/shadow`
  permissions, runs PowerShell `Get-NetFirewallProfile`, etc.), and
  degrades gracefully to `WARNING` instead of a hard failure when it
  lacks the privilege to check something definitively.

---

## 2. Project structure

```
security-compliance-checker/
├── backend/
│   ├── app/
│   │   ├── main.py                 FastAPI app, mounts frontend + routers
│   │   ├── database.py             SQLite/SQLAlchemy setup
│   │   ├── models.py               Device, Scan, CheckResult tables
│   │   ├── schemas.py              Pydantic request/response models
│   │   ├── rules.py                The 19-control checklist definition
│   │   ├── scoring.py              Severity-weighted scoring engine
│   │   ├── security.py             Token hashing + agent auth dependency
│   │   ├── reports.py              HTML + PDF report builders
│   │   ├── agent_builder.py        Injects device credentials into agent templates
│   │   ├── agent_templates/        Linux + Windows agent source (templated)
│   │   └── routers/
│   │       ├── devices.py          Register / list / delete / start-scan / download-agent
│   │       ├── agent.py            Agent heartbeat + scan submission (token-authenticated)
│   │       └── scans.py            Scan detail, drift, report export
│   ├── requirements.txt
│   └── run.py                      `python run.py` → http://localhost:8000
├── agent/                          Standalone copies of the agent templates
│   ├── agent_linux.py.template     (for manual/offline install — see agent/README.md)
│   ├── agent_windows.py.template
│   └── README.md
├── frontend/                       Static HTML/CSS/JS — no build step required
│   ├── index.html                  Welcome page
│   ├── add-device.html             Step 1–3: register device, download agent, live status
│   ├── dashboard.html              Device list with live status + latest score
│   ├── device.html                 Device detail, start scan, scan history
│   ├── scan-result.html            Score ring, drift ledger, checklist, exports
│   ├── css/style.css
│   └── js/{config.js, api.js}
├── data/                           SQLite database lives here at runtime
├── Dockerfile
├── docker-compose.yml
├── start.sh / start.bat            One-command local launcher
└── README.md                       You are here
```

---

## 3. The checklist (19 controls, 4 categories)

| Category | Controls |
|---|---|
| **Authentication** | Password complexity · Password expiration · Account lockout · Root/Administrator login · Empty passwords · Unauthorized privileged accounts |
| **Network** | Host firewall · Open listening ports · SSH/SMB/RDP hardening · Password-based remote auth · Legacy insecure services |
| **Logging** | Audit logging service · Authentication event logging · Log rotation/retention · Log file permissions |
| **System** | Patch status · Unnecessary running services · Sensitive file permissions · Session/screen-lock timeout |

Every control carries a severity (`critical` / `high` / `medium` / `low`)
and a CIS Benchmark / NIST 800-53 reference — see `backend/app/rules.py`
for the full definitions and remediation text used in reports.

---

## 4. Local testing

You need **Python 3.10+**. No Node.js, no build step — the frontend is
plain HTML/CSS/JS served directly by the backend.

### Option A — one command

```bash
# Linux / macOS
./start.sh

# Windows
start.bat
```

This creates a virtual environment, installs dependencies, and starts the
server at **http://localhost:8000** — which serves both the API and the
web UI from the same origin.

### Option B — manual

```bash
cd backend
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

Then open **http://localhost:8000** in a browser.

### Walking through the product (Live or Local)

1. **Welcome page** (`/`) — click **Add Device**.
2. **Add Device** — name the host, pick Linux or Windows, confirm the
   backend URL (defaults to `http://localhost:8000`, correct for local
   testing), click **Register Device**. You'll get an Agent ID (e.g.
   `DEV-001`) and a **Download Security Agent** button.
3. Download the script and run it **on the machine you want to scan** —
   for local testing that can just be this same machine:
   ```bash
   # Linux
   sudo python3 ~/Downloads/agent_linux.py     # sudo = complete results
   python3 ~/Downloads/agent_linux.py           # without sudo = a few checks WARN instead

   # Windows (as Administrator for a complete scan)
   python agent_windows.py
   ```
   The add-device page polls automatically — within a few seconds the
   status flips to **🟢 Connected**.
4. Go to the **Dashboard**, open the device, click **▶ Start Compliance
   Scan**. The running agent picks up the request on its next heartbeat
   (≈5s), runs all 19 checks, and submits results.
5. Click **View Report** — see the weighted score ring, risk level,
   full checklist with remediation guidance, and (from the second scan
   onward) the **drift ledger** showing what changed since last time.
6. Export as **PDF**, **HTML**, or **JSON** from the report page.

To see drift detection in action, edit one config item the agent checks
(e.g. toggle `PermitRootLogin` in `/etc/ssh/sshd_config`) and run **Start
Compliance Scan** again.

### Testing against a *different* machine on your network

Register the device with the backend URL set to your host's LAN address
(e.g. `http://192.168.1.50:8000`) instead of `localhost`, so the remote
agent can reach it. Make sure port 8000 is reachable from that machine
(see firewall note in §6).

---

## Live Deployment

The current web application is deployed at:

**https://compliancity.vercel.app/**

Use the live URL to access the frontend. For agent-based scanning, the generated
agent must point to the deployed backend URL rather than `localhost`.

## 5. Deployment

The backend serves the frontend itself, so **one container is the whole
product**.

### Docker (recommended)

```bash
docker compose up -d --build
```

The app is now at `http://<host>:8000`, with SQLite data persisted in the
`compliance-data` named volume. To use Postgres/MySQL instead, uncomment
the `DATABASE_URL` line in `docker-compose.yml` and point it at your
database (SQLAlchemy handles either transparently — no code changes
needed).

### Plain VPS (systemd)

```bash
git clone <this repo> /opt/compliance-checker
cd /opt/compliance-checker/backend
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

Create `/etc/systemd/system/compliance-checker.service`:

```ini
[Unit]
Description=Security Policy Compliance Checker
After=network.target

[Service]
WorkingDirectory=/opt/compliance-checker/backend
ExecStart=/opt/compliance-checker/backend/.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
Restart=always
User=www-data

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now compliance-checker
```

Put Nginx or Caddy in front for TLS:

```
# Caddy — automatic HTTPS
compliance.yourdomain.com {
    reverse_proxy localhost:8000
}
```

### PaaS (Render / Railway / Fly.io)

The included `Dockerfile` works as-is on any container-based PaaS:
point it at this repo, set the port to `8000`, and (optionally) attach a
managed Postgres instance via `DATABASE_URL`.

**After deploying**, remember to regenerate agent downloads with the
real public backend URL (the "Backend URL" field on the Add Device page)
so agents on remote hosts point at your deployed server, not
`localhost`.

---

## 6. Security notes (read before exposing this publicly)

This is a portfolio-grade / internal-tool-grade implementation. Before
using it beyond local testing or a trusted internal network:

- **Agent tokens** are stored as salted PBKDF2-SHA256 hashes (never
  plaintext) and are shown to the browser exactly once, at device
  creation. There is currently no token rotation/revocation UI beyond
  deleting the device — add one if agents will live for a long time.
- **CORS is wide open** (`allow_origins=["*"]`) for local development
  convenience. Restrict `app/main.py`'s `CORSMiddleware` to your actual
  frontend origin before deploying publicly.
- **No TLS by default.** Agent tokens travel in an `Authorization`
  header — put this behind HTTPS (see the Caddy/Nginx example above)
  before running it across an untrusted network.
- **Firewall:** if agents need to reach the backend from other hosts,
  open port 8000 (or whatever you map it to) on the backend host.
- Several checks (`/etc/shadow` contents, SAM hive ACLs, empty-password
  enumeration) require root/Administrator to evaluate definitively — the
  agent is transparent about this and reports `WARNING` rather than a
  false pass/fail when it lacks privilege.

---

## 7. API reference (summary)

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/devices` | Register a device → returns `{device, token}` (token shown once) |
| GET | `/api/devices` | List devices with live connection status |
| GET | `/api/devices/{id}` | Device detail |
| DELETE | `/api/devices/{id}` | Remove a device |
| POST | `/api/devices/{id}/start-scan` | Flag a pending scan for the next agent heartbeat |
| POST | `/api/devices/{id}/agent-script` | Generate a ready-to-run agent script (requires the token) |
| POST | `/api/agent/heartbeat` | Agent check-in (token-authenticated) |
| POST | `/api/agent/scan` | Agent submits scan results (token-authenticated) |
| GET | `/api/devices/{id}/scans` | Scan history for a device |
| GET | `/api/scans/{id}` | Full scan detail with all check results |
| GET | `/api/scans/{id}/drift` | Diff against the previous scan |
| GET | `/api/scans/{id}/report?format=pdf\|html\|json` | Export a report |
| GET | `/api/rules` | The canonical 19-control checklist definition |

Interactive Swagger docs are always available at `/docs` while the
backend is running.

---

## 8. Possible extensions

- Scheduled/recurring scans (cron-style) instead of manual trigger only
- Score trend chart across a device's full scan history
- Multi-tenant auth (org accounts, RBAC) for a real SaaS deployment
- Slack/email webhook on drift regression of a critical control
- macOS agent variant

---

Built as a complete, runnable reference implementation — not a sample.
Everything under `backend/`, `frontend/`, and `agent/` is real, working
code that was exercised end-to-end (device registration → real agent
scan → weighted scoring → drift detection → PDF/HTML/JSON export) before
being packaged.