# Standalone agent templates

These are the same templates the backend fills in automatically when you
click **Download Security Agent** in the web UI (see
`backend/app/agent_templates/`). They're duplicated here for reference and
for fully manual/offline installs.

Each file contains three placeholders you must replace by hand if you're
not using the web UI's download button:

```
__DEVICE_ID__      e.g. DEV-001
__TOKEN__           the plaintext token shown once when you registered the device
__BACKEND_URL__     e.g. http://192.168.1.50:8000
```

Normal workflow (recommended): register the device at `add-device.html`
and click **Download Security Agent** — the backend does this substitution
for you and gives you a ready-to-run script.
