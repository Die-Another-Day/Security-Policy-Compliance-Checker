// Thin fetch wrapper for the backend API.
//
// Security notes:
// - The user JWT (sessionStorage, key spcc_jwt) is sent as
//   `Authorization: Bearer <jwt>` on every API call when present.
// - A 401 response means the JWT is missing/expired/invalid: the stored
//   JWT is cleared and the user is sent to the login page.
// - Device tokens are NEVER stored here (no localStorage TokenStore —
//   removed). A device token lives only in page memory for the few seconds
//   between creation/rotation and the agent-script download, and is
//   discarded as soon as its one-time display is dismissed.

const Api = {
  async request(method, path, body, opts = {}) {
    const headers = {};
    if (body) headers["Content-Type"] = "application/json";
    const jwt = Auth.getToken();
    if (jwt) headers["Authorization"] = `Bearer ${jwt}`;

    const res = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
    });
    if (res.status === 401 && !opts.allow401) {
      // Session expired / not signed in — drop the stale token and go log in.
      try { sessionStorage.removeItem("spcc_jwt"); } catch (e) {}
      if (!window.location.pathname.endsWith("login.html")) {
        window.location.href = "login.html";
      }
      throw new Error("Session expired — please log in again.");
    }
    if (!res.ok) {
      let detail = res.statusText;
      try { detail = (await res.json()).detail || detail; } catch (e) {}
      throw new Error(detail);
    }
    const contentType = res.headers.get("content-type") || "";
    if (contentType.includes("application/json")) return res.json();
    return res.text();
  },

  listDevices() { return this.request("GET", "/api/devices"); },
  getDevice(id) { return this.request("GET", `/api/devices/${id}`); },
  createDevice(name, os_type) { return this.request("POST", "/api/devices", { name, os_type }); },
  deleteDevice(id) { return this.request("DELETE", `/api/devices/${id}`); },
  // Returns the new device token (field: token). Show it once, then discard.
  rotateToken(id) { return this.request("POST", `/api/devices/${id}/rotate-token`); },
  startScan(id) { return this.request("POST", `/api/devices/${id}/start-scan`); },
  getAgentScript(id, token, backend_url) {
    return this.request("POST", `/api/devices/${id}/agent-script`, { token, backend_url });
  },
  listScans(deviceId) { return this.request("GET", `/api/devices/${deviceId}/scans`); },
  getScan(scanId) { return this.request("GET", `/api/scans/${scanId}`); },
  getDrift(scanId) { return this.request("GET", `/api/scans/${scanId}/drift`); },
  reportUrl(scanId, format) { return `${API_BASE}/api/scans/${scanId}/report?format=${format}`; },
  // Authenticated file download: report exports are protected routes, so a
  // plain <a href> cannot carry the Bearer token. Fetch as a blob instead.
  async downloadReport(scanId, format) {
    const jwt = Auth.getToken();
    const res = await fetch(`${API_BASE}/api/scans/${scanId}/report?format=${format}`, {
      headers: jwt ? { Authorization: `Bearer ${jwt}` } : {},
    });
    if (res.status === 401) {
      try { sessionStorage.removeItem("spcc_jwt"); } catch (e) {}
      window.location.href = "login.html";
      throw new Error("Session expired — please log in again.");
    }
    if (!res.ok) throw new Error(res.statusText);
    const blob = await res.blob();
    const ext = format === "pdf" ? "pdf" : format === "html" ? "html" : "json";
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `compliancity-scan-${scanId}.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  },
};

function toast(msg) {
  let el = document.getElementById("toast");
  if (!el) {
    el = document.createElement("div");
    el.id = "toast";
    el.className = "toast";
    document.body.appendChild(el);
  }
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove("show"), 2600);
}

function qs(name) {
  return new URLSearchParams(window.location.search).get(name);
}

function timeAgo(iso) {
  if (!iso) return "never";
  const diff = (Date.now() - new Date(iso + "Z").getTime()) / 1000;
  if (diff < 60) return `${Math.floor(diff)}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

function formatDate(iso) {
  if (!iso) return "-";
  const d = new Date(iso + "Z");
  return d.toLocaleString();
}

// Build DOM safely: append plain text, never innerHTML with untrusted data.
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

// Show a one-time token (device creation / rotation) with a copy button and
// a "will not be shown again" warning. `onDismiss` runs after the panel is
// removed — the caller must clear its in-memory copy of the token there.
// Returns the panel element.
function showOneTimeToken(container, token, { title, onDismiss } = {}) {
  const panel = el("div", "token-box");
  panel.style.marginTop = "16px";

  const heading = el("div", "card-title", title || "Your device token — shown once");
  heading.style.fontSize = "15px";
  panel.appendChild(heading);

  const warn = el("p", "muted",
    "Copy this token now. It will not be shown again — after you dismiss this panel it cannot be retrieved from this page.");
  warn.style.lineHeight = "1.5";
  panel.appendChild(warn);

  const row = el("div");
  row.style.display = "flex";
  row.style.gap = "8px";
  row.style.alignItems = "center";
  const value = el("code", "mono token-value", token);
  value.style.wordBreak = "break-all";
  value.style.flex = "1";
  row.appendChild(value);
  const copyBtn = el("button", "btn btn-secondary", "Copy token");
  copyBtn.type = "button";
  copyBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(token);
      toast("Token copied.");
    } catch (e) {
      // Fallback: select the text so the user can copy it manually.
      const range = document.createRange();
      range.selectNodeContents(value);
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
      toast("Token selected — press Ctrl+C / Cmd+C to copy.");
    }
  });
  row.appendChild(copyBtn);
  panel.appendChild(row);

  const dismissBtn = el("button", "btn btn-ghost btn-block", "I've copied it — dismiss");
  dismissBtn.type = "button";
  dismissBtn.style.marginTop = "12px";
  dismissBtn.addEventListener("click", () => {
    panel.remove();
    if (typeof onDismiss === "function") onDismiss();
  });
  panel.appendChild(dismissBtn);

  container.appendChild(panel);
  return panel;
}
