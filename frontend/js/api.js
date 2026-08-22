// Thin fetch wrapper + local device-token store.
// Agent tokens are shown once at creation time and never retrievable from
// the backend again, so the browser caches them in localStorage purely as
// a UX convenience for this demo (re-downloading the agent script, etc).

const Api = {
  async request(method, path, body) {
    const res = await fetch(`${API_BASE}${path}`, {
      method,
      headers: body ? { "Content-Type": "application/json" } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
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
  startScan(id) { return this.request("POST", `/api/devices/${id}/start-scan`); },
  getAgentScript(id, token, backend_url) {
    return this.request("POST", `/api/devices/${id}/agent-script`, { token, backend_url });
  },
  listScans(deviceId) { return this.request("GET", `/api/devices/${deviceId}/scans`); },
  getScan(scanId) { return this.request("GET", `/api/scans/${scanId}`); },
  getDrift(scanId) { return this.request("GET", `/api/scans/${scanId}/drift`); },
  reportUrl(scanId, format) { return `${API_BASE}/api/scans/${scanId}/report?format=${format}`; },
};

const TokenStore = {
  save(deviceId, token) {
    const all = JSON.parse(localStorage.getItem("spcc_tokens") || "{}");
    all[deviceId] = token;
    localStorage.setItem("spcc_tokens", JSON.stringify(all));
  },
  get(deviceId) {
    const all = JSON.parse(localStorage.getItem("spcc_tokens") || "{}");
    return all[deviceId] || null;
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
