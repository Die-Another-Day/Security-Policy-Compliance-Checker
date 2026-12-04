// Shared auth helper (JWT user auth).
//
// The user JWT lives ONLY in sessionStorage (key spcc_jwt): it is cleared
// when the tab closes and is never written to localStorage. Device tokens
// are never stored at all — they live only in page memory (see
// add-device.html / device.html) and are shown once, then discarded.
//
// Auth contract (implemented by the backend workstream; see README notes):
//   POST /api/auth/register  {email, password} -> {access_token, token_type}
//   POST /api/auth/login     {email, password} -> {access_token, token_type}

const JWT_KEY = "spcc_jwt";

const Auth = {
  getToken() {
    try { return sessionStorage.getItem(JWT_KEY); } catch (e) { return null; }
  },

  isAuthenticated() {
    return !!this.getToken();
  },

  _storeToken(data) {
    const token = data && data.access_token;
    if (!token) throw new Error("Auth response did not include an access token.");
    sessionStorage.setItem(JWT_KEY, token);
    return token;
  },

  async _authRequest(path, email, password) {
    const res = await fetch(`${API_BASE}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    if (!res.ok) {
      let detail = res.statusText;
      try { detail = (await res.json()).detail || detail; } catch (e) {}
      throw new Error(detail);
    }
    return this._storeToken(await res.json());
  },

  login(email, password) {
    return this._authRequest("/api/auth/login", email, password);
  },

  register(email, password) {
    return this._authRequest("/api/auth/register", email, password);
  },

  logout() {
    try { sessionStorage.removeItem(JWT_KEY); } catch (e) {}
    window.location.href = "login.html";
  },

  // Call at the top of every protected page. Unauthenticated visitors are
  // sent to the login page; the current URL is remembered so a successful
  // login can send them back.
  requireAuth() {
    if (!this.isAuthenticated()) {
      const next = window.location.pathname.split("/").pop() + window.location.search;
      sessionStorage.setItem("spcc_next", next);
      window.location.href = "login.html";
      return false;
    }
    return true;
  },

  // After a successful login/register, go back where the user was headed.
  redirectAfterLogin() {
    let next = "dashboard.html";
    try {
      const saved = sessionStorage.getItem("spcc_next");
      if (saved && !saved.startsWith("login.html")) next = saved;
      sessionStorage.removeItem("spcc_next");
    } catch (e) {}
    window.location.href = next;
  },
};

// Wire up any [data-logout] control on the page.
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-logout]").forEach(el => {
    el.addEventListener("click", (e) => { e.preventDefault(); Auth.logout(); });
  });
});
