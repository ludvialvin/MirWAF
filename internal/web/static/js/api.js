/* Klien API dashboard WAF */
(function () {
  "use strict";

  const TOKEN_KEY = "waf_token";
  const CSRF_KEY = "waf_csrf";

  const Api = {
    token() {
      return localStorage.getItem(TOKEN_KEY) || "";
    },
    setToken(t) {
      if (t) localStorage.setItem(TOKEN_KEY, t);
      else localStorage.removeItem(TOKEN_KEY);
    },
    csrf() {
      return localStorage.getItem(CSRF_KEY) || "";
    },
    setCSRF(t) {
      if (t) localStorage.setItem(CSRF_KEY, t);
      else localStorage.removeItem(CSRF_KEY);
    },
    async request(method, path, body) {
      const headers = { Accept: "application/json" };
      const token = this.token();
      if (token) headers["Authorization"] = "Bearer " + token;
      if (!token) {
        // Autentikasi cookie: sertakan token CSRF untuk request mutasi.
        const csrf = this.csrf();
        if (csrf) headers["X-CSRF-Token"] = csrf;
      }
      let payload;
      if (body !== undefined) {
        headers["Content-Type"] = "application/json";
        payload = JSON.stringify(body);
      }
      const res = await fetch(path, { method, headers, body: payload, credentials: "same-origin" });
      let data = null;
      const text = await res.text();
      try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text }; }
      if (res.status === 401 && !path.endsWith("/api/login")) {
        this.setToken("");
        if (window.App && window.App.onUnauthorized) window.App.onUnauthorized();
      }
      if (!res.ok) {
        let msg = (data && (data.error || data.message)) || ("HTTP " + res.status);
        // Pesan error backend berbahasa Indonesia; terjemahkan bila bahasa
        // aktif bukan Indonesia.
        if (window.I18n && I18n.serverMessage) msg = I18n.serverMessage(msg);
        const err = new Error(msg);
        err.status = res.status;
        err.data = data;
        throw err;
      }
      return data;
    },
    get(path) { return this.request("GET", path); },
    post(path, body) { return this.request("POST", path, body === undefined ? {} : body); },
    put(path, body) { return this.request("PUT", path, body); },
    del(path) { return this.request("DELETE", path); },
  };

  window.Api = Api;
})();
