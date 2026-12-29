/* Shell aplikasi: auth, router, toast, modal, util */
(function () {
  "use strict";

  const App = {
    state: { user: null, routes: {} },
    pages: {},

    /* ---------- tema (dark mode) ---------- */
    theme: {
      PREF_KEY: "waf_theme",
      pref() {
        try {
          const v = localStorage.getItem(this.PREF_KEY);
          if (v === "dark" || v === "light" || v === "system") return v;
        } catch (e) {}
        return "system";
      },
      isLight(pref) {
        if (pref === "light") return true;
        if (pref === "dark") return false;
        return !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches);
      },
      apply(pref) {
        const p = pref || this.pref();
        document.documentElement.classList.toggle("light", this.isLight(p));
        document.documentElement.setAttribute("data-theme", p);
      },
      setTheme(pref) {
        if (pref !== "dark" && pref !== "light") pref = "system";
        try { localStorage.setItem(this.PREF_KEY, pref); } catch (e) {}
        this.apply(pref);
      },
      init() {
        this.apply();
        if (!window.matchMedia) return;
        const mql = window.matchMedia("(prefers-color-scheme: light)");
        const onSystemChange = () => { if (this.pref() === "system") this.apply("system"); };
        if (mql.addEventListener) mql.addEventListener("change", onSystemChange);
        else if (mql.addListener) mql.addListener(onSystemChange);
      },
    },

    /* ---------- helpers ---------- */
    h(s) {
      return String(s === undefined || s === null ? "" : s)
        .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
    },
    fmtTime(v) {
      if (!v) return "-";
      const d = new Date(v);
      if (isNaN(d)) return "-";
      const loc = window.I18n ? I18n.locale() : "en-GB";
      return d.toLocaleString(loc, { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });
    },
    fmtDate(v) {
      if (!v) return "-";
      const d = new Date(v);
      if (isNaN(d)) return "-";
      const loc = window.I18n ? I18n.locale() : "en-GB";
      return d.toLocaleDateString(loc, { day: "2-digit", month: "short", year: "numeric" });
    },
    fmtNumber(n) {
      if (n === null || n === undefined) return "-";
      const loc = window.I18n ? I18n.locale() : "en-GB";
      return Number(n).toLocaleString(loc);
    },

    toast(msg, type) {
      const root = document.getElementById("toast-root");
      const colors = {
        success: "bg-emerald-600", error: "bg-rose-600",
        info: "bg-slate-700", warn: "bg-amber-600",
      };
      const el = document.createElement("div");
      el.className = "rounded-lg px-4 py-2.5 text-sm text-white shadow-lg transition " + (colors[type] || colors.info);
      el.textContent = msg;
      el.style.opacity = "0";
      root.appendChild(el);
      requestAnimationFrame(() => { el.style.opacity = "1"; });
      setTimeout(() => {
        el.style.opacity = "0";
        setTimeout(() => el.remove(), 250);
      }, 3200);
    },

    modal(opts) {
      const root = document.getElementById("modal-root");
      const wide = opts.wide ? "modal-panel-wide" : "";
      root.innerHTML = `
        <div class="modal-backdrop" data-modal-close="1">
          <div class="modal-panel ${wide}" role="dialog" aria-modal="true">
            <div class="flex items-center justify-between border-b border-slate-800 px-5 py-4">
              <h3 class="text-base font-semibold text-white">${App.h(opts.title || "")}</h3>
              <button class="btn-ghost p-1" data-modal-close="1" aria-label="${App.h(t("Close"))}">
                <svg class="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" d="M6 6l12 12M18 6L6 18"/></svg>
              </button>
            </div>
            <div class="max-h-[75vh] overflow-y-auto p-5">${opts.body || ""}</div>
            ${opts.footer ? `<div class="flex justify-end gap-2 border-t border-slate-800 px-5 py-4">${opts.footer}</div>` : ""}
          </div>
        </div>`;
      root.classList.remove("hidden");
      root.querySelectorAll("[data-modal-close]").forEach((el) => {
        el.addEventListener("click", (e) => {
          if (el.classList.contains("modal-backdrop")) {
            // Klik latar menutup modal; klik di dalam panel tidak.
            if (e.target === el) App.closeModal();
          } else {
            // Tombol close (termasuk saat klik ikon SVG di dalamnya).
            App.closeModal();
          }
        });
      });
      if (opts.onMount) opts.onMount(root);
    },
    closeModal() {
      const root = document.getElementById("modal-root");
      root.classList.add("hidden");
      root.innerHTML = "";
    },
    confirm(message, title) {
      return new Promise((resolve) => {
        App.modal({
          title: title || t("Confirm"),
          body: `<p class="text-sm text-slate-300">${App.h(message)}</p>`,
          footer: `<button class="btn-secondary" id="confirm-no">${App.h(t("Cancel"))}</button>
                   <button class="btn-danger" id="confirm-yes">${App.h(t("Yes, continue"))}</button>`,
        });
        document.getElementById("confirm-no").onclick = () => { App.closeModal(); resolve(false); };
        document.getElementById("confirm-yes").onclick = () => { App.closeModal(); resolve(true); };
      });
    },

    /* ---------- auth ---------- */
    async login(username, password) {
      const res = await Api.post("/api/login", { username, password });
      Api.setToken(res.token);
      Api.setCSRF(res.csrf || "");
      this.state.user = res.user;
      this.showApp();
    },
    logout() {
      Api.post("/api/logout").catch(() => {});
      Api.setToken("");
      Api.setCSRF("");
      this.state.user = null;
      this.showLogin();
    },
    showLogin() {
      document.getElementById("login-view").classList.remove("hidden");
      document.getElementById("login-view").classList.add("flex");
      document.getElementById("app-view").classList.add("hidden");
    },
    showApp() {
      document.getElementById("login-view").classList.add("hidden");
      document.getElementById("login-view").classList.remove("flex");
      document.getElementById("app-view").classList.remove("hidden");
      if (this.state.user) {
        document.getElementById("user-name").textContent = this.state.user.username;
        document.getElementById("user-avatar").textContent = (this.state.user.username || "A")[0].toUpperCase();
      }
      this.route();
    },
    onUnauthorized() {
      this.showLogin();
    },

    /* ---------- router ---------- */
    register(name, page) {
      this.pages[name] = page;
    },
    async route() {
      const hash = location.hash.replace(/^#\/?/, "") || "dashboard";
      const path = hash.split("?")[0] || "dashboard";
      let name = path;
      let navName = path;
      let routeParam = "";
      // Detail config situs: #/sites/<id>
      if (path.startsWith("sites/")) {
        name = "siteconfig";
        navName = "sites";
        routeParam = path.slice("sites/".length);
      }
      this.state.routeParam = routeParam;
      const page = this.pages[name] || this.pages.dashboard;
      document.querySelectorAll("[data-nav]").forEach((el) => {
        el.classList.toggle("active", el.dataset.nav === navName);
      });
      const titles = {
        dashboard: t("Dashboard"), logs: t("Request Logs"), applog: t("App Log"), sites: t("Sites & Proxy"),
        siteconfig: t("Site Configuration"),
        rules: t("WAF Rules"), iprules: t("IP Rules"), cve: t("CVE Feed"),
        ssl: t("SSL & Certificates"), letsencrypt: t("Let's Encrypt"),
        cloudflare: t("Cloudflare"), ai: t("AI Monitoring"), settings: t("Settings"),
      };
      document.getElementById("page-title").textContent = titles[name] || t("Dashboard");
      document.getElementById("sidebar").classList.add("-translate-x-full");
      document.getElementById("sidebar-backdrop").classList.add("hidden");
      const content = document.getElementById("content");
      content.innerHTML = `<div class="flex items-center gap-3 text-sm text-slate-400"><span class="spinner"></span> ${this.h(t("Loading..."))}</div>`;
      try {
        await page.render(content);
      } catch (err) {
        content.innerHTML = `<div class="card p-5 text-sm text-rose-300">${this.h(t("Failed to load page: {error}", { error: I18n.serverMessage(err.message) }))}</div>`;
      }
    },

    // Dipanggil setelah preferensi bahasa berubah: perbarui teks statis lalu
    // render ulang halaman aktif (bila pengguna sudah login).
    onLanguageChange() {
      if (window.I18n) I18n.applyDocument();
      if (this.state.user) this.route();
    },

    /* ---------- boot ---------- */
    async boot() {
      App.theme.init();
      if (window.I18n) {
        document.documentElement.setAttribute("lang", I18n.lang());
        I18n.applyDocument();
      }
      document.getElementById("login-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        const errEl = document.getElementById("login-error");
        errEl.classList.add("hidden");
        try {
          await App.login(
            document.getElementById("login-username").value.trim(),
            document.getElementById("login-password").value
          );
        } catch (err) {
          errEl.textContent = I18n.serverMessage(err.message) || t("Login failed");
          errEl.classList.remove("hidden");
        }
      });
      document.getElementById("logout-btn").addEventListener("click", () => App.logout());
      document.getElementById("menu-toggle").addEventListener("click", () => {
        document.getElementById("sidebar").classList.remove("-translate-x-full");
        document.getElementById("sidebar-backdrop").classList.remove("hidden");
      });
      document.getElementById("sidebar-backdrop").addEventListener("click", () => {
        document.getElementById("sidebar").classList.add("-translate-x-full");
        document.getElementById("sidebar-backdrop").classList.add("hidden");
      });
      document.getElementById("refresh-btn").addEventListener("click", () => App.route());
      window.addEventListener("hashchange", () => { if (App.state.user) App.route(); });

      // Coba sesi yang ada (cookie/token)
      try {
        const me = await Api.get("/api/me");
        this.state.user = me;
        this.showApp();
      } catch {
        this.showLogin();
      }
    },
  };

  window.App = App;
  document.addEventListener("DOMContentLoaded", () => App.boot());
})();
