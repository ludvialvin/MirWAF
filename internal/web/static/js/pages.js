/* MirWAF dashboard pages (part 1): dashboard, logs, sites, rules, ip rules, CVE */
(function () {
  "use strict";
  const { h, fmtTime, fmtDate, fmtNumber, toast, modal, closeModal, confirm } = window.App;
  const t = window.t;

  /* ============ DASHBOARD ============ */
  App.register("dashboard", {
    async render(root) {
      const [s, ts] = await Promise.all([
        Api.get("/api/dashboard/summary"),
        Api.get("/api/dashboard/timeseries"),
      ]);
      const modeBadge = document.getElementById("waf-mode-badge");
      if (modeBadge) modeBadge.textContent = t("mode: {mode}", { mode: s.waf_mode || "-" });

      const cards = [
        { label: t("Requests (24h)"), value: fmtNumber(s.requests_24h), sub: t("allowed {n}", { n: fmtNumber(s.allowed_24h) }), color: "text-sky-300" },
        { label: t("Blocked (24h)"), value: fmtNumber(s.blocked_24h), sub: t("block rate {rate}%", { rate: (s.block_rate || 0).toFixed(1) }), color: "text-rose-300" },
        { label: t("Protected Sites"), value: fmtNumber(s.sites_total), sub: t("{active}/{total} rules active", { active: fmtNumber(s.rules_active), total: fmtNumber(s.rules_total) }), color: "text-emerald-300" },
        { label: t("Certificates"), value: fmtNumber(s.certs_total), sub: s.certs_expiring_soon > 0 ? t("{n} expiring in <30 days", { n: s.certs_expiring_soon }) : t("all secure"), color: "text-violet-300" },
        { label: t("New AI Insights"), value: fmtNumber(s.ai_insights_unacked), sub: t("{n} providers active", { n: fmtNumber(s.ai_providers_enabled) }), color: "text-amber-300" },
        { label: t("Min Certificate Days Left"), value: fmtNumber(s.cert_min_days_left), sub: t("minimum validity"), color: "text-slate-200" },
      ];

      const points = ts.points || [];
      const maxTotal = Math.max(1, ...points.map((p) => p.total));
      const bars = points.map((p) => {
        const th = Math.round((p.total / maxTotal) * 100);
        const bh = Math.round((p.blocked / maxTotal) * 100);
        const label = (p.hour || "").slice(11, 16);
        return `<div class="bar-col" title="${h(p.hour)} — ${h(t("total {total}, blocked {blocked}", { total: p.total, blocked: p.blocked }))}">
          <div class="relative" style="height:${th}%">
            <div class="bar-total absolute inset-x-0 bottom-0" style="height:100%"></div>
            <div class="bar-blocked absolute inset-x-0 bottom-0" style="height:${th ? Math.round(bh / Math.max(1, th) * 100) : 0}%"></div>
          </div>
          <div class="mt-1 select-none text-center text-[9px] text-slate-500">${h(label)}</div>
        </div>`;
      }).join("");

      const attackers = (ts.top_attackers || []).map((a) => `
        <div class="flex items-center justify-between gap-3 py-2">
          <span class="font-mono text-xs text-slate-300">${h(a.ip)}</span>
          <span class="badge-red">${h(t("{n} blocked", { n: fmtNumber(a.count) }))}</span>
        </div>`).join("") || `<p class="text-sm text-slate-500">${h(t("No blocked requests yet."))}</p>`;

      const logs = await Api.get("/api/logs?limit=8");
      const logRows = (logs.logs || []).map((l) => `
        <tr>
          <td class="whitespace-nowrap text-xs text-slate-400">${h(fmtTime(l.created_at))}</td>
          <td class="font-mono text-xs">${h(l.ip)}</td>
          <td class="text-xs">${h(l.domain)}</td>
          <td><span class="badge ${l.action === "allow" ? "badge-green" : l.action === "log" ? "badge-amber" : "badge-red"}">${h(l.action)}</span></td>
          <td class="max-w-[240px] truncate font-mono text-xs text-slate-400">${h(l.method)} ${h(l.path)}</td>
          <td class="text-xs text-slate-400">${h(l.rule_name || "-")}</td>
        </tr>`).join("") || `<tr><td colspan="6" class="py-6 text-center text-slate-500">${h(t("No logs yet."))}</td></tr>`;

      root.innerHTML = `
        <div class="grid grid-cols-2 gap-4 lg:grid-cols-3 xl:grid-cols-6">
          ${cards.map((c) => `
            <div class="card p-4">
              <div class="stat-label">${h(c.label)}</div>
              <div class="stat-value ${c.color}">${c.value}</div>
              <div class="mt-1 text-[11px] text-slate-500">${h(c.sub)}</div>
            </div>`).join("")}
        </div>

        <div class="mt-6 grid grid-cols-1 gap-6 xl:grid-cols-3">
          <div class="card xl:col-span-2">
            <div class="card-header">
              <span class="card-title">${h(t("Traffic — Last 24 Hours"))}</span>
              <div class="flex items-center gap-3 text-[11px] text-slate-400">
                <span class="flex items-center gap-1"><span class="inline-block h-2.5 w-2.5 rounded-sm bg-brand-500/50"></span>${h(t("Total"))}</span>
                <span class="flex items-center gap-1"><span class="inline-block h-2.5 w-2.5 rounded-sm bg-rose-500"></span>${h(t("Blocked"))}</span>
              </div>
            </div>
            <div class="card-body">
              <div class="bar-track h-40">${bars}</div>
            </div>
          </div>
          <div class="card">
            <div class="card-header"><span class="card-title">${h(t("Top Attackers"))}</span></div>
            <div class="card-body divide-y divide-slate-800/70">${attackers}</div>
          </div>
        </div>

        <div class="card mt-6">
          <div class="card-header">
            <span class="card-title">${h(t("Recent Requests"))}</span>
            <a href="#/logs" class="btn-ghost btn-xs">${h(t("View all"))}</a>
          </div>
          <div class="overflow-x-auto">
            <table class="table">
              <thead><tr><th>${h(t("Time"))}</th><th>IP</th><th>${h(t("Domain"))}</th><th>${h(t("Action"))}</th><th>${h(t("Request"))}</th><th>${h(t("Rule"))}</th></tr></thead>
              <tbody>${logRows}</tbody>
            </table>
          </div>
        </div>`;
    },
  });

  /* ============ REQUEST LOGS (trafik situs terdaftar) ============ */
  App.register("logs", {
    async render(root) {
      const siteData = await Api.get("/api/sites");
      const sites = siteData.sites || [];
      const hashQuery = location.hash.includes("?") ? location.hash.slice(location.hash.indexOf("?") + 1) : "";
      const querySite = new URLSearchParams(hashQuery).get("site_id") || "";
      const state = { action: "", since: "", site: querySite, severity: "", ip: "", q: "", offset: 0, limit: 100, total: 0 };
      const draw = async () => {
        const params = new URLSearchParams();
        params.set("limit", String(state.limit));
        params.set("offset", String(state.offset));
        if (state.action) params.set("action", state.action);
        if (state.since) params.set("since", state.since);
        if (state.site) params.set("site_id", state.site);
        if (state.severity) params.set("severity", state.severity);
        if (state.ip) params.set("ip", state.ip);
        if (state.q) params.set("q", state.q);
        const data = await Api.get("/api/logs?" + params.toString());
        state.total = data.total || 0;
        const rows = (data.logs || []).map((l) => `
          <tr>
            <td class="whitespace-nowrap text-xs text-slate-400">${h(fmtTime(l.created_at))}</td>
            <td class="font-mono text-xs">${h(l.ip)}</td>
            <td class="text-xs">${h(l.domain)}</td>
            <td class="font-mono text-[11px] text-slate-400">${h(l.method)}</td>
            <td class="max-w-[280px] truncate font-mono text-xs" title="${h(l.path)}">${h(l.path)}</td>
            <td><span class="badge ${l.action === "allow" ? "badge-green" : l.action === "log" ? "badge-amber" : "badge-red"}">${h(l.action)}</span></td>
            <td class="text-xs">${h(l.rule_id || "-")}</td>
            <td class="text-xs text-slate-400">${h(l.rule_name || "-")}</td>
            <td class="text-xs text-slate-400">${h(l.severity || "-")}</td>
            <td class="text-xs text-slate-400">${h(l.status || "-")}</td>
            <td class="text-xs text-slate-400">${l.latency_ms || 0}ms</td>
          </tr>`).join("") || `<tr><td colspan="11" class="py-6 text-center text-slate-500">${h(t("No logs match this filter."))}</td></tr>`;
        root.querySelector("#logs-body").innerHTML = rows;
        const from = state.total === 0 ? 0 : state.offset + 1;
        const to = Math.min(state.offset + state.limit, state.total);
        const info = root.querySelector("#logs-page-info");
        if (info) info.textContent = t("Showing {from}–{to} of {total}", { from, to, total: state.total });
        const prev = root.querySelector("#logs-prev");
        const next = root.querySelector("#logs-next");
        if (prev) prev.disabled = state.offset <= 0;
        if (next) next.disabled = state.offset + state.limit >= state.total;
      };

      // buildExportUrl menyusun URL ekspor dengan filter aktif.
      const buildExportUrl = (format) => {
        const params = new URLSearchParams();
        params.set("format", format);
        if (state.action) params.set("action", state.action);
        if (state.since) params.set("since", state.since);
        if (state.site) params.set("site_id", state.site);
        if (state.severity) params.set("severity", state.severity);
        if (state.ip) params.set("ip", state.ip);
        if (state.q) params.set("q", state.q);
        return "/api/logs/export?" + params.toString();
      };

      root.innerHTML = `
        <div class="card">
          <div class="card-header flex-wrap">
            <span class="card-title">${h(t("Request Logs"))}</span>
            <div class="flex flex-wrap items-end gap-2">
              <select id="f-site" class="select !w-auto">
                <option value="">${h(t("All sites"))}</option>
                ${sites.map((s) => `<option value="${s.id}">${h(s.name)} — ${h(s.domain)}</option>`).join("")}
              </select>
              <select id="f-action" class="select !w-auto">
                <option value="">${h(t("All actions"))}</option>
                <option value="allow">allow</option>
                <option value="block">block</option>
                <option value="challenge">challenge</option>
                <option value="log">log</option>
              </select>
              <select id="f-since" class="select !w-auto">
                <option value="">${h(t("Last 24h"))}</option>
                <option value="${new Date(Date.now() - 3600e3).toISOString()}">${h(t("Last 1h"))}</option>
                <option value="${new Date(Date.now() - 7 * 86400e3).toISOString()}">${h(t("Last 7 days"))}</option>
                <option value="${new Date(Date.now() - 30 * 86400e3).toISOString()}">${h(t("Last 30 days"))}</option>
              </select>
              <select id="f-severity" class="select !w-auto">
                <option value="">${h(t("All severities"))}</option>
                <option value="low">low</option>
                <option value="medium">medium</option>
                <option value="high">high</option>
                <option value="critical">critical</option>
              </select>
              <input id="f-ip" class="input !w-40" placeholder="${h(t("Filter IP"))}" />
              <input id="f-q" class="input !w-48" placeholder="${h(t("Search path or rule"))}" />
              <button id="f-apply" class="btn-primary btn-xs">${h(t("Apply"))}</button>
              <button id="f-reset" class="btn-secondary btn-xs">${h(t("Reset"))}</button>
              <button id="f-export-csv" class="btn-secondary btn-xs">${h(t("Export CSV"))}</button>
              <button id="f-export-json" class="btn-secondary btn-xs">${h(t("Export JSON"))}</button>
            </div>
          </div>
          <p class="border-b border-slate-800 px-5 py-3 text-xs text-slate-500">${h(t("Request logs only show traffic to registered sites."))}</p>
          <div class="overflow-x-auto">
            <table class="table">
              <thead><tr><th>${h(t("Time"))}</th><th>IP</th><th>${h(t("Domain"))}</th><th>${h(t("Method"))}</th><th>Path</th><th>${h(t("Action"))}</th><th>Rule ID</th><th>${h(t("Rule Name"))}</th><th>Severity</th><th>Status</th><th>${h(t("Latency"))}</th></tr></thead>
              <tbody id="logs-body"></tbody>
            </table>
          </div>
          <div class="flex flex-wrap items-center gap-2 border-t border-slate-800 px-5 py-3">
            <span id="logs-page-info" class="text-xs text-slate-500"></span>
            <div class="ml-auto flex gap-1">
              <button id="logs-prev" class="btn-secondary btn-xs">${h(t("Previous"))}</button>
              <button id="logs-next" class="btn-secondary btn-xs">${h(t("Next"))}</button>
            </div>
          </div>
        </div>`;
      const siteFilter = root.querySelector("#f-site");
      if (state.site && [...siteFilter.options].some((o) => o.value === state.site)) siteFilter.value = state.site;
      siteFilter.addEventListener("change", (e) => { state.site = e.target.value; });
      root.querySelector("#f-action").addEventListener("change", (e) => { state.action = e.target.value; });
      root.querySelector("#f-since").addEventListener("change", (e) => { state.since = e.target.value; });
      root.querySelector("#f-severity").addEventListener("change", (e) => { state.severity = e.target.value; });
      root.querySelector("#f-ip").addEventListener("input", (e) => { state.ip = e.target.value.trim(); });
      root.querySelector("#f-q").addEventListener("input", (e) => { state.q = e.target.value.trim(); });
      root.querySelector("#f-apply").addEventListener("click", () => { state.offset = 0; draw(); });
      root.querySelector("#f-reset").addEventListener("click", () => {
        state.action = ""; state.since = ""; state.site = ""; state.severity = "";
        state.ip = ""; state.q = ""; state.offset = 0;
        root.querySelector("#f-action").value = "";
        root.querySelector("#f-since").value = "";
        root.querySelector("#f-site").value = "";
        root.querySelector("#f-severity").value = "";
        root.querySelector("#f-ip").value = "";
        root.querySelector("#f-q").value = "";
        draw();
      });
      root.querySelector("#logs-prev").addEventListener("click", () => {
        state.offset = Math.max(0, state.offset - state.limit);
        draw();
      });
      root.querySelector("#logs-next").addEventListener("click", () => {
        state.offset += state.limit;
        draw();
      });
      root.querySelector("#f-export-csv").addEventListener("click", () => {
        window.location.href = buildExportUrl("csv");
      });
      root.querySelector("#f-export-json").addEventListener("click", () => {
        window.location.href = buildExportUrl("json");
      });
      await draw();
    },
  });

  /* ============ APP LOG (jejak audit aplikasi) ============ */
  App.register("applog", {
    async render(root) {
      const state = { since: "" };
      const draw = async () => {
        const params = new URLSearchParams();
        params.set("limit", "200");
        if (state.since) params.set("since", state.since);
        const data = await Api.get("/api/app-logs?" + params.toString());
        const rows = (data.logs || []).map((l) => {
          const raw = l.path || "";
          const idx = raw.indexOf(": ");
          const event = idx >= 0 ? raw.slice(0, idx) : raw;
          const detail = idx >= 0 ? raw.slice(idx + 2) : "-";
          return `
          <tr>
            <td class="whitespace-nowrap text-xs text-slate-400">${h(fmtTime(l.created_at))}</td>
            <td><span class="badge-slate font-mono text-[11px]">${h(event || "-")}</span></td>
            <td class="text-xs text-slate-300">${h(detail || "-")}</td>
          </tr>`;
        }).join("") || `<tr><td colspan="3" class="py-6 text-center text-slate-500">${h(t("No app logs yet."))}</td></tr>`;
        root.querySelector("#applogs-body").innerHTML = rows;
      };

      root.innerHTML = `
        <div class="card">
          <div class="card-header flex-wrap">
            <span class="card-title">${h(t("App Log"))}</span>
            <div class="flex flex-wrap items-end gap-2">
              <select id="app-since" class="select !w-auto">
                <option value="">${h(t("Last 7 days"))}</option>
                <option value="${new Date(Date.now() - 3600e3).toISOString()}">${h(t("Last 1h"))}</option>
                <option value="${new Date(Date.now() - 30 * 86400e3).toISOString()}">${h(t("Last 30 days"))}</option>
                <option value="${new Date(Date.now() - 90 * 86400e3).toISOString()}">${h(t("Last 90 days"))}</option>
              </select>
              <button id="app-apply" class="btn-primary btn-xs">${h(t("Apply"))}</button>
            </div>
          </div>
          <p class="border-b border-slate-800 px-5 py-3 text-xs text-slate-500">${h(t("Audit trail of application and administrative events."))}</p>
          <div class="overflow-x-auto">
            <table class="table">
              <thead><tr><th>${h(t("Time"))}</th><th>${h(t("Event"))}</th><th>${h(t("Detail"))}</th></tr></thead>
              <tbody id="applogs-body"></tbody>
            </table>
          </div>
        </div>`;
      root.querySelector("#app-since").addEventListener("change", (e) => { state.since = e.target.value; });
      root.querySelector("#app-apply").addEventListener("click", draw);
      await draw();
    },
  });

  /* ============ SITES ============ */
  App.register("sites", {
    async render(root) {
      const load = async () => {
        const [data, certData] = await Promise.all([
          Api.get("/api/sites"),
          Api.get("/api/certificates"),
        ]);
        const sites = data.sites || [];
        const certs = certData.certificates || [];
        const rows = sites.map((s) => {
          const ups = (s.upstreams || []).map((u) => `<span class="badge-slate">${h(u.url)}${u.weight > 1 ? " ×" + u.weight : ""}</span>`).join(" ");
          return `<tr>
            <td>
              <div class="font-medium text-white">${h(s.name)}</div>
              <div class="text-xs text-slate-400">${h(s.domain)}</div>
            </td>
            <td class="max-w-[260px]"><div class="flex flex-wrap gap-1">${ups || `<span class="text-xs text-slate-500">-</span>`}</div></td>
            <td>${s.ssl_enabled ? `<span class="badge-green">${h(t("active"))}</span>` : `<span class="badge-slate">${h(t("inactive"))}</span>`}
                ${s.force_https ? `<span class="badge-blue">force https</span>` : ""}</td>
            <td><span class="badge ${s.waf_mode === "monitor" ? "badge-amber" : "badge-red"}">${h(s.waf_mode || "block")}</span></td>
            <td>
              <div class="flex flex-wrap gap-1">
                <button class="btn-secondary btn-xs" data-act="config" data-id="${s.id}">${h(t("Config"))}</button>
                <button class="btn-danger btn-xs" data-act="del" data-id="${s.id}">${h(t("Delete"))}</button>
              </div>
            </td>
          </tr>`;
        }).join("") || `<tr><td colspan="5" class="py-6 text-center text-slate-500">${h(t('No sites yet. Click "Add Site".'))}</td></tr>`;

        root.innerHTML = `
          <div class="card">
            <div class="card-header">
              <span class="card-title">${h(t("Sites & Proxy (multi-backend)"))}</span>
              <button id="add-site" class="btn-primary btn-xs">${h(t("+ Add Site"))}</button>
            </div>
            <div class="overflow-x-auto">
              <table class="table">
                <thead><tr><th>${h(t("Name / Domain"))}</th><th>Backend</th><th>SSL</th><th>${h(t("WAF Mode"))}</th><th>${h(t("Action"))}</th></tr></thead>
                <tbody>${rows}</tbody>
              </table>
            </div>
          </div>`;

        root.querySelector("#add-site").onclick = () => siteForm(null, certs, () => load());
        root.querySelectorAll("[data-act]").forEach((btn) => {
          btn.onclick = async () => {
            const id = Number(btn.dataset.id);
            const site = sites.find((x) => x.id === id);
            if (btn.dataset.act === "config") { location.hash = "#/sites/" + id; return; }
            if (btn.dataset.act === "del") {
              if (await confirm(t("Delete site {domain}?", { domain: site.domain }))) {
                try { await Api.del(`/api/sites/${id}`); toast(t("Site deleted"), "success"); load(); }
                catch (e) { toast(I18n.serverMessage(e.message), "error"); }
              }
            }
          };
        });
      };
      await load();
    },
  });

  function upstreamRow(up) {
    up = up || { url: "", weight: 1 };
    return `<div class="upstream-row flex items-center gap-2">
      <input class="input up-url" placeholder="http://127.0.0.1:3000" value="${h(up.url)}" />
      <input class="input !w-20 up-weight" type="number" min="1" value="${up.weight || 1}" title="${h(t("Load balancing weight"))}" />
      <button type="button" class="btn-ghost btn-xs remove-up" title="${h(t("Remove backend"))}">✕</button>
    </div>`;
  }

  function siteForm(site, certs, onDone) {
    const ups = (site && site.upstreams && site.upstreams.length) ? site.upstreams : [{ url: "", weight: 1 }];
    const certOpts = [`<option value="">${h(t("— No certificate —"))}</option>`]
      .concat(certs.map((c) => `<option value="${c.id}" ${site && site.ssl_cert_id === c.id ? "selected" : ""}>${h(c.name)} (${h(c.domains)})</option>`))
      .join("");
    modal({
      title: site ? t("Edit Site") : t("Add Site"),
      wide: true,
      body: `
        <form id="site-form" class="space-y-4">
          <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div><label class="label">${h(t("Site Name"))}</label><input id="s-name" class="input" value="${h(site ? site.name : "")}" required /></div>
            <div><label class="label">${h(t("Domain"))}</label><input id="s-domain" class="input" placeholder="app.example.com" value="${h(site ? site.domain : "")}" required /></div>
          </div>
          <div>
            <div class="flex items-center justify-between">
              <label class="label">${h(t("Backend Upstreams (one or more)"))}</label>
              <button type="button" id="add-up" class="btn-secondary btn-xs">${h(t("+ Backend"))}</button>
            </div>
            <div id="up-list" class="space-y-2">${ups.map(upstreamRow).join("")}</div>
            <p class="mt-1 text-[11px] text-slate-500">${h(t("Requests are distributed round-robin according to each backend's weight."))}</p>
          </div>
          <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label class="label">${h(t("WAF Mode"))}</label>
              <select id="s-mode" class="select">
                <option value="block" ${site && site.waf_mode === "monitor" ? "" : "selected"}>${h(t("block (reject attacks)"))}</option>
                <option value="monitor" ${site && site.waf_mode === "monitor" ? "selected" : ""}>${h(t("monitor (log only)"))}</option>
              </select>
            </div>
            <div>
              <label class="label">${h(t("TLS Certificate"))}</label>
              <select id="s-cert" class="select">${certOpts}</select>
            </div>
          </div>
          <div class="flex flex-wrap gap-6">
            <label class="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" id="s-ssl" ${site && site.ssl_enabled ? "checked" : ""} /> ${h(t("Enable SSL"))}</label>
            <label class="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" id="s-force" ${site && site.force_https ? "checked" : ""} /> ${h(t("Redirect HTTP → HTTPS"))}</label>
          </div>
        </form>`,
      footer: `<button class="btn-secondary" id="sf-cancel">${h(t("Cancel"))}</button><button class="btn-primary" id="sf-save">${h(t("Save"))}</button>`,
      onMount(m) {
        m.querySelector("#add-up").onclick = () => {
          m.querySelector("#up-list").insertAdjacentHTML("beforeend", upstreamRow());
          bindRemove(m);
        };
        bindRemove(m);
        m.querySelector("#sf-cancel").onclick = () => closeModal();
        m.querySelector("#sf-save").onclick = async () => {
          const urows = [...m.querySelectorAll(".upstream-row")];
          const upstreams = urows.map((r) => ({
            url: r.querySelector(".up-url").value.trim(),
            weight: Number(r.querySelector(".up-weight").value) || 1,
          })).filter((u) => u.url);
          const payload = {
            name: m.querySelector("#s-name").value.trim(),
            domain: m.querySelector("#s-domain").value.trim(),
            upstreams,
            ssl_enabled: m.querySelector("#s-ssl").checked,
            ssl_cert_id: m.querySelector("#s-cert").value ? Number(m.querySelector("#s-cert").value) : null,
            force_https: m.querySelector("#s-force").checked,
            waf_mode: m.querySelector("#s-mode").value,
          };
          try {
            if (site) await Api.put(`/api/sites/${site.id}`, payload);
            else await Api.post("/api/sites", payload);
            closeModal();
            toast(site ? t("Site updated") : t("Site added"), "success");
            onDone();
          } catch (e) { toast(I18n.serverMessage(e.message), "error"); }
        };
      },
    });
  }

  function bindRemove(m) {
    m.querySelectorAll(".remove-up").forEach((b) => {
      b.onclick = () => {
        if (m.querySelectorAll(".upstream-row").length > 1) b.closest(".upstream-row").remove();
        else toast(t("At least one backend is required"), "warn");
      };
    });
  }

  function cfConnect(site, onDone) {
    modal({
      title: t("Connect Cloudflare — {domain}", { domain: site.domain }),
      body: `
        <p class="mb-3 text-sm text-slate-400">${h(t("Enter a Cloudflare API Token with Zone:Read, DNS:Edit, and Zone Settings:Edit permissions. The zone is looked up automatically by domain."))}</p>
        <form id="cf-form">
          <label class="label">API Token</label>
          <input id="cf-token" class="input" type="password" placeholder="${h(site.has_cf_token ? t("stored token — enter a new one to replace") : t("Cloudflare API token"))}" autocomplete="off" />
        </form>`,
      footer: `<button class="btn-secondary" id="cf-cancel">${h(t("Cancel"))}</button><button class="btn-primary" id="cf-save">${h(t("Verify & Connect"))}</button>`,
      onMount(m) {
        m.querySelector("#cf-cancel").onclick = () => closeModal();
        m.querySelector("#cf-save").onclick = async () => {
          const token = m.querySelector("#cf-token").value.trim();
          try {
            const r = await Api.post(`/api/sites/${site.id}/cloudflare`, { token });
            closeModal();
            toast(t("Connected to zone {zone}", { zone: r.zone ? r.zone.name : "" }), "success");
            onDone();
          } catch (e) { toast(I18n.serverMessage(e.message), "error"); }
        };
      },
    });
  }

  function showCFSettings(site, data) {
    const settings = data.settings || [];
    const records = data.dns_records || [];
    const setRows = settings.map((s) => `
      <tr>
        <td class="font-mono text-xs">${h(s.id)}</td>
        <td class="text-xs">${h(typeof s.value === "object" ? JSON.stringify(s.value) : String(s.value))}</td>
        <td>${s.editable ? `<span class="badge-green">editable</span>` : `<span class="badge-slate">read-only</span>`}</td>
      </tr>`).join("");
    const recRows = records.map((r) => `
      <tr><td class="font-mono text-xs">${h(r.type)}</td><td class="text-xs">${h(r.name)}</td>
      <td class="text-xs">${h(r.content)}</td><td class="text-xs">${r.ttl}</td>
      <td>${r.proxied ? `<span class="badge-purple">proxied</span>` : `<span class="badge-slate">DNS only</span>`}</td></tr>`).join("");
    modal({
      title: t("Cloudflare — {domain}", { domain: site.domain }), wide: true,
      body: `
        <div class="mb-4">
          <h4 class="mb-2 text-sm font-semibold text-white">DNS Records</h4>
          <div class="overflow-x-auto rounded-lg border border-slate-800">
            <table class="table">
              <thead><tr><th>${h(t("Type"))}</th><th>${h(t("Name"))}</th><th>${h(t("Content"))}</th><th>TTL</th><th>Proxy</th></tr></thead>
              <tbody>${recRows || `<tr><td colspan="5" class="py-4 text-center text-slate-500">${h(t("No records."))}</td></tr>`}</tbody>
            </table>
          </div>
        </div>
        <div>
          <h4 class="mb-2 text-sm font-semibold text-white">Zone Settings</h4>
          <div class="max-h-72 overflow-y-auto rounded-lg border border-slate-800">
            <table class="table">
              <thead><tr><th>Setting</th><th>${h(t("Value"))}</th><th>Status</th></tr></thead>
              <tbody>${setRows || `<tr><td colspan="3" class="py-4 text-center text-slate-500">${h(t("No settings."))}</td></tr>`}</tbody>
            </table>
          </div>
        </div>`,
      footer: `<button class="btn-secondary" onclick="App.closeModal()">${h(t("Close"))}</button>`,
    });
  }
  window.showCFSettings = showCFSettings;
  window.cfConnect = cfConnect;

  /* ============ RULES ============ */
  App.register("rules", {
    async render(root) {
      const load = async () => {
        const data = await Api.get("/api/rules");
        const rules = data.rules || [];
        const rows = rules.map((r) => `
          <tr>
            <td><div class="font-mono text-xs text-brand-300">${h(r.rule_id)}</div>
                <div class="text-xs text-slate-400">${h(r.name)}</div></td>
            <td><span class="badge-slate">${h(r.category)}</span></td>
            <td class="font-mono text-xs">${h(r.cve_id || "-")}</td>
            <td><span class="badge ${r.severity === "critical" || r.severity === "high" ? "badge-red" : r.severity === "medium" ? "badge-amber" : "badge-slate"}">${h(r.severity)}</span></td>
            <td class="text-xs">${h(r.target)} / ${h(r.action)}</td>
            <td>
              <label class="inline-flex items-center gap-2">
                <input type="checkbox" class="rule-toggle" data-id="${r.id}" ${r.enabled ? "checked" : ""} />
                <span class="text-xs ${r.enabled ? "text-emerald-300" : "text-slate-500"}">${h(r.enabled ? t("active") : t("inactive"))}</span>
              </label>
            </td>
            <td>${r.builtin ? `<span class="badge-blue">${h(t("built-in"))}</span>` : `<span class="badge-purple">${h(t("custom"))}</span>`}</td>
            <td>
              <div class="flex gap-1">
                <button class="btn-secondary btn-xs" data-act="edit" data-id="${r.id}">${h(t("Edit"))}</button>
                ${r.builtin ? "" : `<button class="btn-danger btn-xs" data-act="del" data-id="${r.id}">${h(t("Delete"))}</button>`}
              </div>
            </td>
          </tr>`).join("");

        root.innerHTML = `
          <div class="card">
            <div class="card-header flex-wrap">
              <span class="card-title">${h(t("WAF Rules ({n})", { n: rules.length }))}</span>
              <div class="flex gap-2">
                <button id="reload-rules" class="btn-secondary btn-xs">${h(t("Reload Engine"))}</button>
                <button id="add-rule" class="btn-primary btn-xs">${h(t("+ Custom Rule"))}</button>
              </div>
            </div>
            <div class="overflow-x-auto">
              <table class="table">
                <thead><tr><th>${h(t("Rule ID / Name"))}</th><th>${h(t("Category"))}</th><th>CVE</th><th>Severity</th><th>${h(t("Target / Action"))}</th><th>Status</th><th>${h(t("Type"))}</th><th>${h(t("Action"))}</th></tr></thead>
                <tbody>${rows}</tbody>
              </table>
            </div>
          </div>`;

        root.querySelector("#add-rule").onclick = () => ruleForm(null, () => load());
        root.querySelector("#reload-rules").onclick = async () => {
          try { await Api.post("/api/rules/reload"); toast(t("Engine reloaded"), "success"); }
          catch (e) { toast(I18n.serverMessage(e.message), "error"); }
        };
        root.querySelectorAll(".rule-toggle").forEach((cb) => {
          cb.onchange = async () => {
            const r = rules.find((x) => x.id === Number(cb.dataset.id));
            const payload = { ...r, enabled: cb.checked };
            try { await Api.put(`/api/rules/${r.id}`, payload); toast(t("Rule status updated"), "success"); load(); }
            catch (e) { toast(I18n.serverMessage(e.message), "error"); cb.checked = !cb.checked; }
          };
        });
        root.querySelectorAll("[data-act]").forEach((btn) => {
          btn.onclick = async () => {
            const r = rules.find((x) => x.id === Number(btn.dataset.id));
            if (btn.dataset.act === "edit") ruleForm(r, () => load());
            if (btn.dataset.act === "del" && await confirm(t("Delete rule {rule}?", { rule: r.rule_id }))) {
              try { await Api.del(`/api/rules/${r.id}`); toast(t("Rule deleted"), "success"); load(); }
              catch (e) { toast(I18n.serverMessage(e.message), "error"); }
            }
          };
        });
      };
      await load();
    },
  });

  function ruleForm(rule, onDone) {
    modal({
      title: rule ? t("Edit Rule") : t("New Custom Rule"), wide: true,
      body: `
        <form id="rule-form" class="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div><label class="label">Rule ID</label><input id="r-ruleid" class="input" value="${h(rule ? rule.rule_id : "")}" placeholder="${h(t("auto-generated if empty"))}" ${rule && rule.builtin ? "readonly" : ""} /></div>
          <div><label class="label">${h(t("Name"))}</label><input id="r-name" class="input" value="${h(rule ? rule.name : "")}" required /></div>
          <div><label class="label">${h(t("Category"))}</label>
            <select id="r-cat" class="select">
              ${["custom", "sqli", "xss", "ldap", "rfi", "rce", "traversal", "ssrf", "smuggling", "bot"].map((c) => `<option ${rule && rule.category === c ? "selected" : ""}>${c}</option>`).join("")}
            </select>
          </div>
          <div><label class="label">${h(t("Attack Type"))}</label><input id="r-skip" class="input" placeholder="${h(t("optional"))}" /></div>
          <div><label class="label">CVE ID</label><input id="r-cve" class="input" value="${h(rule ? rule.cve_id : "")}" placeholder="CVE-2026-xxxxx" /></div>
          <div><label class="label">Severity</label>
            <select id="r-sev" class="select">
              ${["low", "medium", "high", "critical"].map((x) => `<option ${rule && rule.severity === x ? "selected" : ""}>${x}</option>`).join("")}
            </select>
          </div>
          <div><label class="label">Target</label>
            <select id="r-target" class="select">
              ${["all", "path", "query", "body", "header", "user-agent"].map((x) => `<option ${rule && rule.target === x ? "selected" : ""}>${x}</option>`).join("")}
            </select>
          </div>
          <div><label class="label">${h(t("Action"))}</label>
            <select id="r-action" class="select">
              ${["block", "challenge", "log"].map((x) => `<option ${rule && rule.action === x ? "selected" : ""}>${x}</option>`).join("")}
            </select>
          </div>
          <div class="sm:col-span-2"><label class="label">${h(t("Pattern (RE2 regex)"))}</label><textarea id="r-pattern" class="textarea font-mono" rows="3" required>${h(rule ? rule.pattern : "")}</textarea></div>
          <div class="sm:col-span-2"><label class="label">${h(t("Description"))}</label><textarea id="r-desc" class="textarea" rows="2">${h(rule ? rule.description : "")}</textarea></div>
        </form>`,
      footer: `<button class="btn-secondary" id="rf-cancel">${h(t("Cancel"))}</button><button class="btn-primary" id="rf-save">${h(t("Save"))}</button>`,
      onMount(m) {
        m.querySelector("#rf-cancel").onclick = () => closeModal();
        m.querySelector("#rf-save").onclick = async () => {
          const payload = {
            rule_id: m.querySelector("#r-ruleid").value.trim(),
            name: m.querySelector("#r-name").value.trim(),
            category: m.querySelector("#r-cat").value,
            cve_id: m.querySelector("#r-cve").value.trim(),
            description: m.querySelector("#r-desc").value.trim(),
            pattern: m.querySelector("#r-pattern").value,
            target: m.querySelector("#r-target").value,
            method: "",
            action: m.querySelector("#r-action").value,
            severity: m.querySelector("#r-sev").value,
            enabled: rule ? rule.enabled : true,
          };
          try {
            if (rule) await Api.put(`/api/rules/${rule.id}`, payload);
            else await Api.post("/api/rules", payload);
            closeModal(); toast(t("Rule saved"), "success"); onDone();
          } catch (e) { toast(I18n.serverMessage(e.message), "error"); }
        };
      },
    });
  }

  /* ============ IP RULES ============ */
  App.register("iprules", {
    async render(root) {
      const load = async () => {
        const data = await Api.get("/api/ip-rules");
        const list = data.ip_rules || [];
        const rows = list.map((r) => `
          <tr>
            <td class="font-mono text-xs">${h(r.ip)}</td>
            <td>${r.list_type === "allow" ? `<span class="badge-green">allow</span>` : `<span class="badge-red">block</span>`}</td>
            <td class="text-xs text-slate-400">${h(r.reason || "-")}</td>
            <td class="text-xs text-slate-400">${r.expires_at ? h(fmtTime(r.expires_at)) : h(t("permanent"))}</td>
            <td><button class="btn-danger btn-xs" data-id="${r.id}">${h(t("Delete"))}</button></td>
          </tr>`).join("") || `<tr><td colspan="5" class="py-6 text-center text-slate-500">${h(t("No IP rules yet."))}</td></tr>`;

        root.innerHTML = `
          <div class="card">
            <div class="card-header flex-wrap gap-2">
              <span class="card-title">${h(t("IP Rules ({n})", { n: list.length }))}</span>
              <form id="ip-form" class="flex flex-wrap items-end gap-2">
                <input id="ip-val" class="input !w-44" placeholder="IP / CIDR" required />
                <select id="ip-type" class="select !w-auto">
                  <option value="block">block</option>
                  <option value="allow">allow</option>
                </select>
                <input id="ip-reason" class="input !w-48" placeholder="${h(t("reason (optional)"))}" />
                <input id="ip-exp" class="input !w-36" type="number" min="0" placeholder="${h(t("expires (minutes)"))}" />
                <button type="submit" class="btn-primary btn-xs">${h(t("Add"))}</button>
              </form>
            </div>
            <div class="overflow-x-auto">
              <table class="table">
                <thead><tr><th>IP</th><th>${h(t("Type"))}</th><th>${h(t("Reason"))}</th><th>${h(t("Expires"))}</th><th>${h(t("Action"))}</th></tr></thead>
                <tbody>${rows}</tbody>
              </table>
            </div>
          </div>`;
        root.querySelector("#ip-form").onsubmit = async (e) => {
          e.preventDefault();
          try {
            await Api.post("/api/ip-rules", {
              ip: root.querySelector("#ip-val").value.trim(),
              list_type: root.querySelector("#ip-type").value,
              reason: root.querySelector("#ip-reason").value.trim(),
              expires_in_minutes: Number(root.querySelector("#ip-exp").value) || 0,
            });
            toast(t("IP rule added"), "success"); load();
          } catch (e) { toast(I18n.serverMessage(e.message), "error"); }
        };
        root.querySelectorAll("[data-id]").forEach((btn) => {
          btn.onclick = async () => {
            if (!(await confirm(t("Delete this IP rule?")))) return;
            try { await Api.del(`/api/ip-rules/${btn.dataset.id}`); toast(t("Deleted"), "success"); load(); }
            catch (e) { toast(I18n.serverMessage(e.message), "error"); }
          };
        });
      };
      await load();
    },
  });

  /* ============ CVE FEED ============ */
  App.register("cve", {
    async render(root) {
      const load = async () => {
        const data = await Api.get("/api/cve");
        const list = data.cves || [];
        const rows = list.map((c) => `
          <tr>
            <td class="font-mono text-xs text-brand-300">${h(c.cve_id)}</td>
            <td class="max-w-[360px] text-xs text-slate-300">${h(c.summary)}</td>
            <td><span class="badge ${c.severity === "critical" || c.severity === "high" ? "badge-red" : c.severity === "medium" ? "badge-amber" : "badge-slate"}">${h(c.severity || "-")}</span></td>
            <td class="text-xs">${c.cvss ? c.cvss.toFixed(1) : "-"}</td>
            <td class="text-xs text-slate-400">${h(c.published_at ? fmtDate(c.published_at) : "-")}</td>
            <td>${c.status === "applied" ? `<span class="badge-green">${h(t("Applied"))}</span>` : `<span class="badge-slate">${h(c.status === "new" ? t("New") : c.status)}</span>`}</td>
            <td>${c.status === "applied"
              ? `<span class="font-mono text-[11px] text-slate-400">${h(c.applied_rule)}</span>`
              : `<button class="btn-primary btn-xs" data-cve="${h(c.cve_id)}">${h(t("Apply"))}</button>`}</td>
          </tr>`).join("") || `<tr><td colspan="7" class="py-6 text-center text-slate-500">${h(t('No CVE data yet. Click "Sync NVD".'))}</td></tr>`;

        root.innerHTML = `
          <div class="card">
            <div class="card-header flex-wrap gap-2">
              <span class="card-title">${h(t("CVE Feed ({n})", { n: list.length }))}</span>
              <div class="flex flex-wrap items-center gap-2">
                <input id="cve-kw" class="input !w-48" placeholder="${h(t("keyword (e.g. sql injection)"))}" />
                <input id="cve-limit" class="input !w-20" type="number" min="1" max="100" value="20" />
                <button id="cve-sync" class="btn-primary btn-xs">${h(t("Sync NVD"))}</button>
              </div>
            </div>
            <div class="overflow-x-auto">
              <table class="table">
                <thead><tr><th>CVE</th><th>${h(t("Summary"))}</th><th>Severity</th><th>CVSS</th><th>${h(t("Published"))}</th><th>Status</th><th>${h(t("Action"))}</th></tr></thead>
                <tbody>${rows}</tbody>
              </table>
            </div>
          </div>`;
        root.querySelector("#cve-sync").onclick = async () => {
          const btn = root.querySelector("#cve-sync");
          btn.disabled = true; btn.textContent = t("Syncing...");
          try {
            const r = await Api.post("/api/cve/sync", {
              keyword: root.querySelector("#cve-kw").value.trim(),
              limit: Number(root.querySelector("#cve-limit").value) || 20,
            });
            toast(t("Sync complete: {n} CVEs added", { n: r.added }), "success");
            load();
          } catch (e) { toast(I18n.serverMessage(e.message), "error"); btn.disabled = false; btn.textContent = t("Sync NVD"); }
        };
        root.querySelectorAll("[data-cve]").forEach((btn) => {
          btn.onclick = async () => {
            try {
              await Api.post(`/api/cve/${encodeURIComponent(btn.dataset.cve)}/apply`);
              toast(t("Mitigation rule created"), "success"); load();
            } catch (e) { toast(I18n.serverMessage(e.message), "error"); }
          };
        });
      };
      await load();
    },
  });

  // expose helper
  window.App.formatters = { fmtTime, fmtNumber, fmtDate };
})();
