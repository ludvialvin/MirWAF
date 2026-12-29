/* MirWAF dashboard pages (part 2): SSL, Let's Encrypt, Cloudflare, AI, Settings */
(function () {
  "use strict";
  const { h, fmtTime, fmtDate, fmtNumber, toast, modal, closeModal, confirm } = window.App;
  const t = window.t;

  /* ============ SSL / CERTIFICATES ============ */
  App.register("ssl", {
    async render(root) {
      const load = async () => {
        const [data, dueData] = await Promise.all([
          Api.get("/api/certificates"),
          Api.get("/api/acme/renewals").catch(() => ({ due: [] })),
        ]);
        const certs = data.certificates || [];
        const rows = certs.map((c) => {
          const days = c.days_left;
          const daysBadge = days < 0 ? `<span class="badge-red">${h(t("expired"))}</span>`
            : days < 15 ? `<span class="badge-red">${h(t("{days} days", { days }))}</span>`
            : days < 30 ? `<span class="badge-amber">${h(t("{days} days", { days }))}</span>`
            : `<span class="badge-green">${h(t("{days} days", { days }))}</span>`;
          return `<tr>
            <td><div class="font-medium text-white">${h(c.name)}</div>
                <div class="text-xs text-slate-400">${h(c.domains_list ? c.domains_list.join(", ") : c.domains)}</div></td>
            <td><span class="badge-${c.issuer === "letsencrypt" ? "blue" : "slate"}">${h(c.issuer || "custom")}</span></td>
            <td class="text-xs text-slate-400">${h(c.not_after ? fmtDate(c.not_after) : "-")}</td>
            <td>${daysBadge}</td>
            <td>${c.auto_renew ? `<span class="badge-green">auto</span>` : `<span class="badge-slate">manual</span>`}</td>
            <td>
              <div class="flex flex-wrap gap-1">
                ${c.acme_account_id ? `<button class="btn-secondary btn-xs" data-act="renew" data-id="${c.id}">${h(t("Renew"))}</button>` : ""}
                <button class="btn-danger btn-xs" data-act="del" data-id="${c.id}">${h(t("Delete"))}</button>
              </div>
            </td>
          </tr>`;
        }).join("") || `<tr><td colspan="6" class="py-6 text-center text-slate-500">${h(t("No certificates yet. Upload a certificate or issue one via Let's Encrypt."))}</td></tr>`;

        const due = dueData.due || [];
        const dueNote = due.length > 0
          ? `<div class="mb-4 rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-200">
               ${h(t("{n} certificate(s) are expiring soon (<30 days) and will be auto-renewed: {names}.", { n: due.length, names: due.map((d) => d.name).join(", ") }))}
             </div>` : "";

        root.innerHTML = `
          ${dueNote}
          <div class="card">
            <div class="card-header flex-wrap gap-2">
              <span class="card-title">${h(t("SSL & Certificates ({n})", { n: certs.length }))}</span>
              <div class="flex gap-2">
                <button id="add-cert" class="btn-primary btn-xs">${h(t("+ Upload Certificate"))}</button>
                <a href="#/letsencrypt" class="btn-secondary btn-xs">Let's Encrypt</a>
              </div>
            </div>
            <div class="overflow-x-auto">
              <table class="table">
                <thead><tr><th>${h(t("Name / Domain"))}</th><th>${h(t("Issuer"))}</th><th>${h(t("Expires"))}</th><th>${h(t("Days Left"))}</th><th>Auto-Renew</th><th>${h(t("Action"))}</th></tr></thead>
                <tbody>${rows}</tbody>
              </table>
            </div>
          </div>`;
        root.querySelector("#add-cert").onclick = () => certForm(() => load());
        root.querySelectorAll("[data-act]").forEach((btn) => {
          btn.onclick = async () => {
            const id = Number(btn.dataset.id);
            if (btn.dataset.act === "del") {
              if (await confirm(t("Delete this certificate? Sites using it will need a replacement."))) {
                try { await Api.del(`/api/certificates/${id}`); toast(t("Certificate deleted"), "success"); load(); }
                catch (e) { toast(I18n.serverMessage(e.message), "error"); }
              }
            }
            if (btn.dataset.act === "renew") {
              btn.disabled = true; btn.textContent = t("Renewing...");
              try { await Api.post(`/api/certificates/${id}/renew`); toast(t("Certificate renewed"), "success"); load(); }
              catch (e) { toast(I18n.serverMessage(e.message), "error"); btn.disabled = false; btn.textContent = t("Renew"); }
            }
          };
        });
      };
      await load();
    },
  });

  function certForm(onDone) {
    modal({
      title: t("Upload Custom Certificate"), wide: true,
      body: `
        <form id="cert-form" class="space-y-4">
          <div><label class="label">${h(t("Name"))}</label><input id="c-name" class="input" placeholder="${h(t("e.g. wildcard-example"))}" /></div>
          <div><label class="label">${h(t("Domains (comma-separated)"))}</label><input id="c-domains" class="input" placeholder="example.com, www.example.com" required /></div>
          <div><label class="label">Certificate PEM</label><textarea id="c-cert" class="textarea font-mono" rows="6" placeholder="-----BEGIN CERTIFICATE-----" required></textarea></div>
          <div><label class="label">Private Key PEM</label><textarea id="c-key" class="textarea font-mono" rows="6" placeholder="-----BEGIN PRIVATE KEY-----" required></textarea></div>
          <label class="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" id="c-auto" /> ${h(t("Auto-renew (ACME certificates only)"))}</label>
        </form>`,
      footer: `<button class="btn-secondary" id="cf-cancel">${h(t("Cancel"))}</button><button class="btn-primary" id="cf-save">${h(t("Save"))}</button>`,
      onMount(m) {
        m.querySelector("#cf-cancel").onclick = () => closeModal();
        m.querySelector("#cf-save").onclick = async () => {
          const domains = m.querySelector("#c-domains").value.split(",").map((x) => x.trim()).filter(Boolean);
          try {
            await Api.post("/api/certificates", {
              name: m.querySelector("#c-name").value.trim() || domains[0],
              domains,
              cert_pem: m.querySelector("#c-cert").value,
              key_pem: m.querySelector("#c-key").value,
              auto_renew: m.querySelector("#c-auto").checked,
            });
            closeModal(); toast(t("Certificate saved"), "success"); onDone();
          } catch (e) { toast(I18n.serverMessage(e.message), "error"); }
        };
      },
    });
  }

  /* ============ LET'S ENCRYPT / ACME ============ */
  App.register("letsencrypt", {
    async render(root) {
      const load = async () => {
        const data = await Api.get("/api/acme/accounts");
        const accounts = data.accounts || [];
        const accRows = accounts.map((a) => `
          <tr>
            <td class="text-sm">${h(a.name)}</td>
            <td class="text-xs text-slate-300">${h(a.email)}</td>
            <td><span class="badge-blue">${h(a.provider)}</span><div class="mt-1 max-w-[240px] truncate text-[11px] text-slate-500">${h(a.directory_url)}</div></td>
            <td>${a.registered ? `<span class="badge-green">${h(t("registered"))}</span>` : `<span class="badge-slate">${h(t("not yet"))}</span>`}</td>
            <td><button class="btn-danger btn-xs" data-del="${a.id}">${h(t("Delete"))}</button></td>
          </tr>`).join("") || `<tr><td colspan="5" class="py-6 text-center text-slate-500">${h(t("No ACME accounts yet."))}</td></tr>`;

        const accOpts = accounts.map((a) => `<option value="${a.id}">${h(a.name)} — ${h(a.email)}</option>`).join("");

        root.innerHTML = `
          <div class="grid grid-cols-1 gap-6 xl:grid-cols-2">
            <div class="card">
              <div class="card-header">
                <span class="card-title">${h(t("Let's Encrypt / ACME Accounts"))}</span>
                <button id="add-acc" class="btn-primary btn-xs">${h(t("+ Account"))}</button>
              </div>
              <div class="overflow-x-auto">
                <table class="table">
                  <thead><tr><th>${h(t("Name"))}</th><th>Email</th><th>Provider</th><th>Status</th><th>${h(t("Action"))}</th></tr></thead>
                  <tbody>${accRows}</tbody>
                </table>
              </div>
            </div>
            <div class="card">
              <div class="card-header"><span class="card-title">${h(t("Issue New Certificate"))}</span></div>
              <div class="card-body space-y-4">
                <p class="text-xs text-slate-400">${h(t("Certificates are issued using the HTTP-01 challenge. Make sure the domain points to this server on port 80 and port 80 is publicly reachable."))}</p>
                <form id="issue-form" class="space-y-3">
                  <div><label class="label">${h(t("ACME Account"))}</label>
                    <select id="i-acc" class="select" ${accounts.length === 0 ? "disabled" : ""}>${accOpts || `<option value="">${h(t("— No accounts yet —"))}</option>`}</select></div>
                  <div><label class="label">${h(t("Certificate Name"))}</label><input id="i-name" class="input" placeholder="${h(t("e.g. app-example"))}" /></div>
                  <div><label class="label">${h(t("Domains (comma-separated)"))}</label><input id="i-domains" class="input" placeholder="app.example.com, www.example.com" required /></div>
                  <label class="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" id="i-auto" checked /> ${h(t("Auto-renew (30 days before expiry)"))}</label>
                  <button type="submit" class="btn-primary w-full" ${accounts.length === 0 ? "disabled" : ""}>${h(t("Issue Certificate"))}</button>
                </form>
              </div>
            </div>
          </div>`;

        root.querySelector("#add-acc").onclick = () => accForm(() => load());
        root.querySelectorAll("[data-del]").forEach((btn) => {
          btn.onclick = async () => {
            if (!(await confirm(t("Delete this ACME account?")))) return;
            try { await Api.del(`/api/acme/accounts/${btn.dataset.del}`); toast(t("Account deleted"), "success"); load(); }
            catch (e) { toast(I18n.serverMessage(e.message), "error"); }
          };
        });
        const form = root.querySelector("#issue-form");
        form.onsubmit = async (e) => {
          e.preventDefault();
          const btn = form.querySelector("button[type=submit]");
          btn.disabled = true; btn.textContent = t("Issuing... (may take a few seconds)");
          try {
            await Api.post("/api/acme/issue", {
              account_id: Number(root.querySelector("#i-acc").value),
              name: root.querySelector("#i-name").value.trim(),
              domains: root.querySelector("#i-domains").value.split(",").map((x) => x.trim()).filter(Boolean),
              auto_renew: root.querySelector("#i-auto").checked,
            });
            toast(t("Certificate issued successfully"), "success");
            location.hash = "#/ssl";
          } catch (err) {
            toast(I18n.serverMessage(err.message), "error");
            btn.disabled = false; btn.textContent = t("Issue Certificate");
          }
        };
      };
      await load();
    },
  });

  function accForm(onDone) {
    modal({
      title: t("Add ACME Account"),
      body: `
        <form id="acc-form" class="space-y-4">
          <div><label class="label">${h(t("Name"))}</label><input id="a-name" class="input" placeholder="${h(t("e.g. production-account"))}" /></div>
          <div><label class="label">Email</label><input id="a-email" class="input" type="email" placeholder="admin@example.com" required /></div>
          <div><label class="label">Provider</label>
            <select id="a-provider" class="select">
              <option value="letsencrypt">${h(t("Let's Encrypt (production)"))}</option>
              <option value="letsencrypt_staging">Let's Encrypt (staging)</option>
              <option value="custom">Custom ACME</option>
            </select>
          </div>
          <div id="a-url-wrap" class="hidden"><label class="label">Directory URL</label><input id="a-url" class="input" placeholder="https://acme.example.com/directory" /></div>
        </form>`,
      footer: `<button class="btn-secondary" id="af-cancel">${h(t("Cancel"))}</button><button class="btn-primary" id="af-save">${h(t("Save"))}</button>`,
      onMount(m) {
        const prov = m.querySelector("#a-provider");
        const wrap = m.querySelector("#a-url-wrap");
        prov.onchange = () => wrap.classList.toggle("hidden", prov.value !== "custom");
        m.querySelector("#af-cancel").onclick = () => closeModal();
        m.querySelector("#af-save").onclick = async () => {
          try {
            await Api.post("/api/acme/accounts", {
              name: m.querySelector("#a-name").value.trim(),
              email: m.querySelector("#a-email").value.trim(),
              provider: prov.value,
              directory_url: prov.value === "custom" ? m.querySelector("#a-url").value.trim() : "",
            });
            closeModal(); toast(t("ACME account added"), "success"); onDone();
          } catch (e) { toast(I18n.serverMessage(e.message), "error"); }
        };
      },
    });
  }

  /* ============ CLOUDFLARE ============ */
  App.register("cloudflare", {
    async render(root) {
      root.innerHTML = `
        <div class="grid grid-cols-1 gap-6 xl:grid-cols-2">
          <div class="card">
            <div class="card-header"><span class="card-title">${h(t("Verify Cloudflare Token"))}</span></div>
            <div class="card-body space-y-3">
              <p class="text-xs text-slate-400">${h(t("Enter a Cloudflare API Token to inspect accessible zones. The token is not stored on this page."))}</p>
              <div><label class="label">API Token</label><input id="cf-global-token" class="input" type="password" placeholder="${h(t("Cloudflare API token"))}" autocomplete="off" /></div>
              <div class="flex gap-2">
                <button id="cf-verify" class="btn-primary btn-sm">${h(t("Verify & Load Zones"))}</button>
              </div>
              <div id="cf-global-result" class="text-sm"></div>
            </div>
          </div>
          <div class="card">
            <div class="card-header"><span class="card-title">${h(t("Cloudflare Sites"))}</span></div>
            <div id="cf-sites" class="card-body space-y-3 text-sm text-slate-400">${h(t("Loading..."))}</div>
          </div>
        </div>
        <div id="cf-zones" class="mt-6"></div>`;

      const loadSites = async () => {
        const data = await Api.get("/api/sites");
        const sites = data.sites || [];
        const box = root.querySelector("#cf-sites");
        if (sites.length === 0) {
          const link = `<a class="text-brand-300 underline" href="#/sites">${h(t("Sites & Proxy"))}</a>`;
          box.innerHTML = t("No sites yet. Register one from the {link} menu.", { link });
          return;
        }
        box.innerHTML = sites.map((s) => {
          const zone = s.cf_zone_name || s.cf_zone_id || "";
          return `
          <div class="rounded-lg border border-slate-800 bg-slate-950/40 p-3">
            <div class="flex items-center justify-between gap-2">
              <div>
                <div class="flex items-center gap-2 text-sm font-medium text-white">${h(s.name)}
                  ${s.cf_enabled ? `<span class="badge-green">${h(t("connected"))}</span>` : `<span class="badge-slate">${h(t("not connected"))}</span>`}
                </div>
                <div class="text-xs text-slate-400">${h(s.domain)}${s.cf_enabled && zone ? " " + h(t("→ zone {zone}", { zone })) : ""}</div>
              </div>
              <div class="flex flex-wrap justify-end gap-1">
                ${s.cf_enabled ? `<button class="btn-secondary btn-xs" data-cf-sync="${s.id}">${h(t("View Settings"))}</button>
                  <button class="btn-secondary btn-xs" data-cf-purge="${s.id}">${h(t("Purge Cache"))}</button>` : ""}
                <button class="btn-secondary btn-xs" data-cf-connect="${s.id}">${h(t(s.cf_enabled ? "Update Token" : "Connect"))}</button>
              </div>
            </div>
          </div>`;
        }).join("");
        box.querySelectorAll("[data-cf-connect]").forEach((btn) => {
          btn.onclick = () => {
            const site = sites.find((x) => x.id === Number(btn.dataset.cfConnect));
            if (site && window.cfConnect) window.cfConnect(site, () => loadSites());
          };
        });
        box.querySelectorAll("[data-cf-sync]").forEach((btn) => {
          btn.onclick = async () => {
            const site = sites.find((x) => x.id === Number(btn.dataset.cfSync));
            try { const r = await Api.post(`/api/sites/${site.id}/cloudflare/sync`); window.showCFSettings(site, r); }
            catch (e) { toast(I18n.serverMessage(e.message), "error"); }
          };
        });
        box.querySelectorAll("[data-cf-purge]").forEach((btn) => {
          btn.onclick = async () => {
            try { await Api.post(`/api/sites/${btn.dataset.cfPurge}/cloudflare/purge`); toast(t("Cloudflare cache purged"), "success"); }
            catch (e) { toast(I18n.serverMessage(e.message), "error"); }
          };
        });
      };

      root.querySelector("#cf-verify").onclick = async () => {
        const token = root.querySelector("#cf-global-token").value.trim();
        if (!token) { toast(t("Token is required"), "warn"); return; }
        const btn = root.querySelector("#cf-verify");
        btn.disabled = true; btn.textContent = t("Checking...");
        try {
          const v = await Api.post("/api/cloudflare/verify", { token });
          const zones = await Api.get("/api/cloudflare/zones?token=" + encodeURIComponent(token));
          root.querySelector("#cf-global-result").innerHTML = v.valid
            ? `<span class="badge-green">${h(t("token valid"))}</span> <span class="ml-2 text-slate-400">${h(t("{n} zones found", { n: (zones.zones || []).length }))}</span>`
            : `<span class="badge-red">${h(t("token inactive"))}</span>`;
          const list = zones.zones || [];
          root.querySelector("#cf-zones").innerHTML = `
            <div class="card">
              <div class="card-header"><span class="card-title">${h(t("Cloudflare Zones ({n})", { n: list.length }))}</span></div>
              <div class="overflow-x-auto">
                <table class="table">
                  <thead><tr><th>${h(t("Name"))}</th><th>Status</th><th>Plan</th><th>Zone ID</th><th>Nameserver</th></tr></thead>
                  <tbody>${list.map((z) => `<tr>
                    <td class="font-medium text-white">${h(z.name)}</td>
                    <td><span class="badge-green">${h(z.status)}</span></td>
                    <td class="text-xs">${h(z.plan || "-")}</td>
                    <td class="font-mono text-[11px] text-slate-400">${h(z.id)}</td>
                    <td class="text-[11px] text-slate-400">${h((z.name_servers || []).join(", "))}</td>
                  </tr>`).join("")}</tbody>
                </table>
              </div>
            </div>`;
        } catch (e) {
          toast(I18n.serverMessage(e.message), "error");
          root.querySelector("#cf-global-result").innerHTML = `<span class="badge-red">${h(I18n.serverMessage(e.message))}</span>`;
        } finally { btn.disabled = false; btn.textContent = t("Verify & Load Zones"); }
      };

      await loadSites();
    },
  });

  /* ============ AI MONITORING ============ */
  App.register("ai", {
    async render(root) {
      const load = async () => {
        const [provData, status, insightsData, agentStatus, reportsData, actionsData] = await Promise.all([
          Api.get("/api/ai/providers"),
          Api.get("/api/ai/monitor/status"),
          Api.get("/api/ai/insights"),
          Api.get("/api/agent/status").catch(() => ({})),
          Api.get("/api/reports?limit=15").catch(() => ({ reports: [] })),
          Api.get("/api/agent/actions?status=pending&limit=15").catch(() => ({ actions: [] })),
        ]);
        const providers = provData.providers || [];
        const insights = insightsData.insights || [];
        const reports = reportsData.reports || [];
        const pendingActions = actionsData.actions || [];
        const agentOn = agentStatus.enabled !== undefined ? !!agentStatus.enabled : !!agentStatus.running;
        const monitorOn = status.enabled !== undefined ? !!status.enabled : !!status.running;

        const provRows = providers.map((p) => `
          <tr>
            <td><div class="font-medium text-white">${h(p.name)}</div><div class="font-mono text-[11px] text-slate-400">${h(p.base_url)}</div></td>
            <td class="font-mono text-xs">${h(p.model || "-")}</td>
            <td>${p.has_key ? `<span class="badge-green">${h(t("api key stored"))}</span>` : `<span class="badge-slate">${h(t("no key"))}</span>`}</td>
            <td>${p.enabled ? `<span class="badge-green">${h(t("active"))}</span>` : `<span class="badge-slate">${h(t("inactive"))}</span>`}${p.is_default ? ` <span class="badge-blue">default</span>` : ""}</td>
            <td>
              <div class="flex flex-wrap gap-1">
                <button class="btn-secondary btn-xs" data-act="test" data-id="${p.id}">${h(t("Test"))}</button>
                <button class="btn-secondary btn-xs" data-act="edit" data-id="${p.id}">${h(t("Edit"))}</button>
                <button class="btn-danger btn-xs" data-act="del" data-id="${p.id}">${h(t("Delete"))}</button>
              </div>
            </td>
          </tr>`).join("") || `<tr><td colspan="5" class="py-6 text-center text-slate-500">${h(t("No AI providers yet."))}</td></tr>`;

        const sevClass = (s) => s === "critical" || s === "high" ? "badge-red" : s === "medium" ? "badge-amber" : s === "info" ? "badge-blue" : "badge-slate";
        const insightCards = insights.map((i) => `
          <div class="rounded-lg border ${i.acknowledged ? "border-slate-800/70 opacity-60" : "border-slate-800"} bg-slate-950/40 p-4">
            <div class="flex flex-wrap items-center gap-2">
              <span class="badge ${sevClass(i.severity)}">${h(i.severity)}</span>
              <span class="badge-slate">${h(i.kind)}</span>
              ${i.model ? `<span class="badge-slate">${h(i.model)}</span>` : ""}
              <span class="ml-auto text-[11px] text-slate-500">${h(fmtTime(i.created_at))}</span>
            </div>
            <div class="mt-2 font-medium text-white">${h(i.title)}</div>
            <div class="mt-1 whitespace-pre-wrap text-sm text-slate-300">${h(i.content)}</div>
            <div class="mt-3 flex items-center gap-2">
              <span class="text-[11px] text-slate-500">${h(t("confidence {p}%", { p: (i.confidence * 100).toFixed(0) }))}</span>
              <div class="ml-auto flex gap-1">
                ${i.acknowledged ? `<span class="badge-green">${h(t("marked"))}</span>` : `<button class="btn-secondary btn-xs" data-ack="${i.id}">${h(t("Mark as read"))}</button>`}
                <button class="btn-ghost btn-xs" data-del-insight="${i.id}">${h(t("Delete"))}</button>
              </div>
            </div>
          </div>`).join("") || `<p class="text-sm text-slate-500">${h(t("No insights yet. Run an analysis or wait for periodic monitoring."))}</p>`;

        const reportRows = reports.map((rp) => {
          const sevCls = rp.severity === "critical" || rp.severity === "high" ? "badge-red"
            : rp.severity === "medium" ? "badge-amber" : rp.severity === "low" ? "badge-blue" : "badge-slate";
          return `<tr>
            <td class="whitespace-nowrap text-xs text-slate-400">${h(fmtTime(rp.created_at))}</td>
            <td class="text-xs">${h(rp.kind)}</td>
            <td><span class="badge ${sevCls}">${h(rp.severity || "info")}</span></td>
            <td><div class="max-w-[380px] text-sm text-slate-200">${h(rp.title)}</div></td>
            <td class="text-xs text-slate-400">${h(rp.model || "-")}</td>
            <td>
              <div class="flex flex-wrap gap-1">
                <button class="btn-secondary btn-xs" data-report-view="${rp.id}">${h(t("View"))}</button>
                <button class="btn-secondary btn-xs" data-report-pdf="${rp.id}">${h(t("PDF"))}</button>
                <button class="btn-danger btn-xs" data-report-del="${rp.id}">${h(t("Delete"))}</button>
              </div>
            </td>
          </tr>`;
        }).join("") || `<tr><td colspan="6" class="py-6 text-center text-slate-500">${h(t("No reports yet."))}</td></tr>`;

        const actionCards = pendingActions.map((a) => {
          let params = {};
          try { params = JSON.parse(a.params || "{}") || {}; } catch (e) { params = {}; }
          const needsSite = a.kind === "waf_mode_monitor" || a.kind === "waf_monitor" || a.kind === "rule_disable";
          const needsRule = a.kind === "rule_disable";
          const needsIP = a.kind === "ip_block";
          const blocked = (needsSite && !a.site_id) || (needsRule && !params.rule_id) || (needsIP && !params.ip);
          return `
          <div class="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3">
            <div class="flex flex-wrap items-center gap-2">
              <span class="badge-amber">${h(t("Pending approval"))}</span>
              <span class="badge-slate">${h(a.kind)}</span>
              ${a.site_id ? `<span class="badge-slate">${h(t("Site #{id}", { id: a.site_id }))}</span>` : ""}
              <span class="ml-auto text-[11px] text-slate-500">${h(fmtTime(a.created_at))}</span>
            </div>
            <div class="mt-1.5 text-sm font-medium text-white">${h(a.title)}</div>
            <div class="mt-1 text-xs text-slate-400">${h(a.detail)}</div>
            ${blocked ? `<div class="mt-2 text-[11px] text-amber-300">${h(t("This proposal is missing a required parameter and cannot be applied automatically."))}</div>` : ""}
            <div class="mt-2 flex gap-2">
              <button class="btn-primary btn-xs" data-action-approve="${a.id}" ${blocked ? "disabled" : ""}>${h(t("Approve & Apply"))}</button>
              <button class="btn-secondary btn-xs" data-action-reject="${a.id}">${h(t("Reject"))}</button>
            </div>
          </div>`;
        }).join("") || `<p class="text-sm text-slate-500">${h(t("No actions awaiting approval."))}</p>`;

        root.innerHTML = `
          <div class="grid grid-cols-1 gap-6 xl:grid-cols-3">
            <div class="card xl:col-span-2">
              <div class="card-header flex-wrap gap-2">
                <span class="card-title">${h(t("AI Providers (custom OpenAI-compatible)"))}</span>
                <button id="add-prov" class="btn-primary btn-xs">${h(t("+ Provider"))}</button>
              </div>
              <div class="overflow-x-auto">
                <table class="table">
                  <thead><tr><th>${h(t("Name / Base URL"))}</th><th>Model</th><th>API Key</th><th>Status</th><th>${h(t("Action"))}</th></tr></thead>
                  <tbody>${provRows}</tbody>
                </table>
              </div>
            </div>
            <div class="card">
              <div class="card-header"><span class="card-title">${h(t("Active Monitoring"))}</span></div>
              <div class="card-body space-y-3 text-sm">
                <div class="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-2.5">
                  <div>
                    <div class="font-medium text-slate-200">${h(t("Automatic Monitoring"))}</div>
                    <div class="text-[11px] text-slate-500">${h(monitorOn ? t("Periodic analysis is active") : t("Disabled — enable for periodic analysis"))}</div>
                  </div>
                  <button id="ai-toggle" type="button" role="switch" aria-checked="${monitorOn ? "true" : "false"}" aria-label="${h(t("Enable or disable AI monitoring"))}"
                    class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition disabled:cursor-not-allowed disabled:opacity-60 ${monitorOn ? "bg-emerald-500" : "bg-slate-700"}">
                    <span class="inline-block h-4 w-4 transform rounded-full bg-white shadow transition ${monitorOn ? "translate-x-6" : "translate-x-1"}"></span>
                  </button>
                </div>
                <div class="flex items-center justify-between"><span class="text-slate-400">Status</span>
                  <span class="badge ${status.running ? "badge-green" : "badge-slate"}">${h(status.running ? t("running") : t("stopped"))}</span></div>
                <div class="flex items-center justify-between"><span class="text-slate-400">${h(t("Interval"))}</span><span class="text-slate-200">${h(t("{n} seconds", { n: status.interval || "-" }))}</span></div>
                <div class="flex items-center justify-between"><span class="text-slate-400">${h(t("Last run"))}</span><span class="text-slate-200">${status.last_run ? h(fmtTime(status.last_run)) : "-"}</span></div>
                ${status.last_error ? `<div class="rounded-lg bg-rose-500/10 px-3 py-2 text-xs text-rose-300">${h(status.last_error)}</div>` : ""}
                <button id="run-ai" class="btn-primary w-full">${h(t("Run Analysis Now"))}</button>
                <p class="text-[11px] text-slate-500">${h(t("Periodic monitoring analyzes the last 24 hours of WAF logs, detects anomalies (block spikes per IP, frequently triggered rules), then asks the default AI provider for a summary."))}</p>
              </div>
            </div>
          </div>
          <div class="mt-6 space-y-6">
            <div class="grid grid-cols-1 gap-6 xl:grid-cols-3">
              <div class="card xl:col-span-2">
                <div class="card-header flex-wrap gap-2">
                  <span class="card-title">${h(t("Operations Agent Reports"))}</span>
                  <button id="run-report" class="btn-primary btn-xs">${h(t("Run Report Now"))}</button>
                </div>
                <div class="overflow-x-auto">
                  <table class="table">
                    <thead><tr><th>${h(t("Time"))}</th><th>${h(t("Kind"))}</th><th>${h(t("Severity"))}</th><th>${h(t("Title"))}</th><th>Model</th><th>${h(t("Action"))}</th></tr></thead>
                    <tbody>${reportRows}</tbody>
                  </table>
                </div>
              </div>
              <div class="card">
                <div class="card-header"><span class="card-title">${h(t("Operations Agent"))}</span></div>
                <div class="card-body space-y-3 text-sm">
                  <div class="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-2.5">
                    <div>
                      <div class="font-medium text-slate-200">${h(t("Active Server Monitoring"))}</div>
                      <div class="text-[11px] text-slate-500">${h(agentOn ? t("Agent is collecting metrics and producing reports") : t("Disabled — enable the agent to collect metrics and produce reports"))}</div>
                    </div>
                    <button id="agent-toggle" type="button" role="switch" aria-checked="${agentOn ? "true" : "false"}" aria-label="${h(t("Enable or disable the operations agent"))}"
                      class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition disabled:cursor-not-allowed disabled:opacity-60 ${agentOn ? "bg-emerald-500" : "bg-slate-700"}">
                      <span class="inline-block h-4 w-4 transform rounded-full bg-white shadow transition ${agentOn ? "translate-x-6" : "translate-x-1"}"></span>
                    </button>
                  </div>
                  <div class="flex items-center justify-between"><span class="text-slate-400">${h(t("Status"))}</span>
                    <span class="badge ${agentStatus.running ? "badge-green" : "badge-slate"}">${h(agentStatus.running ? t("running") : t("stopped"))}</span></div>
                  <div class="flex items-center justify-between"><span class="text-slate-400">${h(t("Interval"))}</span><span class="text-slate-200">${h(t("{n} seconds", { n: agentStatus.interval || "-" }))}</span></div>
                  <div class="flex items-center justify-between"><span class="text-slate-400">${h(t("Retention"))}</span><span class="text-slate-200">${h(t("{n} days", { n: agentStatus.retention_days || 90 }))}</span></div>
                  <div class="flex items-center justify-between"><span class="text-slate-400">${h(t("Last run"))}</span><span class="text-slate-200">${agentStatus.last_run ? h(fmtTime(agentStatus.last_run)) : "-"}</span></div>
                  <div class="flex items-center justify-between"><span class="text-slate-400">${h(t("Report schedule"))}</span><span class="text-slate-200">${h(agentStatus.report_schedule || t("off"))}</span></div>
                  ${agentStatus.last_error ? `<div class="rounded-lg bg-rose-500/10 px-3 py-2 text-xs text-rose-300">${h(agentStatus.last_error)}</div>` : ""}
                  <div class="grid grid-cols-2 gap-2 pt-1">
                    <select id="agent-schedule" class="select">
                      <option value="">${h(t("Report schedule: off"))}</option>
                      <option value="daily" ${agentStatus.report_schedule === "daily" ? "selected" : ""}>${h(t("daily"))}</option>
                      <option value="weekly" ${agentStatus.report_schedule === "weekly" ? "selected" : ""}>${h(t("weekly"))}</option>
                      <option value="monthly" ${agentStatus.report_schedule === "monthly" ? "selected" : ""}>${h(t("monthly"))}</option>
                    </select>
                    <button id="agent-schedule-save" type="button" class="btn-secondary btn-xs">${h(t("Save schedule"))}</button>
                  </div>
                  <div class="grid grid-cols-2 gap-2">
                    <div>
                      <label class="text-[11px] text-slate-500">${h(t("Interval (seconds)"))}</label>
                      <input id="agent-interval" type="number" min="30" step="1" class="input" value="${h(agentStatus.interval || 300)}" />
                    </div>
                    <div>
                      <label class="text-[11px] text-slate-500">${h(t("Retention (days)"))}</label>
                      <input id="agent-retention" type="number" min="1" step="1" class="input" value="${h(agentStatus.retention_days || 90)}" />
                    </div>
                  </div>
                  <button id="agent-config-save" type="button" class="btn-secondary btn-xs">${h(t("Save agent settings"))}</button>
                  <label class="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-2.5">
                    <span>
                      <span class="block font-medium text-slate-200">${h(t("Auto-block IP temporarily"))}</span>
                      <span class="block text-[11px] text-slate-500">${h(t("Block IPs with repeated WAF hits automatically for a limited time."))}</span>
                    </span>
                    <input id="agent-autoblock" type="checkbox" ${agentStatus.auto_block_ip ? "checked" : ""} />
                  </label>
                  <p class="text-[11px] text-slate-500">${h(t("The agent periodically evaluates WAF metrics, device and backend health, certificates and rule activity to generate reports and actionable proposals. Reports are kept for 90 days. Proposed actions are never applied automatically without your approval."))}</p>
                </div>
              </div>
            </div>
            <div class="card">
              <div class="card-header"><span class="card-title">${h(t("Pending Agent Actions ({n})", { n: pendingActions.length }))}</span></div>
              <div class="card-body space-y-3">${actionCards}</div>
            </div>
          </div>
          <div class="card mt-6">
            <div class="card-header"><span class="card-title">${h(t("AI Insights ({n})", { n: insights.length }))}</span></div>
            <div class="card-body space-y-3">${insightCards}</div>
          </div>`;

        root.querySelector("#add-prov").onclick = () => providerForm(null, () => load());
        const aiToggle = root.querySelector("#ai-toggle");
        if (aiToggle) aiToggle.onclick = async () => {
          const currentlyOn = aiToggle.getAttribute("aria-checked") === "true";
          aiToggle.disabled = true;
          try {
            await Api.post("/api/ai/monitor/toggle", { enabled: !currentlyOn });
            toast(currentlyOn ? t("AI monitoring disabled") : t("AI monitoring enabled"), "success");
            load();
          } catch (e) {
            toast(I18n.serverMessage(e.message), "error");
            aiToggle.disabled = false;
          }
        };
        root.querySelector("#run-ai").onclick = async () => {
          const btn = root.querySelector("#run-ai");
          btn.disabled = true; btn.textContent = t("Analyzing...");
          try {
            const r = await Api.post("/api/ai/monitor/run");
            toast(t("Analysis complete: {n} new insights", { n: r.insights_created }), "success");
            load();
          } catch (e) { toast(I18n.serverMessage(e.message), "error"); btn.disabled = false; btn.textContent = t("Run Analysis Now"); }
        };
        root.querySelectorAll("[data-act]").forEach((btn) => {
          btn.onclick = async () => {
            const p = providers.find((x) => x.id === Number(btn.dataset.id));
            if (btn.dataset.act === "edit") providerForm(p, () => load());
            if (btn.dataset.act === "del") {
              if (await confirm(t("Delete provider {name}?", { name: p.name }))) {
                try { await Api.del(`/api/ai/providers/${p.id}`); toast(t("Provider deleted"), "success"); load(); }
                catch (e) { toast(I18n.serverMessage(e.message), "error"); }
              }
            }
            if (btn.dataset.act === "test") {
              btn.disabled = true; btn.textContent = "...";
              try { const r = await Api.post(`/api/ai/providers/${p.id}/test`); toast(t("Connection OK: {response}", { response: (r.response || "").slice(0, 60) }), "success"); }
              catch (e) { toast(I18n.serverMessage(e.message), "error"); }
              btn.disabled = false; btn.textContent = t("Test");
            }
          };
        });
        root.querySelectorAll("[data-ack]").forEach((btn) => {
          btn.onclick = async () => {
            try { await Api.post(`/api/ai/insights/${btn.dataset.ack}/ack`); load(); }
            catch (e) { toast(I18n.serverMessage(e.message), "error"); }
          };
        });
        root.querySelectorAll("[data-del-insight]").forEach((btn) => {
          btn.onclick = async () => {
            try { await Api.del(`/api/ai/insights/${btn.dataset.delInsight}`); load(); }
            catch (e) { toast(I18n.serverMessage(e.message), "error"); }
          };
        });

        // --- Operations agent ---
        const agentToggle = root.querySelector("#agent-toggle");
        if (agentToggle) agentToggle.onclick = async () => {
          const currentlyOn = agentToggle.getAttribute("aria-checked") === "true";
          agentToggle.disabled = true;
          try {
            await Api.post("/api/agent/toggle", { enabled: !currentlyOn });
            toast(currentlyOn ? t("Operations agent disabled") : t("Operations agent enabled"), "success");
            load();
          } catch (e) {
            toast(I18n.serverMessage(e.message), "error");
            agentToggle.disabled = false;
          }
        };

        const runReport = root.querySelector("#run-report");
        const scheduleSave = root.querySelector("#agent-schedule-save");
        if (scheduleSave) scheduleSave.onclick = async () => {
          const sel = root.querySelector("#agent-schedule");
          try {
            await Api.put("/api/settings", { ai_agent_report_schedule: sel.value });
            toast(t("Schedule saved"), "success");
            load();
          } catch (e) { toast(I18n.serverMessage(e.message), "error"); }
        };
        const autoBlock = root.querySelector("#agent-autoblock");
        const configSave = root.querySelector("#agent-config-save");
        if (configSave) configSave.onclick = async () => {
          const interval = Number(root.querySelector("#agent-interval").value);
          const retention = Number(root.querySelector("#agent-retention").value);
          if (!interval || interval < 30) { toast(t("Interval must be at least 30 seconds"), "warn"); return; }
          if (!retention || retention < 1) { toast(t("Retention must be at least 1 day"), "warn"); return; }
          try {
            await Api.put("/api/settings", {
              ai_agent_interval: String(interval),
              ai_agent_retention_days: String(retention),
            });
            toast(t("Agent settings saved"), "success");
            load();
          } catch (e) { toast(I18n.serverMessage(e.message), "error"); }
        };
        if (autoBlock) autoBlock.onchange = async () => {
          try {
            await Api.put("/api/settings", { ai_agent_auto_block_ip: autoBlock.checked ? "true" : "false" });
            toast(autoBlock.checked ? t("Auto-block IP enabled") : t("Auto-block IP disabled"), "success");
            load();
          } catch (e) {
            autoBlock.checked = !autoBlock.checked;
            toast(I18n.serverMessage(e.message), "error");
          }
        };
        if (runReport) runReport.onclick = async () => {
          runReport.disabled = true;
          const label = runReport.textContent;
          runReport.textContent = t("Generating report...");
          try {
            const r = await Api.post("/api/reports/run", { kind: "on_demand" });
            toast(t("Report generated"), "success");
            if (r.report && r.report.content_json) showReport(r.report);
            else load();
          } catch (e) {
            toast(I18n.serverMessage(e.message), "error");
            runReport.disabled = false;
            runReport.textContent = label;
          }
        };

        root.querySelectorAll("[data-report-view]").forEach((btn) => {
          btn.onclick = async () => {
            btn.disabled = true;
            try {
              const r = await Api.get(`/api/reports/${btn.dataset.reportView}`);
              showReport(r.report);
            } catch (e) {
              toast(I18n.serverMessage(e.message), "error");
            }
            btn.disabled = false;
          };
        });

        root.querySelectorAll("[data-report-del]").forEach((btn) => {
          btn.onclick = async () => {
            if (!(await confirm(t("Delete this report?")))) return;
            try { await Api.del(`/api/reports/${btn.dataset.reportDel}`); toast(t("Report deleted"), "success"); load(); }
            catch (e) { toast(I18n.serverMessage(e.message), "error"); }
          };
        });

        root.querySelectorAll("[data-report-pdf]").forEach((btn) => {
          btn.onclick = () => {
            const token = Api.token();
            const url = `/api/reports/${btn.dataset.reportPdf}/pdf`;
            // Unduh via fetch agar Authorization header terkirim.
            fetch(url, { headers: token ? { Authorization: "Bearer " + token } : {}, credentials: "same-origin" })
              .then((res) => { if (!res.ok) throw new Error("HTTP " + res.status); return res.blob(); })
              .then((blob) => {
                const a = document.createElement("a");
                a.href = URL.createObjectURL(blob);
                a.download = `mirwaf-report-${btn.dataset.reportPdf}.pdf`;
                document.body.appendChild(a); a.click(); a.remove();
                URL.revokeObjectURL(a.href);
              })
              .catch((e) => toast(I18n.serverMessage(e.message), "error"));
          };
        });

        root.querySelectorAll("[data-action-approve]").forEach((btn) => {
          btn.onclick = async () => {
            if (!(await confirm(t("Apply this agent action now? The change takes effect immediately.")))) return;
            btn.disabled = true;
            try {
              const r = await Api.post(`/api/agent/actions/${btn.dataset.actionApprove}/approve`);
              toast((r.action && r.action.result) || t("Action applied"), "success");
              load();
            } catch (e) {
              toast(I18n.serverMessage(e.message), "error");
              btn.disabled = false;
            }
          };
        });

        root.querySelectorAll("[data-action-reject]").forEach((btn) => {
          btn.onclick = async () => {
            btn.disabled = true;
            try {
              await Api.post(`/api/agent/actions/${btn.dataset.actionReject}/reject`);
              toast(t("Action rejected"), "success");
              load();
            } catch (e) {
              toast(I18n.serverMessage(e.message), "error");
              btn.disabled = false;
            }
          };
        });
      };
      await load();
    },
  });

  // showReport menampilkan detail laporan agen dalam modal: metrik, temuan,
  // narasi AI, dan usulan aksi yang menyertainya.
  function showReport(report) {
    if (!report) return;
    let content = {};
    try { content = JSON.parse(report.content_json || "{}"); } catch (e) { content = {}; }
    const m = content.metrics || {};
    const latency = m.latency_ms || {};
    const byClass = m.by_class || {};
    const findings = content.findings || [];
    const narrative = content.narrative || "";
    const siteRows = (m.sites || []).map((s) => `<tr>
      <td class="text-xs">${h(s.domain || s.site_id)}</td>
      <td class="text-xs">${h(s.total)}</td>
      <td class="text-xs">${h(s.blocked)}</td>
      <td class="text-xs">${h((s.by_class || {})["5xx"] || 0)}</td>
      <td class="text-xs">${h((s.latency_ms || {}).p95 || 0)}ms</td>
    </tr>`).join("");
    const findingCards = findings.map((f) => {
      const cls = f.severity === "critical" || f.severity === "high" ? "badge-red"
        : f.severity === "medium" ? "badge-amber" : f.severity === "low" ? "badge-blue" : "badge-slate";
      return `<div class="rounded-lg border border-slate-800 bg-slate-950/40 p-3">
        <div class="flex flex-wrap items-center gap-2">
          <span class="badge ${cls}">${h(f.severity)}</span>
          <span class="badge-slate">${h(f.code)}</span>
          ${f.site ? `<span class="text-[11px] text-slate-400">${h(f.site)}</span>` : ""}
        </div>
        <div class="mt-1.5 text-sm font-medium text-white">${h(f.title)}</div>
        <div class="mt-1 text-xs text-slate-400">${h(f.evidence)}</div>
        ${f.action ? `<div class="mt-1 text-xs text-brand-200">${h(t("Recommended"))}: ${h(f.action)}</div>` : ""}
      </div>`;
    }).join("") || `<p class="text-sm text-slate-500">${h(t("No findings in this report."))}</p>`;
    const proposalCards = (content.actions || []).map((a) => `
      <div class="rounded-lg border border-slate-800 bg-slate-950/40 p-3">
        <div class="flex flex-wrap items-center gap-2">
          <span class="badge-slate">${h(a.kind)}</span>
          ${a.site_id ? `<span class="text-[11px] text-slate-400">site #${h(a.site_id)}</span>` : ""}
        </div>
        <div class="mt-1 text-sm text-slate-200">${h(a.title)}</div>
        <div class="mt-0.5 text-xs text-slate-400">${h(a.detail)}</div>
      </div>`).join("");

    modal({
      wide: true,
      title: report.title || t("Report"),
      body: `
        <div class="space-y-4">
          <div class="flex flex-wrap gap-2 text-xs text-slate-400">
            <span class="badge-slate">${h(report.kind)}</span>
            <span class="badge-slate">${h(report.severity || "info")}</span>
            <span>${h(t("Period"))}: ${h(fmtTime(report.period_start))} → ${h(fmtTime(report.period_end))}</span>
            ${report.model ? `<span class="font-mono">${h(report.model)}</span>` : ""}
          </div>
          <div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div class="card p-3"><div class="stat-label">${h(t("Requests"))}</div><div class="text-lg font-semibold text-white">${h(m.total || 0)}</div></div>
            <div class="card p-3"><div class="stat-label">${h(t("Blocked"))}</div><div class="text-lg font-semibold text-rose-300">${h(m.blocked || 0)}</div></div>
            <div class="card p-3"><div class="stat-label">${h(t("5xx errors"))}</div><div class="text-lg font-semibold text-amber-300">${h(byClass["5xx"] || 0)}</div></div>
            <div class="card p-3"><div class="stat-label">p95</div><div class="text-lg font-semibold text-sky-300">${h(latency.p95 || 0)}ms</div></div>
          </div>
          <div>
            <h4 class="mb-2 text-sm font-semibold text-white">${h(t("AI Narrative"))}</h4>
            <div class="whitespace-pre-wrap rounded-lg border border-slate-800 bg-slate-950/40 p-3 text-sm text-slate-300">${h(narrative || report.summary || "-")}</div>
          </div>
          <div>
            <h4 class="mb-2 text-sm font-semibold text-white">${h(t("Findings ({n})", { n: findings.length }))}</h4>
            <div class="space-y-2">${findingCards}</div>
          </div>
          ${proposalCards ? `<div><h4 class="mb-2 text-sm font-semibold text-white">${h(t("Proposed Actions"))}</h4><div class="space-y-2">${proposalCards}</div></div>` : ""}
          ${siteRows ? `<div>
            <h4 class="mb-2 text-sm font-semibold text-white">${h(t("Per-site metrics"))}</h4>
            <div class="overflow-x-auto rounded-lg border border-slate-800">
              <table class="table"><thead><tr><th>${h(t("Domain"))}</th><th>${h(t("Requests"))}</th><th>${h(t("Blocked"))}</th><th>5xx</th><th>p95</th></tr></thead><tbody>${siteRows}</tbody></table>
            </div>
          </div>` : ""}
        </div>`,
    });
  }

  function providerForm(p, onDone) {
    modal({
      title: p ? t("Edit AI Provider") : t("Add AI Provider"),
      body: `
        <form id="prov-form" class="space-y-4">
          <div><label class="label">${h(t("Name"))}</label><input id="p-name" class="input" value="${h(p ? p.name : "")}" placeholder="${h(t("e.g. OpenRouter / Ollama / custom"))}" required /></div>
          <div><label class="label">Base URL (OpenAI-compatible)</label><input id="p-url" class="input" value="${h(p ? p.base_url : "")}" placeholder="https://api.openai.com/v1" required /></div>
          <div><label class="label">API Key ${p && p.has_key ? h(t("(stored — leave blank to keep)")) : ""}</label><input id="p-key" class="input" type="password" autocomplete="off" placeholder="sk-..." /></div>
          <div><label class="label">Model</label><input id="p-model" class="input" value="${h(p ? p.model : "")}" placeholder="${h(t("e.g. gpt-4o-mini / llama3"))}" /></div>
          <div><label class="label">${h(t("Extra Headers (JSON, optional)"))}</label><textarea id="p-headers" class="textarea font-mono" rows="2" placeholder='{"HTTP-Referer":"https://example.com"}'>${h(p ? p.extra_headers : "")}</textarea></div>
          <div class="flex gap-6">
            <label class="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" id="p-default" ${p && p.is_default ? "checked" : ""} /> ${h(t("Default provider"))}</label>
            <label class="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" id="p-enabled" ${!p || p.enabled ? "checked" : ""} /> ${h(t("Enabled"))}</label>
          </div>
        </form>`,
      footer: `<button class="btn-secondary" id="pf-cancel">${h(t("Cancel"))}</button><button class="btn-primary" id="pf-save">${h(t("Save"))}</button>`,
      onMount(m) {
        m.querySelector("#pf-cancel").onclick = () => closeModal();
        m.querySelector("#pf-save").onclick = async () => {
          const payload = {
            name: m.querySelector("#p-name").value.trim(),
            base_url: m.querySelector("#p-url").value.trim(),
            api_key: m.querySelector("#p-key").value.trim(),
            model: m.querySelector("#p-model").value.trim(),
            is_default: m.querySelector("#p-default").checked,
            enabled: m.querySelector("#p-enabled").checked,
            extra_headers: m.querySelector("#p-headers").value.trim() || "{}",
          };
          try {
            if (p) await Api.put(`/api/ai/providers/${p.id}`, payload);
            else await Api.post("/api/ai/providers", payload);
            closeModal(); toast(t("Provider saved"), "success"); onDone();
          } catch (e) { toast(I18n.serverMessage(e.message), "error"); }
        };
      },
    });
  }

  /* ============ SETTINGS ============ */
  function themeOption(pref, title, desc, icon) {
    return `<button type="button" data-theme-choice="${pref}" class="group flex items-start gap-3 rounded-xl border border-slate-800 bg-slate-950/40 p-4 text-left transition hover:border-slate-600 hover:bg-slate-800/40">
      <svg class="theme-icon mt-0.5 h-5 w-5 shrink-0 text-slate-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${icon}</svg>
      <span>
        <span class="theme-title block text-sm font-semibold text-slate-200">${title}</span>
        <span class="theme-desc mt-0.5 block text-xs text-slate-500">${desc}</span>
      </span>
    </button>`;
  }

  function languageOption(code, title, desc, icon) {
    return `<button type="button" data-lang-choice="${code}" class="group flex items-start gap-3 rounded-xl border border-slate-800 bg-slate-950/40 p-4 text-left transition hover:border-slate-600 hover:bg-slate-800/40">
      <svg class="lang-icon mt-0.5 h-5 w-5 shrink-0 text-slate-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${icon}</svg>
      <span>
        <span class="lang-title block text-sm font-semibold text-slate-200">${title}</span>
        <span class="lang-desc mt-0.5 block text-xs text-slate-500">${desc}</span>
      </span>
    </button>`;
  }

  App.register("settings", {
    async render(root) {
      const data = await Api.get("/api/settings");
      const settings = data.settings || {};
      const themeIcons = {
        system: `<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>`,
        dark: `<path d="M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z"/>`,
        light: `<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32l1.41-1.41"/>`,
      };
      const globeIcon = `<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.5 3.8 5.6 3.8 9s-1.3 6.5-3.8 9c-2.5-2.5-3.8-5.6-3.8-9S9.5 5.5 12 3z"/>`;

      root.innerHTML = `
        <div class="grid grid-cols-1 gap-6 xl:grid-cols-2">
          <div class="card xl:col-span-2">
            <div class="card-header"><span class="card-title">${h(t("Appearance"))}</span></div>
            <div class="card-body">
              <p class="mb-4 text-xs text-slate-400">${t("Choose the dashboard theme. The preference is stored in this browser. Default: {system}.", { system: `<span class="font-medium text-slate-300">${h(t("Follow System"))}</span>` })}</p>
              <div id="theme-options" class="grid grid-cols-1 gap-3 sm:grid-cols-3">
                ${themeOption("system", h(t("Follow System")), h(t("Match the device theme")), themeIcons.system)}
                ${themeOption("dark", h(t("Dark")), h(t("Always dark")), themeIcons.dark)}
                ${themeOption("light", h(t("Light")), h(t("Always light")), themeIcons.light)}
              </div>
            </div>
          </div>
          <div class="card xl:col-span-2">
            <div class="card-header"><span class="card-title">${h(t("Language"))}</span></div>
            <div class="card-body">
              <p class="mb-4 text-xs text-slate-400">${t("Choose the dashboard language. The preference is stored in this browser. Default: English.", {})}</p>
              <div id="language-options" class="grid grid-cols-1 gap-3 sm:grid-cols-2">
                ${languageOption("en", "English", h(t("English interface")), globeIcon)}
                ${languageOption("id", "Bahasa Indonesia", h(t("Indonesian interface")), globeIcon)}
              </div>
            </div>
          </div>
          <div class="card">
            <div class="card-header"><span class="card-title">${h(t("Application Settings"))}</span></div>
            <div class="card-body space-y-3">
              ${Object.keys(settings).length === 0
                ? `<p class="text-sm text-slate-500">${h(t("No settings saved yet."))}</p>`
                : Object.entries(settings).map(([k, v]) => `
                  <div class="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-2">
                    <span class="font-mono text-xs text-slate-300">${h(k)}</span>
                    <span class="text-xs text-slate-400">${h(v)}</span>
                  </div>`).join("")}
              <form id="set-form" class="space-y-3 pt-2">
                <div class="grid grid-cols-2 gap-2">
                  <input id="set-key" class="input" placeholder="key" />
                  <input id="set-val" class="input" placeholder="value" />
                </div>
                <button type="submit" class="btn-primary btn-xs">${h(t("Save Setting"))}</button>
              </form>
            </div>
          </div>
          <div class="card">
            <div class="card-header"><span class="card-title">${h(t("Change Password"))}</span></div>
            <div class="card-body">
              <form id="pw-form" class="space-y-3">
                <div><label class="label">${h(t("Current Password"))}</label><input id="pw-old" class="input" type="password" required /></div>
                <div><label class="label">${h(t("New Password (min 6 characters)"))}</label><input id="pw-new" class="input" type="password" required /></div>
                <button type="submit" class="btn-primary">${h(t("Save Password"))}</button>
              </form>
            </div>
          </div>
          <div class="card xl:col-span-2">
            <div class="card-header"><span class="card-title">${h(t("Backup & Restore"))}</span></div>
            <div class="card-body space-y-3">
              <p class="text-xs text-slate-400">${h(t("Download a consistent copy of the SQLite database, or upload a backup to restore it. A restore is applied when the service restarts."))}</p>
              <div class="flex flex-wrap items-center gap-2">
                <button id="db-backup" type="button" class="btn-primary btn-xs">${h(t("Download Backup"))}</button>
              </div>
              <form id="db-restore" class="flex flex-wrap items-center gap-2">
                <input id="db-file" type="file" accept=".db,.sqlite,application/octet-stream" class="text-xs text-slate-300" />
                <button type="submit" class="btn-secondary btn-xs">${h(t("Upload Restore"))}</button>
              </form>
            </div>
          </div>
        </div>`;

      // Tema: "system" | "dark" | "light"
      const themeWrap = root.querySelector("#theme-options");
      const paintThemeOptions = () => {
        const active = window.App.theme.pref();
        themeWrap.querySelectorAll("[data-theme-choice]").forEach((btn) => {
          const on = btn.dataset.themeChoice === active;
          btn.className = on
            ? "group flex items-start gap-3 rounded-xl border border-brand-500 bg-brand-500/15 p-4 text-left ring-1 ring-brand-500/30 transition"
            : "group flex items-start gap-3 rounded-xl border border-slate-800 bg-slate-950/40 p-4 text-left transition hover:border-slate-600 hover:bg-slate-800/40";
          btn.querySelector(".theme-title").className = "theme-title block text-sm font-semibold " + (on ? "text-brand-200" : "text-slate-200");
          btn.querySelector(".theme-desc").className = "theme-desc mt-0.5 block text-xs " + (on ? "text-slate-400" : "text-slate-500");
          // Elemen <svg>: className read-only, gunakan setAttribute.
          btn.querySelector(".theme-icon").setAttribute("class", "theme-icon mt-0.5 h-5 w-5 shrink-0 " + (on ? "text-brand-300" : "text-slate-400"));
          btn.setAttribute("aria-pressed", on ? "true" : "false");
        });
      };
      themeWrap.querySelectorAll("[data-theme-choice]").forEach((btn) => {
        btn.onclick = () => {
          const choice = btn.dataset.themeChoice;
          window.App.theme.setTheme(choice);
          paintThemeOptions();
          const label = choice === "dark" ? t("Dark") : choice === "light" ? t("Light") : t("Follow System");
          toast(t("Theme updated: {label}", { label }), "success");
        };
      });
      paintThemeOptions();

      // Bahasa: "en" (default) | "id"
      const langWrap = root.querySelector("#language-options");
      const paintLanguageOptions = () => {
        const active = I18n.lang();
        langWrap.querySelectorAll("[data-lang-choice]").forEach((btn) => {
          const on = btn.dataset.langChoice === active;
          btn.className = on
            ? "group flex items-start gap-3 rounded-xl border border-brand-500 bg-brand-500/15 p-4 text-left ring-1 ring-brand-500/30 transition"
            : "group flex items-start gap-3 rounded-xl border border-slate-800 bg-slate-950/40 p-4 text-left transition hover:border-slate-600 hover:bg-slate-800/40";
          btn.querySelector(".lang-title").className = "lang-title block text-sm font-semibold " + (on ? "text-brand-200" : "text-slate-200");
          btn.querySelector(".lang-desc").className = "lang-desc mt-0.5 block text-xs " + (on ? "text-slate-400" : "text-slate-500");
          btn.querySelector(".lang-icon").setAttribute("class", "lang-icon mt-0.5 h-5 w-5 shrink-0 " + (on ? "text-brand-300" : "text-slate-400"));
          btn.setAttribute("aria-pressed", on ? "true" : "false");
        });
      };
      langWrap.querySelectorAll("[data-lang-choice]").forEach((btn) => {
        btn.onclick = () => {
          const code = btn.dataset.langChoice;
          if (I18n.lang() === code) return;
          I18n.setLang(code);
          toast(t("Language updated: {label}", { label: code === "id" ? "Bahasa Indonesia" : "English" }), "success");
        };
      });
      paintLanguageOptions();

      root.querySelector("#set-form").onsubmit = async (e) => {
        e.preventDefault();
        const key = root.querySelector("#set-key").value.trim();
        const val = root.querySelector("#set-val").value;
        if (!key) { toast(t("Key is required"), "warn"); return; }
        try { await Api.put("/api/settings", { [key]: val }); toast(t("Settings saved"), "success"); App.route(); }
        catch (err) { toast(I18n.serverMessage(err.message), "error"); }
      };
      root.querySelector("#pw-form").onsubmit = async (e) => {
        e.preventDefault();
        try {
          await Api.post("/api/me/password", {
            current_password: root.querySelector("#pw-old").value,
            new_password: root.querySelector("#pw-new").value,
          });
          toast(t("Password updated successfully"), "success");
          root.querySelector("#pw-form").reset();
        } catch (err) { toast(I18n.serverMessage(err.message), "error"); }
      };
      const backupBtn = root.querySelector("#db-backup");
      if (backupBtn) backupBtn.onclick = async () => {
        backupBtn.disabled = true;
        try {
          const token = Api.token();
          const res = await fetch("/api/backup", { headers: token ? { Authorization: "Bearer " + token } : {}, credentials: "same-origin" });
          if (!res.ok) throw new Error("HTTP " + res.status);
          const blob = await res.blob();
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url; a.download = "mirwaf-backup.db";
          document.body.appendChild(a); a.click(); a.remove();
          URL.revokeObjectURL(url);
          toast(t("Backup downloaded"), "success");
        } catch (err) {
          toast(I18n.serverMessage(err.message), "error");
        } finally { backupBtn.disabled = false; }
      };
      const restoreForm = root.querySelector("#db-restore");
      if (restoreForm) restoreForm.onsubmit = async (e) => {
        e.preventDefault();
        const fileInput = root.querySelector("#db-file");
        if (!fileInput.files || !fileInput.files[0]) { toast(t("Choose a backup file first"), "warn"); return; }
        if (!(await confirm(t("Restore will replace the database when the service restarts. Continue?")))) return;
        const fd = new FormData();
        fd.append("file", fileInput.files[0]);
        try {
          const token = Api.token();
          const headers = token ? { Authorization: "Bearer " + token } : {};
          if (!token && Api.csrf()) headers["X-CSRF-Token"] = Api.csrf();
          const res = await fetch("/api/backup/restore", { method: "POST", body: fd, headers, credentials: "same-origin" });
          let data = {}; try { data = await res.json(); } catch (err) {}
          if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
          toast(t("Backup uploaded. Restart the service to apply it."), "success");
          restoreForm.reset();
        } catch (err) {
          toast(I18n.serverMessage(err.message), "error");
        }
      };
    },
  });

  /* ============ SITE CONFIG (detail per situs) ============ */
  App.register("siteconfig", {
    async render(root) {
      const siteId = Number(window.App.state.routeParam || 0);
      if (!siteId) {
        root.innerHTML = `<div class="card p-5 text-sm text-rose-300">${h(t("Site not found"))}</div>`;
        return;
      }

      const state = { site: null, certs: [], accounts: [], rules: [], security: {}, logs: [] };

      // Riwayat chat disimpan per situs di localStorage agar tidak hilang saat
      // halaman dirender ulang setelah menyimpan konfigurasi atau refresh.
      const chatToken = Date.now() + "-" + Math.random().toString(36).slice(2);
      const chatStorageKey = `mirwaf_site_ai_chat_${siteId}`;
      const chat = { messages: [], loading: false, error: "", draft: "" };
      try {
        const saved = JSON.parse(localStorage.getItem(chatStorageKey) || "[]");
        if (Array.isArray(saved)) {
          chat.messages = saved
            .filter((m) => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string")
            .map((m) => ({ role: m.role, content: m.content }))
            .slice(-40);
        }
      } catch (e) {
        // localStorage dapat dinonaktifkan; chat tetap berjalan tanpa riwayat.
      }

      const persistChat = () => {
        try {
          localStorage.setItem(chatStorageKey, JSON.stringify(chat.messages.slice(-40)));
        } catch (e) {
          // Abaikan kegagalan penyimpanan lokal.
        }
      };

      // Format markdown ringan yang aman: seluruh teks di-escape lebih dulu,
      // baru pola terbatas diubah menjadi tag yang diketahui.
      const formatAIChat = (text) => {
        let out = h(text || "");
        out = out.replace(/^#{1,4}\s+(.+)$/gm, '<strong class="block text-slate-100">$1</strong>');
        out = out.replace(/\*\*([^*\n]+)\*\*/g, '<strong class="text-slate-100">$1</strong>');
        out = out.replace(/`([^`\n]+)`/g, '<code class="rounded bg-slate-800 px-1 py-0.5 font-mono text-[11px] text-brand-200">$1</code>');
        out = out.replace(/^[-*]\s+/gm, "• ");
        return out;
      };

      const aiPresets = [
        {
          label: t("GET requests blocked"),
          prompt: t("Why are GET requests being blocked? Use the recent logs to identify the exact rule responsible, explain why it matched, and recommend the safest fix (for example disabling that rule for this site or temporarily using monitor mode)."),
        },
        {
          label: t("Find false positives"),
          prompt: t("Check the recent logs and WAF rules for likely false positives. List each suspicious rule with evidence and what I should do."),
        },
        {
          label: t("Review WAF rules"),
          prompt: t("Review the WAF mode and active rules for this site. Is anything too strict or risky? Recommend concrete changes."),
        },
        {
          label: t("Security recommendations"),
          prompt: t("Review this site's configuration and recommend the highest-impact security improvements. Tell me which settings to change on this page and why."),
        },
        {
          label: t("SSL / HTTPS setup"),
          prompt: t("Help me configure SSL/HTTPS for this site: which certificate should I use, and should I enable Force HTTPS? Mention any risks from the current certificate and SSL settings."),
        },
        {
          label: t("CSP & security headers"),
          prompt: t("Help me choose security headers and write a Content-Security-Policy for this site. Explain which settings are safe to enable and what could break the site."),
        },
      ];

      const chatMessagesHtml = () => {
        if (!chat.messages.length && !chat.loading && !chat.error) {
          return `<div class="py-6 text-center text-xs text-slate-500">${h(t("No messages yet. Pick a preset question or ask your own."))}</div>`;
        }
        let html = chat.messages.map((m) => {
          if (m.role === "user") {
            return `<div class="flex justify-end">
              <div class="max-w-[92%] rounded-lg border border-brand-500/30 bg-brand-500/10 px-3 py-2 text-sm text-slate-100">
                <div class="mb-1 text-[10px] font-semibold uppercase tracking-widest text-brand-200">${h(t("You"))}</div>
                <div class="whitespace-pre-wrap break-words">${h(m.content)}</div>
              </div>
            </div>`;
          }
          return `<div class="flex justify-start">
            <div class="max-w-[92%] rounded-lg border border-slate-700 bg-slate-800/60 px-3 py-2 text-sm text-slate-200">
              <div class="mb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-400">${h(t("AI"))}</div>
              <div class="whitespace-pre-wrap break-words">${formatAIChat(m.content)}</div>
            </div>
          </div>`;
        }).join("");
        if (chat.loading) {
          html += `<div class="flex justify-start">
            <div class="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800/60 px-3 py-2 text-sm text-slate-400">
              <span class="spinner"></span>${h(t("Thinking..."))}
            </div>
          </div>`;
        }
        if (chat.error) {
          html += `<div class="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">${h(chat.error)}</div>`;
        }
        return html;
      };

      // Balasan async dari render lama tidak boleh menyentuh DOM situs/halaman
      // lain yang kebetulan memakai ID elemen yang sama.
      const currentChatCard = () => {
        const card = root.querySelector("#cfg-ai-card");
        return card && card.dataset.chatToken === chatToken ? card : null;
      };

      const renderChatArea = () => {
        const card = currentChatCard();
        if (!card) return;
        const box = card.querySelector("#cfg-ai-messages");
        if (box) {
          box.innerHTML = chatMessagesHtml();
          box.scrollTop = box.scrollHeight;
        }
        const send = card.querySelector("#cfg-ai-send");
        if (send) send.disabled = chat.loading;
        const clear = card.querySelector("#cfg-ai-clear");
        if (clear) clear.disabled = chat.loading || chat.messages.length === 0;
        card.querySelectorAll("[data-ai-preset]").forEach((btn) => {
          btn.disabled = chat.loading;
        });
      };

      const sendChat = async (raw) => {
        const message = String(raw || "").trim();
        if (!message || chat.loading) return;
        if (message.length > 4000) {
          toast(t("Message is too long (max 4000 characters)"), "warn");
          return;
        }
        // Riwayat yang dikirim tidak menyertakan pesan terbaru; backend
        // menambahkannya. Peran error tidak ikut dikirim.
        const history = chat.messages
          .filter((m) => m.role === "user" || m.role === "assistant")
          .slice(-20)
          .map((m) => ({ role: m.role, content: m.content }));

        chat.messages.push({ role: "user", content: message });
        chat.error = "";
        chat.loading = true;
        chat.draft = "";
        const cardBefore = currentChatCard();
        const input = cardBefore ? cardBefore.querySelector("#cfg-ai-input") : null;
        if (input) input.value = "";
        persistChat();
        renderChatArea();

        try {
          const res = await Api.post(`/api/sites/${siteId}/ai/chat`, {
            message,
            history,
            lang: (window.I18n && I18n.lang()) || "en",
          });
          const reply = String((res && res.reply) || "").trim();
          if (!reply) throw new Error(t("The AI returned an empty response."));
          chat.messages.push({ role: "assistant", content: reply });
        } catch (err) {
          chat.error = (err && err.message) || String(err);
        } finally {
          chat.loading = false;
          persistChat();
          renderChatArea();
          const cardAfter = currentChatCard();
          const inputEl = cardAfter ? cardAfter.querySelector("#cfg-ai-input") : null;
          if (inputEl) inputEl.focus();
        }
      };

      const bindChat = () => {
        const card = currentChatCard();
        if (!card) return;
        const form = card.querySelector("#cfg-ai-form");
        const input = card.querySelector("#cfg-ai-input");
        form.onsubmit = (e) => {
          e.preventDefault();
          sendChat(input.value);
        };
        input.addEventListener("keydown", (e) => {
          if (e.key === "Enter" && !e.shiftKey) {
            e.preventDefault();
            sendChat(input.value);
          }
        });
        input.addEventListener("input", () => { chat.draft = input.value; });
        card.querySelectorAll("[data-ai-preset]").forEach((btn) => {
          btn.onclick = () => {
            const preset = aiPresets[Number(btn.dataset.aiPreset)];
            if (preset) sendChat(preset.prompt);
          };
        });
        card.querySelector("#cfg-ai-clear").onclick = async () => {
          if (chat.loading || !chat.messages.length) return;
          if (!(await confirm(t("Clear AI chat history for this site?")))) return;
          chat.messages = [];
          chat.error = "";
          persistChat();
          renderChatArea();
        };
        renderChatArea();
      };

      const upRow = (up) => {
        up = up || { url: "", weight: 1 };
        return `<div class="cfg-up-row flex items-center gap-2">
          <input class="input cfg-up-url" placeholder="http://127.0.0.1:3000" value="${h(up.url)}" />
          <input class="input !w-20 cfg-up-weight" type="number" min="1" value="${up.weight || 1}" title="${h(t("Load balancing weight"))}" />
          <button type="button" class="btn-ghost btn-xs cfg-up-remove" title="${h(t("Remove backend"))}">✕</button>
        </div>`;
      };

      // Payload PUT situs: hanya field non-Cloudflare. Konfigurasi CF tetap
      // dipertahankan backend dan dikelola dari menu Cloudflare.
      const payloadFrom = (site, patch) => Object.assign({
        name: site.name,
        domain: site.domain,
        upstreams: site.upstreams || [],
        ssl_enabled: !!site.ssl_enabled,
        ssl_cert_id: site.ssl_cert_id || null,
        force_https: !!site.force_https,
        waf_mode: site.waf_mode || "block",
      }, patch || {});

      const updateSite = async (patch) => {
        const updated = await Api.put(`/api/sites/${siteId}`, payloadFrom(state.site, patch));
        state.site = updated;
        return updated;
      };

      const draw = () => {
        const site = state.site;
        const currentCert = state.certs.find((c) => Number(c.id) === Number(site.ssl_cert_id));
        const certOpts = [`<option value="">${h(t("— No certificate —"))}</option>`]
          .concat(state.certs.map((c) => `<option value="${c.id}" ${currentCert && Number(currentCert.id) === Number(c.id) ? "selected" : ""}>${h(c.name)} (${h(c.domains)})</option>`))
          .join("");
        const accOpts = state.accounts.map((a) => `<option value="${a.id}">${h(a.name)} — ${h(a.email)}</option>`).join("");
        const activeRules = state.rules.filter((r) => r.site_enabled).length;

        let certDays = "";
        if (currentCert) {
          const days = currentCert.days_left;
          certDays = days < 0 ? `<span class="badge-red">${h(t("expired"))}</span>`
            : days < 30 ? `<span class="badge-amber">${h(t("{days} days", { days }))}</span>`
            : `<span class="badge-green">${h(t("{days} days", { days }))}</span>`;
        }

        const ruleRows = state.rules.map((r) => {
          const globallyOn = !!r.enabled;
          const siteOn = !!r.site_enabled;
          const actionCls = r.action === "block" || r.action === "challenge" ? "badge-red" : r.action === "log" ? "badge-amber" : "badge-green";
          return `<tr>
            <td><div class="font-medium text-white">${h(r.name)}</div>
                <div class="font-mono text-[11px] text-slate-400">${h(r.rule_id)}</div></td>
            <td class="text-xs text-slate-400">${h(r.category || "-")}</td>
            <td><span class="badge ${actionCls}">${h(r.action)}</span></td>
            <td class="text-xs">${h(r.severity || "-")}</td>
            <td>${globallyOn ? `<span class="badge-slate">${h(t("active"))}</span>` : `<span class="badge-red">${h(t("Globally disabled"))}</span>`}</td>
            <td>
              <button type="button" role="switch" aria-checked="${siteOn ? "true" : "false"}" data-rule-toggle="${r.id}"
                aria-label="${h(t("Toggle rule for this site"))}"
                class="relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition ${siteOn ? "bg-emerald-500" : "bg-slate-700"} ${globallyOn ? "" : "cursor-not-allowed opacity-40"}"
                ${globallyOn ? "" : "disabled"}>
                <span class="inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition ${siteOn ? "translate-x-4" : "translate-x-1"}"></span>
              </button>
            </td>
          </tr>`;
        }).join("") || `<tr><td colspan="6" class="py-6 text-center text-slate-500">${h(t("No rules."))}</td></tr>`;

        const logRows = state.logs.map((l) => {
          const cls = l.action === "allow" ? "badge-green" : l.action === "log" ? "badge-amber" : "badge-red";
          return `<tr>
            <td class="whitespace-nowrap text-xs text-slate-400">${h(fmtTime(l.created_at))}</td>
            <td class="font-mono text-xs">${h(l.ip)}</td>
            <td class="font-mono text-[11px] text-slate-400">${h(l.method)}</td>
            <td class="max-w-[260px] truncate font-mono text-xs" title="${h(l.path)}">${h(l.path)}</td>
            <td><span class="badge ${cls}">${h(l.action)}</span></td>
            <td class="text-xs text-slate-400">${h(l.status || "-")}</td>
            <td class="text-xs text-slate-400">${h(l.rule_id || "-")}</td>
          </tr>`;
        }).join("") || `<tr><td colspan="7" class="py-6 text-center text-slate-500">${h(t("No logs yet."))}</td></tr>`;

        root.innerHTML = `
          <div class="space-y-6">
            <div class="flex flex-wrap items-start justify-between gap-3">
              <div>
                <a href="#/sites" class="text-xs text-slate-400 hover:text-slate-200">← ${h(t("Sites & Proxy"))}</a>
                <h2 class="mt-1 text-xl font-bold text-white">${h(site.name)}</h2>
                <div class="font-mono text-xs text-slate-400">${h(site.domain)}</div>
                <div class="mt-2 flex flex-wrap gap-2">
                  <span class="badge ${site.ssl_enabled ? "badge-green" : "badge-slate"}">SSL ${site.ssl_enabled ? h(t("active")) : h(t("inactive"))}</span>
                  <span class="badge ${site.waf_mode === "monitor" ? "badge-amber" : "badge-red"}">WAF ${h(site.waf_mode || "block")}</span>
                  <span class="badge ${site.force_https ? "badge-blue" : "badge-slate"}">Force HTTPS ${site.force_https ? h(t("active")) : h(t("inactive"))}</span>
                  <span class="badge ${state.security.maintenance_mode ? "badge-red" : "badge-slate"}">${h(t("Maintenance Mode"))} ${state.security.maintenance_mode ? h(t("active")) : h(t("inactive"))}</span>
                </div>
              </div>
              <a href="#/logs?site_id=${siteId}" class="btn-secondary btn-xs">${h(t("View Request Logs"))}</a>
            </div>

            <div class="grid grid-cols-1 gap-6 xl:grid-cols-2">
              <div class="card">
                <div class="card-header"><span class="card-title">${h(t("Proxy Configuration"))}</span></div>
                <div class="card-body">
                  <form id="cfg-proxy-form" class="space-y-4">
                    <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
                      <div><label class="label">${h(t("Site Name"))}</label><input id="cfg-name" class="input" value="${h(site.name)}" required /></div>
                      <div><label class="label">${h(t("Domain"))}</label><input id="cfg-domain" class="input" value="${h(site.domain)}" required /></div>
                    </div>
                    <div>
                      <div class="mb-2 flex items-center justify-between">
                        <label class="label !mb-0">${h(t("Backend Upstreams (one or more)"))}</label>
                        <button type="button" id="cfg-add-up" class="btn-secondary btn-xs">${h(t("+ Backend"))}</button>
                      </div>
                      <div id="cfg-up-list" class="space-y-2">${(site.upstreams && site.upstreams.length ? site.upstreams : [{ url: "", weight: 1 }]).map(upRow).join("")}</div>
                      <p class="mt-1 text-[11px] text-slate-500">${h(t("Requests are distributed round-robin according to each backend's weight."))}</p>
                    </div>
                    <button type="submit" class="btn-primary btn-xs">${h(t("Save Proxy Configuration"))}</button>
                  </form>
                </div>
              </div>

              <div class="card">
                <div class="card-header"><span class="card-title">${h(t("SSL & Certificate"))}</span></div>
                <div class="card-body space-y-4">
                  ${currentCert ? `<div class="rounded-lg border border-slate-800 bg-slate-950/40 p-3">
                    <div class="flex items-center justify-between gap-2">
                      <div class="font-medium text-white">${h(currentCert.name)}</div>${certDays}
                    </div>
                    <div class="mt-1 text-xs text-slate-400">${h(t("Issuer"))}: ${h(currentCert.issuer || "custom")} · ${h(t("Expires"))}: ${h(currentCert.not_after ? fmtDate(currentCert.not_after) : "-")}</div>
                    <div class="mt-1 font-mono text-[11px] text-slate-500">${h(currentCert.domains)}</div>
                  </div>` : `<p class="text-xs text-slate-500">${h(t("No certificate selected."))}</p>`}
                  <form id="cfg-ssl-form" class="space-y-3">
                    <div class="flex flex-wrap gap-6">
                      <label class="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" id="cfg-ssl" ${site.ssl_enabled ? "checked" : ""} /> ${h(t("Enable SSL"))}</label>
                      <label class="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" id="cfg-force" ${site.force_https ? "checked" : ""} /> ${h(t("Redirect HTTP → HTTPS"))}</label>
                    </div>
                    <div><label class="label">${h(t("TLS Certificate"))}</label><select id="cfg-cert" class="select">${certOpts}</select></div>
                    <button type="submit" class="btn-primary btn-xs">${h(t("Save SSL Configuration"))}</button>
                  </form>
                  <div class="border-t border-slate-800 pt-4">
                    <h4 class="mb-2 text-sm font-semibold text-white">${h(t("Upload Custom Certificate"))}</h4>
                    <form id="cfg-pem-form" class="space-y-3">
                      <div><label class="label">${h(t("Name"))}</label><input id="cfg-pem-name" class="input" placeholder="${h(t("e.g. app-example"))}" /></div>
                      <div><label class="label">${h(t("Certificate PEM"))}</label><textarea id="cfg-pem-cert" class="textarea font-mono" rows="4" placeholder="-----BEGIN CERTIFICATE-----"></textarea></div>
                      <div><label class="label">${h(t("Private Key PEM"))}</label><textarea id="cfg-pem-key" class="textarea font-mono" rows="4" placeholder="-----BEGIN PRIVATE KEY-----"></textarea></div>
                      <button type="submit" class="btn-secondary btn-xs">${h(t("Upload & Use"))}</button>
                    </form>
                  </div>
                  <div class="border-t border-slate-800 pt-4">
                    <h4 class="mb-2 text-sm font-semibold text-white">${h(t("Issue Let's Encrypt"))}</h4>
                    <form id="cfg-acme-form" class="space-y-3">
                      ${state.accounts.length
                        ? `<div><label class="label">${h(t("ACME Account"))}</label><select id="cfg-acme-account" class="select">${accOpts}</select></div>`
                        : `<p class="text-xs text-slate-400">${h(t("No ACME accounts yet."))} <a href="#/letsencrypt" class="text-brand-300 underline">${h(t("Open Let's Encrypt"))}</a></p>`}
                      <label class="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" id="cfg-acme-auto" checked /> ${h(t("Auto-renew (30 days before expiry)"))}</label>
                      <p class="text-[11px] text-slate-500">${h(t("Certificate domains: {domains}", { domains: site.domain }))}</p>
                      <button type="submit" class="btn-secondary btn-xs" ${state.accounts.length ? "" : "disabled"}>${h(t("Issue Let's Encrypt"))}</button>
                    </form>
                  </div>
                </div>
              </div>

              <div class="card xl:col-span-2">
                <div class="card-header flex-wrap">
                  <span class="card-title">${h(t("WAF & Rules"))}</span>
                  <span id="cfg-rules-count" class="badge-slate">${h(t("{active} of {total} active for this site", { active: activeRules, total: state.rules.length }))}</span>
                </div>
                <div class="card-body space-y-4">
                  <form id="cfg-mode-form" class="flex flex-wrap items-end gap-3">
                    <div>
                      <label class="label">${h(t("WAF Mode"))}</label>
                      <select id="cfg-mode" class="select !w-auto">
                        <option value="block" ${site.waf_mode === "monitor" ? "" : "selected"}>${h(t("block (reject attacks)"))}</option>
                        <option value="monitor" ${site.waf_mode === "monitor" ? "selected" : ""}>${h(t("monitor (log only)"))}</option>
                      </select>
                    </div>
                    <button type="submit" class="btn-primary btn-xs">${h(t("Save WAF Mode"))}</button>
                  </form>
                  <p class="text-xs text-slate-500">${h(t("Monitor mode logs attacks without blocking. Per-site rule switches are applied on top of global rules."))}</p>
                  <p class="text-xs text-slate-500">${h(t("Only rules enabled globally can be active for this site."))}</p>
                  <div class="max-h-[520px] overflow-y-auto rounded-lg border border-slate-800">
                    <table class="table">
                      <thead><tr><th>${h(t("Rule ID / Name"))}</th><th>${h(t("Category"))}</th><th>${h(t("Action"))}</th><th>${h(t("Severity"))}</th><th>${h(t("Global"))}</th><th>${h(t("Status"))}</th></tr></thead>
                      <tbody>${ruleRows}</tbody>
                    </table>
                  </div>
                </div>
              </div>

              <div class="card xl:col-span-2">
                <div class="card-header flex-wrap">
                  <span class="card-title">${h(t("Logs for This Domain"))}</span>
                  <a href="#/logs?site_id=${siteId}" class="btn-secondary btn-xs">${h(t("View all logs"))}</a>
                </div>
                <div class="overflow-x-auto">
                  <table class="table">
                    <thead><tr><th>${h(t("Time"))}</th><th>IP</th><th>${h(t("Method"))}</th><th>Path</th><th>${h(t("Action"))}</th><th>Status</th><th>Rule ID</th></tr></thead>
                    <tbody>${logRows}</tbody>
                  </table>
                </div>
              </div>

              <div class="card xl:col-span-2">
                <div class="card-header"><span class="card-title">${h(t("Security"))}</span></div>
                <div class="card-body">
                  <form id="cfg-sec-form" class="grid grid-cols-1 gap-4 lg:grid-cols-2">
                    <label class="flex items-start gap-2 rounded-lg border border-slate-800 bg-slate-950/40 p-3 text-sm">
                      <input type="checkbox" id="sec-headers" class="mt-0.5" ${state.security.security_headers ? "checked" : ""} />
                      <span><span class="block font-medium text-slate-200">${h(t("Security Headers"))}</span>
                      <span class="mt-1 block text-xs text-slate-500">${h(t("Security headers add X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy to every response."))}</span></span>
                    </label>
                    <label class="flex items-start gap-2 rounded-lg border border-slate-800 bg-slate-950/40 p-3 text-sm">
                      <input type="checkbox" id="sec-hsts" class="mt-0.5" ${state.security.hsts ? "checked" : ""} />
                      <span><span class="block font-medium text-slate-200">${h(t("Send HSTS header"))}</span>
                      <span class="mt-1 block text-xs text-slate-500">${h(t("HSTS adds Strict-Transport-Security; it only takes effect over HTTPS."))}</span></span>
                    </label>
                    <label class="flex items-start gap-2 rounded-lg border border-slate-800 bg-slate-950/40 p-3 text-sm lg:col-span-2">
                      <input type="checkbox" id="sec-maint" class="mt-0.5" ${state.security.maintenance_mode ? "checked" : ""} />
                      <span><span class="block font-medium text-slate-200">${h(t("Enable maintenance mode"))}</span>
                      <span class="mt-1 block text-xs text-slate-500">${h(t("Maintenance mode returns 503 for all visitors of this site."))}</span></span>
                    </label>
                    <div class="lg:col-span-2">
                      <label class="label">${h(t("Content-Security-Policy (optional)"))}</label>
                      <textarea id="sec-csp" class="textarea font-mono" rows="2" placeholder="default-src 'self'">${h(state.security.csp || "")}</textarea>
                      <p class="mt-1 text-[11px] text-slate-500">${h(t("CSP value sent as the Content-Security-Policy header; leave blank to disable."))}</p>
                    </div>
                    <div>
                      <label class="label">${h(t("Max request body size (bytes, optional)"))}</label>
                      <input id="sec-max-body" type="number" min="0" step="1" class="input" value="${h(state.security.max_body_bytes || "")}" placeholder="1048576" />
                      <p class="mt-1 text-[11px] text-slate-500">${h(t("Requests with a larger body are rejected with 413. Leave 0 or blank for no per-site limit."))}</p>
                    </div>
                    <div>
                      <label class="label">${h(t("Allowed HTTP methods (optional)"))}</label>
                      <input id="sec-methods" class="input font-mono" value="${h(state.security.allowed_methods || "")}" placeholder="GET,POST,PUT,DELETE" />
                      <p class="mt-1 text-[11px] text-slate-500">${h(t("Comma-separated list. Leave blank to allow all methods."))}</p>
                    </div>
                    <div>
                      <label class="label">${h(t("Rate limit per minute (optional)"))}</label>
                      <input id="sec-rate" type="number" min="0" step="1" class="input" value="${h(state.security.rate_limit_per_minute || "")}" placeholder="120" />
                      <p class="mt-1 text-[11px] text-slate-500">${h(t("Per-site request limit per minute per IP. Leave 0 or blank for the global limit."))}</p>
                    </div>
                    <div>
                      <label class="label">${h(t("Upstream timeout (seconds, optional)"))}</label>
                      <input id="sec-timeout" type="number" min="0" step="1" class="input" value="${h(state.security.upstream_timeout_seconds || "")}" placeholder="30" />
                    </div>
                    <div>
                      <label class="label">${h(t("Blocked IPs (optional)"))}</label>
                      <input id="sec-blocked-ips" class="input font-mono" value="${h(state.security.blocked_ips || "")}" placeholder="203.0.113.0/24, 198.51.100.7" />
                      <p class="mt-1 text-[11px] text-slate-500">${h(t("Comma-separated IPs or CIDR ranges blocked only for this site."))}</p>
                    </div>
                    <div>
                      <label class="label">${h(t("Allowed IPs (optional)"))}</label>
                      <input id="sec-allowed-ips" class="input font-mono" value="${h(state.security.allowed_ips || "")}" placeholder="10.0.0.0/8" />
                      <p class="mt-1 text-[11px] text-slate-500">${h(t("Comma-separated IPs or CIDR ranges allowed through the WAF for this site."))}</p>
                    </div>
                    <div class="lg:col-span-2">
                      <label class="label">${h(t("Custom 403 page (HTML, optional)"))}</label>
                      <textarea id="sec-page403" class="textarea font-mono" rows="2">${h(state.security.error_page_403 || "")}</textarea>
                    </div>
                    <div class="lg:col-span-2">
                      <label class="label">${h(t("Custom 429 page (HTML, optional)"))}</label>
                      <textarea id="sec-page429" class="textarea font-mono" rows="2">${h(state.security.error_page_429 || "")}</textarea>
                    </div>
                    <div class="lg:col-span-2">
                      <label class="label">${h(t("Custom 503 page (HTML, optional)"))}</label>
                      <textarea id="sec-page503" class="textarea font-mono" rows="2">${h(state.security.error_page_503 || "")}</textarea>
                    </div>
                    <div class="lg:col-span-2"><button type="submit" class="btn-primary btn-xs">${h(t("Save Security Settings"))}</button></div>
                  </form>
                </div>
              </div>
            </div>

            <div id="cfg-ai-card" class="card" data-chat-token="${h(chatToken)}">
              <div class="card-header flex-wrap">
                <span class="card-title">${h(t("AI Assistant"))}</span>
                <button type="button" id="cfg-ai-clear" class="btn-ghost btn-xs" ${chat.messages.length ? "" : "disabled"}>${h(t("Clear"))}</button>
              </div>
              <div class="card-body space-y-3">
                <p class="text-xs text-slate-400">${h(t("Ask about this site's configuration, WAF rules, security, SSL, or recent logs. I can help diagnose false blocks, such as a legitimate GET request being blocked."))}</p>
                <div class="flex flex-wrap gap-2">
                  ${aiPresets.map((p, i) => `<button type="button" class="btn-secondary btn-xs" data-ai-preset="${i}">${h(p.label)}</button>`).join("")}
                </div>
                <div id="cfg-ai-messages" class="max-h-[420px] space-y-3 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950/40 p-3" aria-live="polite">${chatMessagesHtml()}</div>
                <form id="cfg-ai-form" class="flex items-end gap-2">
                  <textarea id="cfg-ai-input" class="textarea min-h-[44px] flex-1" rows="2" maxlength="4000" aria-label="${h(t("Message"))}" placeholder="${h(t("Ask about this site's configuration..."))}">${h(chat.draft)}</textarea>
                  <button id="cfg-ai-send" type="submit" class="btn-primary btn-xs" ${chat.loading ? "disabled" : ""}>${h(t("Send"))}</button>
                </form>
                <p class="text-[11px] text-slate-500">${h(t("AI responses are suggestions only. The assistant cannot change settings; apply changes with the controls on this page. Your message, this site's configuration, and recent logs are sent to the configured AI provider. Requires an enabled provider in"))} <a href="#/ai" class="text-brand-300 underline">${h(t("AI Monitoring"))}</a>.</p>
              </div>
            </div>
          </div>`;

        // --- Proxy form ---
        const bindUpRemove = () => {
          root.querySelectorAll(".cfg-up-remove").forEach((b) => {
            b.onclick = () => {
              if (root.querySelectorAll(".cfg-up-row").length <= 1) {
                toast(t("At least one backend is required"), "warn");
                return;
              }
              b.closest(".cfg-up-row").remove();
            };
          });
        };
        bindUpRemove();
        root.querySelector("#cfg-add-up").onclick = () => {
          root.querySelector("#cfg-up-list").insertAdjacentHTML("beforeend", upRow());
          bindUpRemove();
        };
        root.querySelector("#cfg-proxy-form").onsubmit = async (e) => {
          e.preventDefault();
          const upstreams = [...root.querySelectorAll(".cfg-up-row")].map((row) => ({
            url: row.querySelector(".cfg-up-url").value.trim(),
            weight: Number(row.querySelector(".cfg-up-weight").value) || 1,
          })).filter((u) => u.url);
          if (upstreams.length === 0) { toast(t("At least one backend is required"), "warn"); return; }
          try {
            await updateSite({
              name: root.querySelector("#cfg-name").value.trim(),
              domain: root.querySelector("#cfg-domain").value.trim(),
              upstreams,
            });
            toast(t("Site configuration saved"), "success");
            await load();
          } catch (err) { toast(I18n.serverMessage(err.message), "error"); }
        };

        // --- SSL form ---
        root.querySelector("#cfg-ssl-form").onsubmit = async (e) => {
          e.preventDefault();
          const sslOn = root.querySelector("#cfg-ssl").checked;
          const certVal = root.querySelector("#cfg-cert").value;
          if (sslOn && !certVal) { toast(t("Select a certificate first."), "warn"); return; }
          try {
            await updateSite({
              ssl_enabled: sslOn,
              force_https: root.querySelector("#cfg-force").checked,
              ssl_cert_id: certVal ? Number(certVal) : null,
            });
            toast(t("SSL configuration saved"), "success");
            await load();
          } catch (err) { toast(I18n.serverMessage(err.message), "error"); }
        };

        // --- Custom PEM upload ---
        root.querySelector("#cfg-pem-form").onsubmit = async (e) => {
          e.preventDefault();
          const certPem = root.querySelector("#cfg-pem-cert").value.trim();
          const keyPem = root.querySelector("#cfg-pem-key").value.trim();
          if (!certPem || !keyPem) { toast(t("Certificate PEM and key are required"), "warn"); return; }
          const btn = e.target.querySelector("button[type=submit]");
          btn.disabled = true;
          try {
            const cert = await Api.post("/api/certificates", {
              name: root.querySelector("#cfg-pem-name").value.trim() || site.domain,
              domains: [site.domain],
              cert_pem: certPem,
              key_pem: keyPem,
              auto_renew: false,
            });
            await updateSite({ ssl_enabled: true, ssl_cert_id: cert.id });
            toast(t("Certificate uploaded and applied"), "success");
            await load();
          } catch (err) {
            toast(I18n.serverMessage(err.message), "error");
            btn.disabled = false;
          }
        };

        // --- Let's Encrypt issue ---
        root.querySelector("#cfg-acme-form").onsubmit = async (e) => {
          e.preventDefault();
          const accEl = root.querySelector("#cfg-acme-account");
          if (!accEl || !accEl.value) return;
          const btn = e.target.querySelector("button[type=submit]");
          btn.disabled = true;
          btn.textContent = t("Issuing... (may take a few seconds)");
          try {
            const cert = await Api.post("/api/acme/issue", {
              account_id: Number(accEl.value),
              domains: [site.domain],
              name: site.domain,
              auto_renew: root.querySelector("#cfg-acme-auto").checked,
            });
            await updateSite({ ssl_enabled: true, ssl_cert_id: cert.id });
            toast(t("Let's Encrypt certificate issued and applied"), "success");
            await load();
          } catch (err) {
            toast(I18n.serverMessage(err.message), "error");
            btn.disabled = false;
            btn.textContent = t("Issue Let's Encrypt");
          }
        };

        // --- WAF mode ---
        root.querySelector("#cfg-mode-form").onsubmit = async (e) => {
          e.preventDefault();
          try {
            await updateSite({ waf_mode: root.querySelector("#cfg-mode").value });
            toast(t("WAF mode saved"), "success");
            await load();
          } catch (err) { toast(I18n.serverMessage(err.message), "error"); }
        };

        // --- Per-site rule toggles ---
        root.querySelectorAll("[data-rule-toggle]").forEach((btn) => {
          btn.onclick = async () => {
            const on = btn.getAttribute("aria-checked") === "true";
            btn.disabled = true;
            try {
              await Api.put(`/api/sites/${siteId}/rules/${btn.dataset.ruleToggle}`, { enabled: !on });
              const rule = state.rules.find((r) => String(r.id) === btn.dataset.ruleToggle);
              const nowOn = !on;
              if (rule) { rule.site_enabled = nowOn; rule.disabled_by_site = !nowOn; }
              btn.setAttribute("aria-checked", nowOn ? "true" : "false");
              btn.className = "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition " + (nowOn ? "bg-emerald-500" : "bg-slate-700");
              const knob = btn.querySelector("span");
              if (knob) knob.className = "inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition " + (nowOn ? "translate-x-4" : "translate-x-1");
              const active = state.rules.filter((r) => r.site_enabled).length;
              const countEl = root.querySelector("#cfg-rules-count");
              if (countEl) countEl.textContent = t("{active} of {total} active for this site", { active, total: state.rules.length });
              toast(nowOn ? t("Rule enabled for this site") : t("Rule disabled for this site"), "success");
              btn.disabled = false;
            } catch (err) {
              toast(I18n.serverMessage(err.message), "error");
              btn.disabled = false;
            }
          };
        });

        // --- Security settings ---
        root.querySelector("#cfg-sec-form").onsubmit = async (e) => {
          e.preventDefault();
          const btn = e.target.querySelector("button[type=submit]");
          btn.disabled = true;
          const payload = {
            security_headers: root.querySelector("#sec-headers").checked,
            hsts: root.querySelector("#sec-hsts").checked,
            maintenance_mode: root.querySelector("#sec-maint").checked,
            csp: root.querySelector("#sec-csp").value.trim(),
            max_body_bytes: Number(root.querySelector("#sec-max-body").value) || 0,
            allowed_methods: root.querySelector("#sec-methods").value.trim(),
            rate_limit_per_minute: Number(root.querySelector("#sec-rate").value) || 0,
            upstream_timeout_seconds: Number(root.querySelector("#sec-timeout").value) || 0,
            blocked_ips: root.querySelector("#sec-blocked-ips").value.trim(),
            allowed_ips: root.querySelector("#sec-allowed-ips").value.trim(),
            error_page_403: root.querySelector("#sec-page403").value,
            error_page_429: root.querySelector("#sec-page429").value,
            error_page_503: root.querySelector("#sec-page503").value,
          };
          try {
            const res = await Api.put(`/api/sites/${siteId}/security`, payload);
            state.security = res.security || payload;
            toast(t("Security settings saved"), "success");
            await load();
          } catch (err) {
            toast(I18n.serverMessage(err.message), "error");
            btn.disabled = false;
          }
        };
        bindChat();
      };

      const load = async () => {
        const [site, certData, acmeData, ruleData, secData, logData] = await Promise.all([
          Api.get(`/api/sites/${siteId}`),
          Api.get("/api/certificates"),
          Api.get("/api/acme/accounts"),
          Api.get(`/api/sites/${siteId}/rules`),
          Api.get(`/api/sites/${siteId}/security`),
          Api.get(`/api/logs?site_id=${siteId}&limit=20`),
        ]);
        state.site = site;
        state.certs = certData.certificates || [];
        state.accounts = acmeData.accounts || [];
        state.rules = ruleData.rules || [];
        state.security = secData.security || {};
        state.logs = logData.logs || [];
        draw();
      };

      await load();
    },
  });
})();
