(() => {
  let services = [];
  let activeService = null;

  const $ = (id) => document.getElementById(id);

  function showBanner(msg, isError = false) {
    const el = $("statusBanner");
    el.textContent = msg;
    el.classList.toggle("error", isError);
    el.classList.remove("hidden");
    setTimeout(() => el.classList.add("hidden"), 6000);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      credentials: "include",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function showPanel(panelId) {
    ["servicePanel", "tokensPanel", "auditPanel"].forEach((id) => {
      $(id).classList.toggle("hidden", id !== panelId);
    });
  }

  function openModal(title, fieldsHtml, onSubmit) {
    $("modalTitle").textContent = title;
    $("modalBody").innerHTML = fieldsHtml;
    const dialog = $("modalDialog");
    const form = $("modalForm");
    form.onsubmit = async (e) => {
      e.preventDefault();
      try {
        await onSubmit(new FormData(form));
        dialog.close();
      } catch (err) {
        showBanner(err.message, true);
      }
    };
    $("modalCancel").onclick = () => dialog.close();
    dialog.showModal();
  }

  async function loadServices() {
    const data = await api("/api/services");
    services = data.services || [];
    const list = $("serviceList");
    list.innerHTML = "";
    services.forEach((svc) => {
      const li = document.createElement("li");
      li.className = "service-item" + (activeService === svc.name ? " active" : "");
      li.innerHTML = `<span>${escapeHtml(svc.name)}</span><span class="muted">${svc.key_count}</span>`;
      li.onclick = () => selectService(svc.name);
      list.appendChild(li);
    });
    if (!activeService && services.length > 0) {
      await selectService(services[0].name);
    }
  }

  async function selectService(name) {
    activeService = name;
    document.querySelectorAll(".service-item").forEach((el) => {
      el.classList.toggle("active", el.firstChild.textContent === name);
    });
    showPanel("servicePanel");
    const svc = services.find((s) => s.name === name);
    $("svcTitle").textContent = name;
    const pgInfo = svc && svc.pg_role ? `PostgreSQL role: ${svc.pg_role}${svc.pg_database ? ` (db: ${svc.pg_database})` : ""}` : "No PostgreSQL role bound";
    $("svcMeta").textContent = `${svc?.description || ""} · ${pgInfo}`;
    $("rotatePgBtn").style.display = svc && svc.pg_role ? "inline-block" : "none";

    const data = await api(`/api/services/${encodeURIComponent(name)}/keys`);
    const body = $("keysBody");
    body.innerHTML = "";
    (data.keys || []).forEach((k) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><code>${escapeHtml(k.key)}</code></td>
        <td>v${k.version}</td>
        <td class="muted">${escapeHtml(k.updated_at.slice(0, 19).replace("T", " "))}</td>
        <td class="muted">${escapeHtml(k.updated_by)}</td>
        <td class="actions">
          <button class="btn small" data-act="reveal">Reveal</button>
          <button class="btn small" data-act="gen">Generate</button>
          <button class="btn small danger" data-act="del">Delete</button>
        </td>`;
      tr.querySelector('[data-act="reveal"]').onclick = async () => {
        try {
          const rev = await api(`/api/services/${encodeURIComponent(name)}/keys/${encodeURIComponent(k.key)}/reveal`, { method: "POST" });
          openModal(`Reveal ${k.key} (v${rev.version})`, `<div class="field"><textarea readonly rows="4">${escapeHtml(rev.value)}</textarea></div>`, async () => {});
        } catch (err) {
          showBanner(err.message, true);
        }
      };
      tr.querySelector('[data-act="gen"]').onclick = async () => {
        try {
          await api(`/api/services/${encodeURIComponent(name)}/keys/${encodeURIComponent(k.key)}/generate`, { method: "POST", body: JSON.stringify({ length: 36, charset: "alphanumeric" }) });
          showBanner(`Generated new value for ${k.key}`);
          await selectService(name);
        } catch (err) {
          showBanner(err.message, true);
        }
      };
      tr.querySelector('[data-act="del"]').onclick = async () => {
        if (!confirm(`Delete secret ${name}/${k.key}?`)) return;
        try {
          await api(`/api/services/${encodeURIComponent(name)}/keys/${encodeURIComponent(k.key)}`, { method: "DELETE" });
          showBanner(`Deleted ${k.key}`);
          await loadServices();
          await selectService(name);
        } catch (err) {
          showBanner(err.message, true);
        }
      };
      body.appendChild(tr);
    });
  }

  async function loadTokens() {
    showPanel("tokensPanel");
    const data = await api("/api/tokens");
    const body = $("tokensBody");
    body.innerHTML = "";
    (data.tokens || []).forEach((t) => {
      const tr = document.createElement("tr");
      const status = t.revoked_at ? "Revoked" : "Active";
      tr.innerHTML = `
        <td>${escapeHtml(t.name)}</td>
        <td><code>${escapeHtml(t.role)}</code></td>
        <td><code>${escapeHtml(t.scope_services)}</code></td>
        <td class="muted">${t.last_used_at ? escapeHtml(t.last_used_at.slice(0, 19).replace("T", " ")) : "never"}</td>
        <td>${status}</td>
        <td>${t.revoked_at ? "" : '<button class="btn small danger">Revoke</button>'}</td>`;
      const btn = tr.querySelector("button");
      if (btn) {
        btn.onclick = async () => {
          await api(`/api/tokens/${encodeURIComponent(t.id)}`, { method: "DELETE" });
          showBanner(`Revoked token ${t.name}`);
          await loadTokens();
        };
      }
      body.appendChild(tr);
    });
  }

  async function loadAudit() {
    showPanel("auditPanel");
    const data = await api("/api/audit?limit=100");
    const body = $("auditBody");
    body.innerHTML = "";
    (data.audit || []).forEach((a) => {
      const tr = document.createElement("tr");
      const target = [a.service, a.key].filter(Boolean).join("/");
      tr.innerHTML = `
        <td class="muted">${escapeHtml(a.ts.slice(0, 19).replace("T", " "))}</td>
        <td>${escapeHtml(a.actor)}</td>
        <td><code>${escapeHtml(a.actor_role)}</code></td>
        <td>${escapeHtml(a.action)}</td>
        <td><code>${escapeHtml(target)}</code></td>
        <td class="muted">${escapeHtml(a.detail)}</td>`;
      body.appendChild(tr);
    });
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  async function boot() {
    const me = await api("/api/me");
    if (!me.authenticated) {
      $("loginView").classList.remove("hidden");
      return;
    }
    $("appView").classList.remove("hidden");
    $("userBar").innerHTML = `<span class="muted">${escapeHtml(me.email)}</span> <button class="btn small" id="logoutBtn">Logout</button>`;
    $("logoutBtn").onclick = async () => {
      await api("/auth/logout", { method: "POST" });
      location.reload();
    };

    $("newServiceBtn").onclick = () => openModal(
      "New Service",
      `<div class="field"><label>Service Name</label><input name="name" required placeholder="passi-rust" /></div>
       <div class="field"><label>Description</label><input name="description" /></div>
       <div class="field"><label>PostgreSQL Role (optional)</label><input name="pg_role" placeholder="passi_api" /></div>
       <div class="field"><label>PostgreSQL Database (optional)</label><input name="pg_database" placeholder="Passi" /></div>`,
      async (fd) => {
        await api("/api/services", {
          method: "POST",
          body: JSON.stringify({
            name: fd.get("name"),
            description: fd.get("description") || "",
            pg_role: fd.get("pg_role") || null,
            pg_database: fd.get("pg_database") || null,
          }),
        });
        showBanner(`Created service ${fd.get("name")}`);
        await loadServices();
        await selectService(fd.get("name"));
      }
    );

    $("addSecretBtn").onclick = () => openModal(
      `Add / Update Secret (${activeService})`,
      `<div class="field"><label>Key (UPPER_SNAKE_CASE)</label><input name="key" required placeholder="PASSI_OAUTH_GOOGLE_CLIENT_SECRET" /></div>
       <div class="field"><label>Value (leave empty to auto-generate 36-char secret)</label><textarea name="value" rows="3"></textarea></div>`,
      async (fd) => {
        const key = String(fd.get("key") || "").trim();
        const val = String(fd.get("value") || "");
        if (!val) {
          await api(`/api/services/${encodeURIComponent(activeService)}/keys/${encodeURIComponent(key)}/generate`, { method: "POST", body: JSON.stringify({ length: 36, charset: "alphanumeric" }) });
          showBanner(`Generated secret ${key}`);
        } else {
          await api(`/api/services/${encodeURIComponent(activeService)}/keys/${encodeURIComponent(key)}`, { method: "POST", body: JSON.stringify({ value: val }) });
          showBanner(`Saved secret ${key}`);
        }
        await loadServices();
        await selectService(activeService);
      }
    );

    $("rotatePgBtn").onclick = async () => {
      if (!confirm(`Rotate PostgreSQL password for ${activeService}?`)) return;
      try {
        const res = await api(`/api/services/${encodeURIComponent(activeService)}/rotate-pg-password`, { method: "POST" });
        showBanner(`Rotated PG role ${res.rotated.pg_role} (v${res.rotated.version})`);
        await selectService(activeService);
      } catch (err) {
        showBanner(err.message, true);
      }
    };

    $("createTokenBtn").onclick = () => openModal(
      "Create Token",
      `<div class="field"><label>Name</label><input name="name" required placeholder="antigravity-agent" /></div>
       <div class="field"><label>Role</label><select name="role"><option value="agent_write">agent_write (AI Agent MCP, write-only)</option><option value="service_read">service_read (Single service tmpfs delivery)</option><option value="admin">admin (Full access)</option></select></div>
       <div class="field"><label>Scope (* or service name)</label><input name="scope_services" required value="*" /></div>`,
      async (fd) => {
        const res = await api("/api/tokens", {
          method: "POST",
          body: JSON.stringify({
            name: fd.get("name"),
            role: fd.get("role"),
            scope_services: fd.get("scope_services"),
          }),
        });
        const box = $("newTokenBox");
        box.textContent = `Token created (shown ONCE):\n${res.plaintext_token}\n\nMCP endpoint: ${location.origin}/mcp\nAuthorization: Bearer ${res.plaintext_token}`;
        box.classList.remove("hidden");
        await loadTokens();
      }
    );

    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.onclick = () => {
        if (btn.dataset.tab === "tokens") loadTokens();
        if (btn.dataset.tab === "audit") loadAudit();
      };
    });
    $("refreshAuditBtn").onclick = () => loadAudit();

    await loadServices();
  }

  boot().catch((err) => showBanner(err.message, true));
})();
