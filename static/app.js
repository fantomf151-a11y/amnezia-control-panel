(() => {
  const LOG_STORAGE_KEY = "acp_event_log_v1";
  const MAX_LOGS = 200;

  const state = {
    servers: [],
    profiles: [],
    routing_profiles: [],
    backups: [],
    auto_backup: {
      enabled: false,
      interval_hours: 24,
      mode: "keys",
      keep_last: 5,
      on_client_change: true,
      last_run_at: "",
      last_status: "",
      last_message: "",
    },
    presets: {},
    clients: [],
    clientsMeta: { total: 0, online_count: 0, total_rx_bytes: 0, total_tx_bytes: 0, updatedAt: "" },
    liveDirectIp: "",
    liveExits: [], // [{ rp_id, rp_name, profile_name, mode, port, ip, ok, changed }]
    liveCheckedAt: "",
  };
  let selectedServerId = "";
  let editingRpId = "";
  let builderDomains = [];
  let lastCreatedClient = null;
  let clientShareFmt = "vpn";
  let lastPatchQrSvgs = [];
  let deployServerId = null;
  let backupServerId = null;
  let activeEventSource = null;
  let activeTab = "ip";
  let clientsTimer = null;
  let ipTimer = null;

  let eventLog = loadEventLog();
  let drawerFilter = "all";
  let drawerOpen = false;
  let taskSeq = 0;
  const activeTasks = new Map();
  let activityTimerId = null;

  const $ = (id) => document.getElementById(id);

  // --- Utilities ---
  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function normalizeDomain(raw) {
    let item = String(raw || "").trim().toLowerCase();
    if (!item) return "";
    item = item.replace(/^https?:\/\//, "").split("/", 1)[0].split(":", 1)[0].trim().replace(/^\.+/, "");
    return item;
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} Б`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} КБ`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} МБ`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} ГБ`;
  }

  function formatAgo(sec) {
    if (sec === null || sec === undefined) return "никогда";
    const s = Math.max(0, Number(sec));
    if (s < 15) return "только что";
    if (s < 60) return `${Math.floor(s)} сек назад`;
    if (s < 3600) return `${Math.floor(s / 60)} мин назад`;
    if (s < 86400) return `${Math.floor(s / 3600)} ч назад`;
    return `${Math.floor(s / 86400)} д назад`;
  }

  function nowTimeStr() {
    return new Date().toTimeString().slice(0, 8);
  }

  function downloadText(filename, text) {
    const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  // --- Event Log & Drawer ---
  function loadEventLog() {
    try {
      const raw = localStorage.getItem(LOG_STORAGE_KEY);
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed.slice(-MAX_LOGS) : [];
    } catch { return []; }
  }
  function saveEventLog() {
    try { localStorage.setItem(LOG_STORAGE_KEY, JSON.stringify(eventLog.slice(-MAX_LOGS))); } catch { /* ignore */ }
  }
  function logEvent(level, message, detail = "") {
    eventLog.push({
      id: Date.now() + Math.random(),
      time: nowTimeStr(),
      level: ["error", "ok", "info"].includes(level) ? level : "info",
      message: String(message || ""),
      detail: detail ? String(detail) : "",
    });
    if (eventLog.length > MAX_LOGS) eventLog = eventLog.slice(-MAX_LOGS);
    saveEventLog();
    renderDrawer();
  }
  function setDrawerOpen(open) {
    drawerOpen = Boolean(open);
    $("log-drawer").classList.toggle("open", drawerOpen);
    $("btn-drawer-toggle").textContent = drawerOpen ? "▼ Свернуть журнал" : "▲ Журнал и уведомления";
    if (drawerOpen) $("log-drawer-body").scrollTop = $("log-drawer-body").scrollHeight;
  }
  function renderDrawer() {
    const total = eventLog.length;
    const errCount = eventLog.filter((e) => e.level === "error").length;
    $("drawer-count-all").textContent = `Всего: ${total}`;
    const errBadge = $("drawer-count-err");
    errBadge.textContent = `Ошибок: ${errCount}`;
    errBadge.style.display = errCount > 0 ? "inline-block" : "none";

    const preview = $("drawer-preview");
    if (total > 0) {
      const last = eventLog[total - 1];
      preview.innerHTML = `<span class="dot dot-${last.level}"></span><span title="${escapeHtml(last.message)}">[${escapeHtml(last.time)}] ${escapeHtml(last.message)}</span>`;
    } else {
      preview.innerHTML = `<span class="dot dot-info"></span><span class="muted">Событий пока нет</span>`;
    }

    const filtered = drawerFilter === "all" ? eventLog : eventLog.filter((e) => e.level === drawerFilter);
    const body = $("log-drawer-body");
    if (!filtered.length) {
      body.innerHTML = `<div class="muted" style="padding:12px;">Записей в этом фильтре нет.</div>`;
      return;
    }
    const tagLabels = { error: "ОШИБКА", ok: "OK", info: "ПРОЦЕСС" };
    body.innerHTML = filtered.map((e) => `
      <div class="log-entry ${e.level}">
        <span class="log-time">[${escapeHtml(e.time)}]</span>
        <span class="log-tag ${e.level}">${tagLabels[e.level] || "ИНФО"}</span>
        <div class="log-msg">
          ${escapeHtml(e.message)}
          ${e.detail ? `<div class="log-detail">${escapeHtml(e.detail)}</div>` : ""}
        </div>
      </div>
    `).join("");
    body.scrollTop = body.scrollHeight;
  }

  function toast(msg, kind = "ok", logIt = true, detail = "") {
    const el = $("toast");
    el.textContent = msg;
    el.className = `toast show ${kind}`;
    clearTimeout(el._t);
    el._t = setTimeout(() => { el.className = "toast"; }, kind === "error" ? 5500 : 3500);
    if (logIt) logEvent(kind === "error" ? "error" : (kind === "info" ? "info" : "ok"), msg, detail);
  }
  $("toast").addEventListener("click", () => setDrawerOpen(true));

  // --- Universal Progress Tracker ---
  function updateActivityBar() {
    const bar = $("activity-bar");
    if (!activeTasks.size) {
      bar.classList.remove("active");
      if (activityTimerId) { clearInterval(activityTimerId); activityTimerId = null; }
      return;
    }
    bar.classList.add("active");
    const tasks = Array.from(activeTasks.values());
    const elapsedSec = Math.max(0, Math.floor((Date.now() - Math.min(...tasks.map((t) => t.startedAt))) / 1000));
    $("activity-text").textContent = tasks.map((t) => t.label).join(" • ");
    $("activity-timer").textContent = `${Math.floor(elapsedSec / 60)}:${String(elapsedSec % 60).padStart(2, "0")}`;
    if (!activityTimerId) activityTimerId = setInterval(updateActivityBar, 500);
  }

  async function runTask(label, fn, buttonEl = null, opts = {}) {
    const id = ++taskSeq;
    const origHtml = buttonEl ? buttonEl.innerHTML : null;
    const origDisabled = buttonEl ? buttonEl.disabled : false;
    activeTasks.set(id, { label, startedAt: Date.now() });
    updateActivityBar();
    if (buttonEl) {
      buttonEl.disabled = true;
      buttonEl.innerHTML = `<span class="spinner"></span>${escapeHtml(opts.busyText || label)}`;
    }
    if (!opts.silentStart) logEvent("info", `Начато: ${label}`);
    try {
      const result = await fn();
      if (opts.successMessage) {
        const msg = typeof opts.successMessage === "function" ? opts.successMessage(result) : opts.successMessage;
        if (opts.silentSuccess) logEvent("ok", msg);
        else toast(msg, "ok", true);
      }
      return result;
    } catch (err) {
      const msg = err?.message || String(err);
      if (opts.silentError) logEvent("error", `${label}: ${msg}`);
      else toast(`${label}: ${msg}`, "error", true);
      throw err;
    } finally {
      activeTasks.delete(id);
      updateActivityBar();
      if (buttonEl) {
        buttonEl.disabled = origDisabled;
        buttonEl.innerHTML = origHtml;
      }
    }
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.ok === false) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function currentServer() {
    return state.servers.find((s) => s.id === selectedServerId) || state.servers[0] || null;
  }
  function activeRpIds(srv) {
    if (!srv) return [];
    if (Array.isArray(srv.active_routing_profile_ids) && srv.active_routing_profile_ids.length) {
      return srv.active_routing_profile_ids;
    }
    return srv.active_routing_profile_id ? [srv.active_routing_profile_id] : [];
  }
  function routingProfilesForServer(srv) {
    if (!srv) return [];
    return state.routing_profiles.filter((rp) => !rp.server_id || rp.server_id === srv.id);
  }
  function upstreamName(profileId) {
    const p = state.profiles.find((x) => x.id === profileId);
    return p ? p.name : "не выбран VPN";
  }
  function modeLabel(mode) {
    if (mode === "selective") return "Только сайты";
    if (mode === "all") return "Весь трафик";
    return "Прямой выход";
  }

  async function loadState(syncBuilder = false) {
    const data = await api("/api/state");
    state.servers = data.servers || [];
    state.profiles = data.profiles || [];
    state.routing_profiles = data.routing_profiles || [];
    state.backups = data.backups || [];
    state.auto_backup = data.auto_backup || state.auto_backup;
    state.presets = data.presets || {};

    if (!state.servers.some((s) => s.id === selectedServerId)) {
      selectedServerId = state.servers[0]?.id || "";
    }
    if (syncBuilder) syncFromServer();
    renderAll();
  }

  function syncFromServer() {
    const srv = currentServer();
    if (!srv) {
      $("top-direct-ip").textContent = "—";
      $("top-exit-ip").textContent = "—";
      $("top-agent").textContent = "—";
      $("top-clients").textContent = "—";
      return;
    }
    $("top-direct-ip").textContent = srv.last_ip || srv.host || "—";
    if (!state.liveDirectIp) state.liveDirectIp = srv.last_ip || srv.host || "";
    if (!$("patch-domain").value.trim() && srv.domain) $("patch-domain").value = srv.domain;
    if (!editingRpId) builderDomains = [];
  }

  function renderAll() {
    renderGlobalServerSelect();
    renderIpVerifyStrip();
    renderRoutingProfilesGrid();
    renderUpstreamSelect();
    renderDomainPresets();
    renderDomainChips();
    updateScopeVisibility();
    renderClients();
    renderAutoBackup();
    renderBackups();
    renderIpChangePanel();
    renderServers();
  }

  function renderGlobalServerSelect() {
    const sel = $("global-server");
    if (!state.servers.length) {
      sel.innerHTML = `<option value="">Нет серверов</option>`;
      return;
    }
    sel.innerHTML = state.servers.map((s) =>
      `<option value="${s.id}">${escapeHtml(s.name)} (${escapeHtml(s.host)})</option>`
    ).join("");
    sel.value = selectedServerId;
  }

  // --- Dynamic Live IP Verification Strip ---
  function renderIpVerifyStrip() {
    const srv = currentServer();
    const direct = state.liveDirectIp || srv?.last_ip || srv?.host || "—";
    $("verify-direct-ip").textContent = direct;
    $("ip-verify-time").textContent = state.liveCheckedAt ? `проверено в ${state.liveCheckedAt}` : "не проверялось";

    const listBox = $("verify-exits-list");
    const exits = state.liveExits || [];
    if (!srv || (srv.routing_mode || "direct") === "direct" || !exits.length) {
      listBox.innerHTML = `<div class="ip-verify-item"><div class="ip-v-label">Активный выход</div><div class="ip-v-val muted" style="font-size:13px;">Прямой выход (прокси выключены)</div></div>`;
      return;
    }
    listBox.innerHTML = exits.map((ex) => {
      const cls = ex.changed ? "changed" : "unchanged";
      const statusTxt = ex.ok
        ? (ex.changed ? "✓ IP изменён" : "⚠ Совпадает с IP сервера")
        : "✗ Нет ответа от прокси";
      return `
        <div class="ip-verify-item ${cls}">
          <div class="ip-v-label">${escapeHtml(ex.rp_name || ex.profile_name || "Профиль")}</div>
          <div class="ip-v-val mono">${escapeHtml(ex.ip || "—")}</div>
          <div class="ip-v-status ${ex.changed ? "ok" : "bad"}">${statusTxt}</div>
        </div>
      `;
    }).join("");
  }

  function applyStatusResponse(res, srv) {
    $("top-agent").textContent = "работает";
    $("top-agent").className = "stat-val accent";
    const direct = res.direct_ip || srv?.last_ip || "—";
    state.liveDirectIp = res.direct_ip || srv?.last_ip || "";
    state.liveExits = Array.isArray(res.active_exits) ? res.active_exits : [];
    state.liveCheckedAt = nowTimeStr();
    $("top-direct-ip").textContent = direct;
    if (res.mode === "direct") {
      $("top-exit-ip").textContent = direct;
      $("top-exit-ip").className = "stat-val mono";
    } else {
      const uniqueIps = Array.from(new Set(state.liveExits.map((e) => e.ip).filter(Boolean)));
      $("top-exit-ip").textContent = uniqueIps.length ? uniqueIps.join(" / ") : (res.exit_ip || "—");
      $("top-exit-ip").className = uniqueIps.some((ip) => ip !== direct) ? "stat-val mono accent" : "stat-val mono warn";
    }
    if (typeof res.clients_total === "number") {
      $("top-clients").textContent = `${res.clients_online || 0} / ${res.clients_total} онлайн`;
      $("top-clients").className = res.clients_online > 0 ? "stat-val accent" : "stat-val";
    }
    renderIpVerifyStrip();
    renderRoutingProfilesGrid();
  }

  $("btn-verify-ip").addEventListener("click", () => refreshStatus(false, $("btn-verify-ip")));

  // --- Tab 1: Multi-Active Routing Profiles Grid ---
  function renderRoutingProfilesGrid() {
    const box = $("rp-grid");
    const srv = currentServer();
    const srvLabel = srv ? srv.name : "—";
    if ($("ip-verify-srv-name")) $("ip-verify-srv-name").textContent = srvLabel;
    if ($("rp-grid-srv-name")) $("rp-grid-srv-name").textContent = srvLabel;
    if (!editingRpId && $("rp-builder-title")) {
      $("rp-builder-title").textContent = srv ? `Создать профиль для «${srv.name}»` : "Создать или настроить профиль";
    }
    const isDirectActive = !srv || (srv.routing_mode || "direct") === "direct";
    const actIds = isDirectActive ? [] : activeRpIds(srv);
    const hasAnyActive = !isDirectActive;
    const serverRps = routingProfilesForServer(srv);

    const directCard = `
      <div class="rp-card ${isDirectActive ? "active" : ""}">
        <div class="rp-top">
          <div>
            <div class="rp-title">Прямой выход (IP сервера)</div>
            <div class="rp-sub">Без прокси: ${escapeHtml(state.liveDirectIp || srv?.last_ip || srv?.host || "—")}</div>
          </div>
          ${isDirectActive ? `<span class="badge ok" style="margin-top:0;">● АКТИВЕН</span>` : `<span class="badge direct" style="margin-top:0;">Прямой</span>`}
        </div>
        <div class="rp-actions">
          <button class="btn btn-sm ${isDirectActive ? "" : "btn-primary"}" data-activate-direct="1" ${isDirectActive ? "disabled" : ""}>
            ${isDirectActive ? "Включён" : (hasAnyActive ? "Отключить все профили" : "Включить")}
          </button>
        </div>
      </div>
    `;

    const rpCards = serverRps.map((rp) => {
      const isActive = actIds.includes(rp.id);
      const liveMatch = (state.liveExits || []).find((e) => e.rp_id === rp.id);
      const modeBadge = rp.mode === "all" ? "Весь трафик" : `Только сайты (${(rp.domains || []).length})`;
      const modeCls = rp.mode === "all" ? "all" : "selective";
      const liveIpHtml = (isActive && liveMatch && liveMatch.ip)
        ? `<div class="small mono" style="color:${liveMatch.changed ? "#86efac" : "#fca5a5"};">${liveMatch.changed ? "✓" : "⚠"} Выход: ${escapeHtml(liveMatch.ip)}</div>`
        : "";
      return `
        <div class="rp-card ${isActive ? "active" : ""}">
          <div class="rp-top">
            <div>
              <div class="rp-title">${escapeHtml(rp.name)}</div>
              <div class="rp-sub">${escapeHtml(upstreamName(rp.profile_id))}</div>
              ${liveIpHtml}
            </div>
            ${isActive ? `<span class="badge ok" style="margin-top:0;">● АКТИВЕН</span>` : `<span class="badge ${modeCls}" style="margin-top:0;">${modeBadge}</span>`}
          </div>
          <div class="rp-actions">
            ${isActive
              ? `<button class="btn btn-sm btn-danger" data-disable-rp="${rp.id}">Отключить</button>
                 <button class="mini-icon-btn" title="Переприменить" data-activate-rp="${rp.id}">↻</button>`
              : `<button class="btn btn-sm btn-primary" data-activate-rp="${rp.id}">Включить</button>`}
            <button class="mini-icon-btn" title="Редактировать" data-edit-rp="${rp.id}">✎</button>
            <button class="mini-icon-btn" title="Удалить профиль" data-del-rp="${rp.id}">×</button>
          </div>
        </div>
      `;
    }).join("");

    const emptyHint = (srv && !serverRps.length)
      ? `<div class="rp-card"><div class="rp-top"><div><div class="rp-title muted">Нет своих профилей</div><div class="rp-sub">Для сервера «${escapeHtml(srv.name)}» профилей пока нет — создай первый в конструкторе ниже.</div></div></div></div>`
      : "";
    box.innerHTML = directCard + rpCards + emptyHint;

    box.querySelector("[data-activate-direct]")?.addEventListener("click", async (e) => {
      const s = currentServer();
      if (!s) return toast("Сначала добавь сервер", "error");
      try {
        await runTask("Переключение на прямой выход", async () => {
          const res = await api(`/api/servers/${s.id}/routing`, {
            method: "POST",
            body: JSON.stringify({ mode: "direct", profile_id: "", routing_profile_id: "", domains: [] }),
          });
          await loadState(false);
          applyStatusResponse({ ...res, mode: "direct", active_exits: [] }, currentServer());
        }, e.currentTarget, { busyText: "Выключаю...", successMessage: "Все прокси отключены — прямой выход!" });
      } catch { /* logged */ }
    });

    box.querySelectorAll("[data-activate-rp]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const s = currentServer();
        if (!s) return toast("Сначала добавь сервер", "error");
        const rpId = btn.dataset.activateRp;
        const rp = state.routing_profiles.find((x) => x.id === rpId);
        try {
          await runTask(`Включение «${rp?.name || "профиль"}»`, async () => {
            const resp = await api(`/api/servers/${s.id}/routing-profiles/${rpId}/activate`, { method: "POST", body: "{}" });
            await loadState(false);
            if (resp.result && resp.result.direct_ip) {
              applyStatusResponse(resp.result, currentServer());
            } else {
              await refreshStatus(true);
            }
            return resp;
          }, btn, {
            busyText: "Включаю...",
            successMessage: (resp) => {
              const ex = (resp.result?.active_exits || []).find((x) => x.rp_id === rpId);
              return ex?.ip
                ? `Профиль «${rp?.name}» включён! IP: ${ex.ip}`
                : `Профиль «${rp?.name}» включён!`;
            },
          });
        } catch { /* logged */ }
      });
    });

    box.querySelectorAll("[data-disable-rp]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const s = currentServer();
        if (!s) return toast("Сначала добавь сервер", "error");
        const rpId = btn.dataset.disableRp;
        const rp = state.routing_profiles.find((x) => x.id === rpId);
        try {
          await runTask(`Отключение «${rp?.name || "профиль"}»`, async () => {
            const resp = await api(`/api/servers/${s.id}/routing-profiles/${rpId}/deactivate`, { method: "POST", body: "{}" });
            await loadState(false);
            if (resp.result && resp.result.direct_ip) {
              applyStatusResponse(resp.result, currentServer());
            } else {
              await refreshStatus(true);
            }
          }, btn, { busyText: "Отключаю...", successMessage: `Профиль «${rp?.name || "профиль"}» отключён` });
        } catch { /* logged */ }
      });
    });

    box.querySelectorAll("[data-edit-rp]").forEach((btn) => {
      btn.addEventListener("click", () => loadRpIntoBuilder(btn.dataset.editRp));
    });

    box.querySelectorAll("[data-del-rp]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const rpId = btn.dataset.delRp;
        const rp = state.routing_profiles.find((x) => x.id === rpId);
        if (!confirm(`Удалить профиль «${rp?.name || ""}»?`)) return;
        try {
          await runTask("Удаление профиля", async () => {
            await api(`/api/routing-profiles/${rpId}`, { method: "DELETE" });
            if (editingRpId === rpId) resetBuilder();
            await loadState(false);
          }, null, { successMessage: "Профиль удалён" });
        } catch { /* logged */ }
      });
    });
  }

  function loadRpIntoBuilder(rpId) {
    const rp = state.routing_profiles.find((x) => x.id === rpId);
    if (!rp) return;
    editingRpId = rp.id;
    $("rp-builder-badge").textContent = "Редактирование";
    $("rp-builder-title").textContent = `Профиль: ${rp.name}`;
    $("btn-rp-reset").style.display = "inline-block";
    $("rp-name").value = rp.name || "";
    if (rp.profile_id && state.profiles.some((p) => p.id === rp.profile_id)) {
      $("rp-upstream").value = rp.profile_id;
    }
    const radio = document.querySelector(`input[name="routing-scope"][value="${rp.mode || "selective"}"]`);
    if (radio) radio.checked = true;
    builderDomains = [...(rp.domains || [])];
    renderDomainPresets();
    renderDomainChips();
    updateScopeVisibility();
    $("rp-builder-card").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function resetBuilder() {
    const srv = currentServer();
    editingRpId = "";
    $("rp-builder-badge").textContent = "Конструктор";
    $("rp-builder-title").textContent = srv ? `Создать профиль для «${srv.name}»` : "Создать или настроить профиль";
    $("btn-rp-reset").style.display = "none";
    $("rp-name").value = "";
    const radio = document.querySelector(`input[name="routing-scope"][value="selective"]`);
    if (radio) radio.checked = true;
    builderDomains = [];
    renderDomainPresets();
    renderDomainChips();
    updateScopeVisibility();
  }
  $("btn-new-rp").addEventListener("click", () => {
    resetBuilder();
    $("rp-name").focus();
    $("rp-builder-card").scrollIntoView({ behavior: "smooth", block: "start" });
  });
  $("btn-rp-reset").addEventListener("click", resetBuilder);

  function renderUpstreamSelect() {
    const sel = $("rp-upstream");
    const prev = sel.value;
    if (!state.profiles.length) {
      sel.innerHTML = `<option value="">Нет VPN — создай WARP ниже</option>`;
      return;
    }
    sel.innerHTML = state.profiles.map((p) =>
      `<option value="${p.id}">[${escapeHtml(p.type.toUpperCase())}] ${escapeHtml(p.name)}</option>`
    ).join("");
    if (prev && state.profiles.some((p) => p.id === prev)) sel.value = prev;
  }

  $("btn-del-upstream").addEventListener("click", async () => {
    const id = $("rp-upstream").value;
    if (!id) return;
    const p = state.profiles.find((x) => x.id === id);
    if (!confirm(`Удалить VPN «${p?.name || ""}»?`)) return;
    try {
      await runTask("Удаление VPN", async () => {
        await api(`/api/profiles/${id}`, { method: "DELETE" });
        await loadState(false);
      }, null, { successMessage: "VPN удалён" });
    } catch { /* logged */ }
  });

  function updateScopeVisibility() {
    const scope = document.querySelector('input[name="routing-scope"]:checked')?.value || "selective";
    $("domains-section").style.opacity = scope === "selective" ? "1" : "0.4";
    $("domains-section").style.pointerEvents = scope === "selective" ? "auto" : "none";
  }
  document.querySelectorAll('input[name="routing-scope"]').forEach((r) => {
    r.addEventListener("change", updateScopeVisibility);
  });

  function renderDomainPresets() {
    const bar = $("domain-presets");
    bar.innerHTML = Object.entries(state.presets).map(([name, list]) => {
      const allActive = list.length > 0 && list.every((d) => builderDomains.includes(d));
      return `<button type="button" class="chip ${allActive ? "active" : ""}" data-preset="${escapeHtml(name)}">${allActive ? "✓ " : "+ "}${escapeHtml(name)}</button>`;
    }).join("");
    bar.querySelectorAll(".chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const list = state.presets[btn.dataset.preset] || [];
        const allActive = list.every((d) => builderDomains.includes(d));
        builderDomains = allActive
          ? builderDomains.filter((d) => !list.includes(d))
          : Array.from(new Set([...builderDomains, ...list]));
        renderDomainPresets();
        renderDomainChips();
      });
    });
  }

  function renderDomainChips() {
    $("domains-count").textContent = String(builderDomains.length);
    const box = $("domain-chips");
    if (!builderDomains.length) {
      box.innerHTML = `<span class="muted small">Нажми готовый сервис выше или введи свой домен.</span>`;
      return;
    }
    box.innerHTML = builderDomains.map((d) =>
      `<span class="domain-chip">${escapeHtml(d)}<button type="button" data-rm-dom="${escapeHtml(d)}" title="Убрать">×</button></span>`
    ).join("");
    box.querySelectorAll("[data-rm-dom]").forEach((btn) => {
      btn.addEventListener("click", () => {
        builderDomains = builderDomains.filter((x) => x !== btn.dataset.rmDom);
        renderDomainPresets();
        renderDomainChips();
      });
    });
  }

  function addCustomDomains() {
    const items = $("domain-add-input").value.split(/[\s,;]+/).map(normalizeDomain).filter(Boolean);
    if (!items.length) return;
    builderDomains = Array.from(new Set([...builderDomains, ...items]));
    $("domain-add-input").value = "";
    renderDomainPresets();
    renderDomainChips();
  }
  $("btn-domain-add").addEventListener("click", addCustomDomains);
  $("domain-add-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); addCustomDomains(); }
  });
  $("btn-domains-clear").addEventListener("click", () => {
    builderDomains = [];
    renderDomainPresets();
    renderDomainChips();
  });

  async function saveRoutingProfileFromBuilder() {
    const srv = currentServer();
    if (!srv) throw new Error("Сначала выбери или добавь сервер");
    const mode = document.querySelector('input[name="routing-scope"]:checked')?.value || "selective";
    const profileId = $("rp-upstream").value;
    if (!profileId) throw new Error("Сначала выбери или создай VPN/WARP");
    if (mode === "selective" && !builderDomains.length) {
      throw new Error("Добавь хотя бы один сайт или выбери режим «Весь трафик»");
    }
    const name = $("rp-name").value.trim() || (mode === "all" ? `Весь трафик (${upstreamName(profileId)})` : `Сайты (${builderDomains.length} шт.)`);
    const payload = {
      name,
      mode,
      profile_id: profileId,
      server_id: srv.id,
      domains: mode === "selective" ? builderDomains : [],
    };
    if (editingRpId) {
      return (await api(`/api/routing-profiles/${editingRpId}`, { method: "PUT", body: JSON.stringify(payload) })).routing_profile;
    }
    return (await api("/api/routing-profiles", { method: "POST", body: JSON.stringify(payload) })).routing_profile;
  }

  $("btn-rp-save").addEventListener("click", async () => {
    try {
      await runTask("Сохранение профиля", async () => {
        const rp = await saveRoutingProfileFromBuilder();
        resetBuilder();
        await loadState(false);
        return rp;
      }, $("btn-rp-save"), { busyText: "Сохранение...", successMessage: (rp) => `Профиль «${rp.name}» сохранён!` });
    } catch { /* logged */ }
  });

  $("btn-rp-save-apply").addEventListener("click", async () => {
    const s = currentServer();
    if (!s) return toast("Сначала добавь сервер во вкладке «Серверы»", "error");
    try {
      await runTask("Сохранение и включение профиля", async () => {
        const rp = await saveRoutingProfileFromBuilder();
        const resp = await api(`/api/servers/${s.id}/routing-profiles/${rp.id}/activate`, { method: "POST", body: "{}" });
        resetBuilder();
        await loadState(false);
        if (resp.result && resp.result.direct_ip) applyStatusResponse(resp.result, currentServer());
        else await refreshStatus(true);
        return rp;
      }, $("btn-rp-save-apply"), { busyText: "Применяю...", successMessage: (rp) => `Профиль «${rp.name}» сохранён и включён!` });
    } catch { /* logged */ }
  });

  $("btn-apply-routing").addEventListener("click", async () => {
    const s = currentServer();
    if (!s) return toast("Сначала добавь сервер во вкладке «Серверы»", "error");
    const mode = document.querySelector('input[name="routing-scope"]:checked')?.value || "selective";
    const profileId = $("rp-upstream").value;
    try {
      await runTask(`Применение (${modeLabel(mode)})`, async () => {
        const resp = await api(`/api/servers/${s.id}/routing`, {
          method: "POST",
          body: JSON.stringify({
            mode,
            profile_id: profileId,
            routing_profile_id: "",
            domains: mode === "selective" ? builderDomains : [],
          }),
        });
        await loadState(false);
        applyStatusResponse(resp, currentServer());
      }, $("btn-apply-routing"), { busyText: "Применяю...", successMessage: `Применено: ${modeLabel(mode)}` });
    } catch { /* logged */ }
  });

  // --- Upstream VPN Import & WARP ---
  $("btn-toggle-import").addEventListener("click", () => {
    const box = $("import-box");
    box.style.display = box.style.display === "none" ? "block" : "none";
  });
  $("btn-cancel-import").addEventListener("click", () => { $("import-box").style.display = "none"; });
  $("prof-type").addEventListener("change", () => {
    $("ovpn-creds").style.display = $("prof-type").value === "openvpn" ? "grid" : "none";
  });
  $("prof-file").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    $("prof-raw").value = await file.text();
    if (!$("prof-name").value.trim()) $("prof-name").value = file.name.replace(/\.(conf|ovpn|txt)$/i, "");
    if (file.name.toLowerCase().endsWith(".ovpn")) {
      $("prof-type").value = "openvpn";
      $("ovpn-creds").style.display = "grid";
    }
  });
  $("btn-gen-warp").addEventListener("click", async () => {
    try {
      await runTask("Создание бесплатного Cloudflare WARP", async () => {
        const res = await api("/api/profiles/warp", {
          method: "POST",
          body: JSON.stringify({ name: `Cloudflare WARP #${state.profiles.length + 1}` }),
        });
        await loadState(false);
        $("rp-upstream").value = res.profile.id;
        return res;
      }, $("btn-gen-warp"), { busyText: "Создание...", successMessage: (res) => `Создан «${res.profile.name}»!` });
    } catch { /* logged */ }
  });
  $("btn-import-profile").addEventListener("click", async () => {
    try {
      await runTask("Импорт VPN-профиля", async () => {
        const res = await api("/api/profiles/import", {
          method: "POST",
          body: JSON.stringify({
            name: $("prof-name").value.trim(),
            type: $("prof-type").value,
            raw_config: $("prof-raw").value,
            ovpn_user: $("prof-ovpn-user").value.trim(),
            ovpn_pass: $("prof-ovpn-pass").value,
          }),
        });
        $("prof-name").value = "";
        $("prof-raw").value = "";
        $("prof-file").value = "";
        $("import-box").style.display = "none";
        await loadState(false);
        $("rp-upstream").value = res.profile.id;
        return res;
      }, $("btn-import-profile"), { busyText: "Сохранение...", successMessage: (res) => `VPN «${res.profile.name}» добавлен!` });
    } catch { /* logged */ }
  });

  // --- Connected Clients Monitoring ---
  function renderClients() {
    const meta = state.clientsMeta;
    $("cs-online").textContent = String(meta.online_count || 0);
    $("cs-total").textContent = String(meta.total || 0);
    $("cs-tx").textContent = formatBytes(meta.total_tx_bytes || 0);
    $("cs-rx").textContent = formatBytes(meta.total_rx_bytes || 0);
    $("cs-updated").textContent = meta.updatedAt ? `обновлено в ${meta.updatedAt}` : "не обновлялось";
    if (meta.total > 0 || meta.updatedAt) {
      $("top-clients").textContent = `${meta.online_count} / ${meta.total} онлайн`;
      $("top-clients").className = meta.online_count > 0 ? "stat-val accent" : "stat-val";
    }

    const box = $("clients-list");
    const onlyOnline = $("clients-only-online").checked;
    const list = onlyOnline ? state.clients.filter((c) => c.online) : state.clients;

    if (!state.clients.length) {
      box.innerHTML = `<div class="empty">${meta.updatedAt ? "На сервере нет клиентов." : "Нажми «Обновить» для загрузки списка устройств с сервера."}</div>`;
      return;
    }
    if (!list.length) {
      box.innerHTML = `<div class="empty">Сейчас никто не онлайн (сними галочку «Только онлайн», чтобы увидеть все ${state.clients.length} устройств).</div>`;
      return;
    }

    const rows = list.map((c) => {
      const pubEsc = escapeHtml(c.public_key);
      const nameEsc = escapeHtml(c.name);
      return `
        <tr>
          <td>
            <span class="status-badge ${c.online ? "online" : "offline"}">
              <span class="dot ${c.online ? "dot-online" : "dot-offline"}"></span>
              ${c.online ? "Онлайн" : "Офлайн"}
            </span>
          </td>
          <td>
            <div class="client-name-cell">
              <strong>${nameEsc}</strong>
              <button class="mini-icon-btn" title="Переименовать" data-rename-pub="${pubEsc}" data-rename-name="${nameEsc}">✎</button>
            </div>
          </td>
          <td class="mono">${escapeHtml(c.ip || c.allowed_ips || "—")}</td>
          <td class="mono muted">${escapeHtml(c.endpoint || "—")}</td>
          <td>${escapeHtml(formatAgo(c.handshake_ago_sec))}</td>
          <td class="mono small">↓ ${formatBytes(c.tx_bytes)} / ↑ ${formatBytes(c.rx_bytes)}</td>
          <td>
            <button class="btn btn-sm btn-danger" data-remove-pub="${pubEsc}" data-remove-name="${nameEsc}">Удалить</button>
          </td>
        </tr>
      `;
    }).join("");

    box.innerHTML = `
      <table class="table">
        <thead>
          <tr><th>Статус</th><th>Устройство</th><th>VPN IP</th><th>Подключение</th><th>Активность</th><th>Трафик (↓ отдано / ↑ принято)</th><th></th></tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    `;

    box.querySelectorAll("[data-rename-pub]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const srv = currentServer();
        if (!srv) return;
        const oldName = btn.dataset.renameName;
        const newName = prompt("Новое имя устройства:", oldName);
        if (!newName || !newName.trim() || newName.trim() === oldName) return;
        try {
          await runTask(`Переименование ${oldName}`, async () => {
            await api(`/api/servers/${srv.id}/clients/rename`, {
              method: "POST",
              body: JSON.stringify({ public_key: btn.dataset.renamePub, client_name: newName.trim() }),
            });
            await refreshClients(true);
          }, null, { successMessage: `Переименовано: ${oldName} → ${newName.trim()}` });
        } catch { /* logged */ }
      });
    });

    box.querySelectorAll("[data-remove-pub]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const srv = currentServer();
        if (!srv) return;
        const name = btn.dataset.removeName;
        if (!confirm(`Удалить устройство «${name}» с сервера?`)) return;
        try {
          await runTask(`Удаление клиента ${name}`, async () => {
            await api(`/api/servers/${srv.id}/clients/remove`, {
              method: "POST",
              body: JSON.stringify({ public_key: btn.dataset.removePub }),
            });
            await refreshClients(true);
          }, btn, { successMessage: `Клиент «${name}» удалён` });
        } catch { /* logged */ }
      });
    });
  }

  async function refreshClients(silent = false) {
    const srv = currentServer();
    if (!srv) return;
    try {
      await runTask("Загрузка списка клиентов", async () => {
        const res = await api(`/api/servers/${srv.id}/clients`);
        state.clients = res.clients || [];
        state.clientsMeta = {
          total: res.total || 0,
          online_count: res.online_count || 0,
          total_rx_bytes: res.total_rx_bytes || 0,
          total_tx_bytes: res.total_tx_bytes || 0,
          updatedAt: nowTimeStr(),
        };
        renderClients();
        return res;
      }, silent ? null : $("btn-refresh-clients"), {
        busyText: "Загрузка...",
        silentStart: silent,
        silentSuccess: silent,
        silentError: silent,
        successMessage: (res) => `Клиенты обновлены: ${res.online_count} / ${res.total} онлайн`,
      });
    } catch { /* logged */ }
  }

  function updateTimers() {
    if (clientsTimer) { clearInterval(clientsTimer); clientsTimer = null; }
    if (ipTimer) { clearInterval(ipTimer); ipTimer = null; }
    if (activeTab === "phones" && $("clients-auto-refresh").checked) {
      clientsTimer = setInterval(() => refreshClients(true), 10000);
    }
    if (activeTab === "ip" && currentServer()) {
      ipTimer = setInterval(() => {
        if (!activeTasks.size) refreshStatus(true);
      }, 25000);
    }
  }
  $("btn-refresh-clients").addEventListener("click", () => refreshClients(false));
  $("clients-only-online").addEventListener("change", renderClients);
  $("clients-auto-refresh").addEventListener("change", updateTimers);

  // --- Multi-Frame QR Player ---
  function createQrPlayer(svgEl, pagerEl, labelEl, prevBtn, nextBtn, playBtn) {
    let frames = [];
    let idx = 0;
    let playing = true;
    let timer = null;

    function stopTimer() { if (timer) { clearInterval(timer); timer = null; } }
    function startTimer() {
      stopTimer();
      if (playing && frames.length > 1) {
        timer = setInterval(() => { idx = (idx + 1) % frames.length; draw(); }, 1200);
      }
    }
    function draw() {
      if (!frames.length) {
        svgEl.innerHTML = `<span class="muted small">QR не создан</span>`;
        pagerEl.style.display = "none";
        return;
      }
      svgEl.innerHTML = frames[idx] || "";
      if (frames.length > 1) {
        pagerEl.style.display = "flex";
        labelEl.textContent = `${idx + 1} / ${frames.length}`;
        playBtn.textContent = playing ? "Пауза" : "Старт";
      } else {
        pagerEl.style.display = "none";
      }
    }
    prevBtn.addEventListener("click", (e) => { e.stopPropagation(); if (frames.length < 2) return; idx = (idx - 1 + frames.length) % frames.length; draw(); startTimer(); });
    nextBtn.addEventListener("click", (e) => { e.stopPropagation(); if (frames.length < 2) return; idx = (idx + 1) % frames.length; draw(); startTimer(); });
    playBtn.addEventListener("click", (e) => { e.stopPropagation(); playing = !playing; draw(); startTimer(); });
    return {
      setFrames(list) { frames = Array.isArray(list) ? list.filter(Boolean) : []; idx = 0; playing = true; draw(); startTimer(); },
      getFrames() { return frames; },
      clear() { stopTimer(); frames = []; idx = 0; svgEl.innerHTML = ""; pagerEl.style.display = "none"; },
      stop() { stopTimer(); },
    };
  }

  const clientQrPlayer = createQrPlayer($("client-qr-svg"), $("client-qr-pager"), $("client-qr-label"), $("client-qr-prev"), $("client-qr-next"), $("client-qr-play"));
  const patchQrPlayer = createQrPlayer($("patch-qr-svg"), $("patch-qr-pager"), $("patch-qr-label"), $("patch-qr-prev"), $("patch-qr-next"), $("patch-qr-play"));
  const modalQrPlayer = createQrPlayer($("qr-modal-svg"), $("modal-qr-pager"), $("modal-qr-label"), $("modal-qr-prev"), $("modal-qr-next"), $("modal-qr-play"));

  function openQrZoom(title, svgs) {
    const list = Array.isArray(svgs) ? svgs.filter(Boolean) : (svgs ? [svgs] : []);
    if (!list.length) return toast("QR-код не сгенерирован", "error", false);
    $("qr-modal-title").textContent = title;
    modalQrPlayer.setFrames(list);
    openModal("qr-modal");
  }
  function closeQrZoom() { modalQrPlayer.stop(); closeModal("qr-modal"); }
  $("qr-modal-close").addEventListener("click", closeQrZoom);
  $("qr-modal-ok").addEventListener("click", closeQrZoom);

  // --- Hide / Dismiss QR ---
  function hideClientQr() {
    clientQrPlayer.clear();
    lastCreatedClient = null;
    $("client-output").value = "";
    $("client-result").style.display = "none";
  }
  function hidePatchQr() {
    patchQrPlayer.clear();
    lastPatchQrSvgs = [];
    $("patch-output").value = "";
    $("patch-result").style.display = "none";
  }
  $("btn-hide-client-qr").addEventListener("click", hideClientQr);
  $("btn-close-client-qr").addEventListener("click", hideClientQr);
  $("btn-hide-patch-qr").addEventListener("click", hidePatchQr);
  $("btn-close-patch-qr").addEventListener("click", hidePatchQr);

  // --- Create Client ---
  function renderClientShare() {
    if (!lastCreatedClient) return;
    $("client-result").style.display = "grid";
    document.querySelectorAll("#client-fmt-toggle .seg-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.fmt === clientShareFmt);
    });
    const isVpn = clientShareFmt === "vpn";
    $("client-output").value = isVpn ? lastCreatedClient.vpn_uri : lastCreatedClient.conf;
    const frames = isVpn
      ? (lastCreatedClient.qr_vpn_svgs || (lastCreatedClient.qr_vpn_svg ? [lastCreatedClient.qr_vpn_svg] : []))
      : (lastCreatedClient.qr_conf_svgs || (lastCreatedClient.qr_conf_svg ? [lastCreatedClient.qr_conf_svg] : []));
    clientQrPlayer.setFrames(frames);
    $("client-qr-caption").textContent = isVpn
      ? (frames.length > 1 ? `AmneziaVPN (${frames.length} кадра — авто)` : "Сканируй в AmneziaVPN")
      : "Сканируй в AmneziaWG";
    $("client-meta-badge").textContent = `${lastCreatedClient.client_ip} → ${lastCreatedClient.endpoint_host}`;
  }
  document.querySelectorAll("#client-fmt-toggle .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => { clientShareFmt = btn.dataset.fmt; renderClientShare(); });
  });
  $("btn-create-client").addEventListener("click", async () => {
    const srv = currentServer();
    if (!srv) return toast("Сначала добавь сервер", "error");
    const name = $("client-name").value.trim() || "device";
    try {
      await runTask(`Создание ключа «${name}»`, async () => {
        const res = await api(`/api/servers/${srv.id}/clients`, {
          method: "POST",
          body: JSON.stringify({ client_name: name }),
        });
        lastCreatedClient = res;
        clientShareFmt = "vpn";
        renderClientShare();
        await refreshClients(true);
        return res;
      }, $("btn-create-client"), { busyText: "Создание...", successMessage: (res) => `Ключ и QR созданы (${res.client_ip}) → ${res.endpoint_host}` });
    } catch { /* logged */ }
  });
  $("client-qr-box").addEventListener("click", () => {
    if (!lastCreatedClient) return;
    openQrZoom(`${lastCreatedClient.client_name} (${clientShareFmt === "vpn" ? "AmneziaVPN" : "AmneziaWG"})`, clientQrPlayer.getFrames());
  });
  $("btn-zoom-client-qr").addEventListener("click", () => $("client-qr-box").click());
  $("btn-copy-client").addEventListener("click", () => {
    if (!$("client-output").value) return;
    navigator.clipboard.writeText($("client-output").value);
    toast(clientShareFmt === "vpn" ? "Ключ vpn:// скопирован!" : "Конфиг .conf скопирован!", "ok", false);
  });
  $("btn-download-client").addEventListener("click", () => {
    if (!lastCreatedClient) return;
    const safeName = (lastCreatedClient.client_name || "client").replace(/[^a-zA-Z0-9_-]/g, "_");
    if (clientShareFmt === "vpn") downloadText(`${safeName}_vpn_key.txt`, lastCreatedClient.vpn_uri);
    else downloadText(`${safeName}.conf`, lastCreatedClient.conf);
  });

  // --- Patcher ---
  $("patch-file").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    $("patch-input").value = await file.text();
  });
  $("btn-patch-conf").addEventListener("click", async () => {
    try {
      await runTask("Замена IP на домен", async () => {
        const res = await api("/api/tools/patch-conf", {
          method: "POST",
          body: JSON.stringify({
            conf: $("patch-input").value,
            domain: $("patch-domain").value.trim(),
            port: $("patch-port").value.trim() || null,
          }),
        });
        $("patch-result").style.display = "grid";
        $("patch-output").value = res.patched;
        lastPatchQrSvgs = res.qr_svgs || (res.qr_svg ? [res.qr_svg] : []);
        patchQrPlayer.setFrames(lastPatchQrSvgs);
        const labels = { vpn_uri: "Ключ AmneziaVPN (vpn://)", json: "JSON конфиг Amnezia", conf: "Файл AmneziaWG (.conf)" };
        $("patch-format-badge").textContent = labels[res.format] || res.format;
        return labels[res.format] || res.format;
      }, $("btn-patch-conf"), { busyText: "Обработка...", successMessage: (fmt) => `Готово! Формат: ${fmt}` });
    } catch { /* logged */ }
  });
  $("patch-qr-box").addEventListener("click", () => openQrZoom("Обновлённый ключ с доменом", lastPatchQrSvgs));
  $("btn-zoom-patch-qr").addEventListener("click", () => openQrZoom("Обновлённый ключ с доменом", lastPatchQrSvgs));
  $("btn-copy-patched").addEventListener("click", () => {
    if (!$("patch-output").value) return;
    navigator.clipboard.writeText($("patch-output").value);
    toast("Скопировано в буфер обмена", "ok", false);
  });
  $("btn-download-patched").addEventListener("click", () => {
    const txt = $("patch-output").value;
    if (!txt) return;
    const ext = txt.startsWith("{") ? "json" : (txt.startsWith("vpn://") ? "txt" : "conf");
    downloadText(`amnezia-domain.${ext}`, txt);
  });

  // --- Automated Backups UI ---
  function renderAutoBackup() {
    const ab = state.auto_backup || {};
    $("ab-enabled").checked = Boolean(ab.enabled);
    $("ab-interval").value = String(ab.interval_hours || 24);
    $("ab-mode").value = ab.mode === "full" ? "full" : "keys";
    $("ab-keep").value = String(ab.keep_last || 5);
    $("ab-on-client").checked = ab.on_client_change !== false;
    const st = $("ab-status");
    if (ab.last_run_at) {
      const when = ab.last_run_at.replace("T", " ").replace("Z", " UTC");
      st.textContent = `${ab.enabled ? "Включено" : "Выключено"} • последний: ${when}${ab.last_message ? ` (${ab.last_message})` : ""}`;
    } else {
      st.textContent = ab.enabled ? "Включено • ещё не запускалось" : "Выключено";
    }
  }
  $("btn-ab-save").addEventListener("click", async () => {
    try {
      await runTask("Сохранение расписания авто-бэкапов", async () => {
        const res = await api("/api/auto-backup", {
          method: "PUT",
          body: JSON.stringify({
            enabled: $("ab-enabled").checked,
            interval_hours: Number($("ab-interval").value) || 24,
            mode: $("ab-mode").value,
            keep_last: Number($("ab-keep").value) || 5,
            on_client_change: $("ab-on-client").checked,
          }),
        });
        state.auto_backup = res.auto_backup;
        renderAutoBackup();
      }, $("btn-ab-save"), { busyText: "Сохраняю...", successMessage: "Расписание авто-бэкапов сохранено!" });
    } catch { /* logged */ }
  });
  $("btn-ab-run").addEventListener("click", async () => {
    try {
      const res = await api("/api/auto-backup/run", { method: "POST", body: "{}" });
      openLogStream("Авто-бэкап серверов", res.job_id);
    } catch (err) { toast(err.message, "error"); }
  });

  function renderBackups() {
    const box = $("backups-list");
    if (!state.backups.length) {
      box.innerHTML = `<div class="empty">Бэкапов пока нет. Нажми «+ Сделать бэкап» справа сверху.</div>`;
      return;
    }
    const rows = state.backups.map((b) => `
      <tr>
        <td><strong>${escapeHtml(b.server_name)}</strong></td>
        <td><span class="badge ${b.source === "auto" ? "auto" : "manual"}">${b.source === "auto" ? "Авто" : "Ручной"}</span></td>
        <td>${escapeHtml(b.container_name)} (${b.awg_port}/udp)</td>
        <td>${b.has_images ? "Ключи + образ" : "Только ключи"}</td>
        <td>${(b.size_bytes / (1024 * 1024)).toFixed(2)} МБ</td>
        <td>${escapeHtml((b.created_at || "").replace("T", " ").replace("Z", ""))}</td>
        <td><button class="btn btn-sm btn-danger" onclick="window._deleteBackup('${b.id}')">Удалить</button></td>
      </tr>
    `).join("");
    box.innerHTML = `
      <table class="table">
        <thead><tr><th>Сервер</th><th>Тип</th><th>Контейнер</th><th>Состав</th><th>Размер</th><th>Дата</th><th></th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    `;
  }

  // --- Dedicated Server IP Change Panel (Tab 3) ---
  function renderIpChangePanel() {
    const sel = $("ipchg-server");
    const prev = sel.value || selectedServerId;
    if (!state.servers.length) {
      sel.innerHTML = `<option value="">Нет серверов</option>`;
      $("ipchg-current-info").textContent = "";
    } else {
      sel.innerHTML = state.servers.map((s) => `<option value="${s.id}">${escapeHtml(s.name)}</option>`).join("");
      sel.value = state.servers.some((s) => s.id === prev) ? prev : state.servers[0].id;
      const cur = state.servers.find((s) => s.id === sel.value);
      $("ipchg-current-info").textContent = cur ? `Сейчас: ${cur.host}${cur.domain ? ` • домен: ${cur.domain}` : " • DDNS не настроен"}` : "";
    }

    const bkSel = $("ipchg-backup");
    const fullFirst = [...state.backups].sort((a, b) => Number(b.has_images) - Number(a.has_images));
    bkSel.innerHTML = fullFirst.length
      ? fullFirst.map((b) => `<option value="${b.id}">${escapeHtml(b.server_name)} — ${b.has_images ? "Ключи + образ" : "Только ключи"} (${(b.size_bytes / 1048576).toFixed(1)} МБ)</option>`).join("")
      : `<option value="">Нет бэкапов (сначала сделай полный бэкап во вкладке 2)</option>`;

    const mode = document.querySelector('input[name="ipchg-mode"]:checked')?.value || "same";
    $("ipchg-backup-wrap").style.display = mode === "migrate" ? "block" : "none";
  }
  document.querySelectorAll('input[name="ipchg-mode"]').forEach((r) => {
    r.addEventListener("change", renderIpChangePanel);
  });
  $("ipchg-server").addEventListener("change", renderIpChangePanel);
  $("btn-ipchg-apply").addEventListener("click", async () => {
    const srvId = $("ipchg-server").value;
    const newIp = $("ipchg-new-ip").value.trim();
    const newPass = $("ipchg-new-pass").value;
    const mode = document.querySelector('input[name="ipchg-mode"]:checked')?.value || "same";
    const backupId = mode === "migrate" ? ($("ipchg-backup").value || null) : null;
    if (!srvId) return toast("Выбери сервер", "error");
    if (!newIp) return toast("Введи новый IP адрес", "error");
    if (mode === "migrate" && !backupId) return toast("Для переезда нужен бэкап", "error");
    try {
      const res = await api(`/api/servers/${srvId}/change-ip`, {
        method: "POST",
        body: JSON.stringify({
          new_host: newIp,
          new_password: newPass || null,
          backup_id: backupId,
        }),
      });
      $("ipchg-new-ip").value = "";
      $("ipchg-new-pass").value = "";
      openLogStream(mode === "migrate" ? `Переезд на ${newIp}` : `Смена IP → ${newIp}`, res.job_id);
    } catch (err) { toast(err.message, "error"); }
  });

  window._focusIpChange = (id) => {
    switchTab("servers");
    $("ipchg-server").value = id;
    renderIpChangePanel();
    $("ipchg-new-ip").focus();
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  function renderServers() {
    const box = $("servers-list");
    if (!state.servers.length) {
      box.innerHTML = `<div class="empty">Нет серверов. Нажми <b>«+ Добавить сервер»</b>.</div>`;
      return;
    }
    box.innerHTML = state.servers.map((s) => `
      <div class="card" style="margin-bottom:0;">
        <div class="step-head" style="margin-bottom:6px;">
          <div>
            <h2 style="font-size:16px;">${escapeHtml(s.name)}</h2>
            <div class="muted small">${escapeHtml(s.host)}:${s.ssh_port || 22}${s.proxy_url ? " • через прокси" : ""}</div>
          </div>
          <span class="badge ${escapeHtml(s.routing_mode || "direct")}" style="margin-top:0;">${modeLabel(s.routing_mode)}</span>
        </div>
        <div class="meta-list">
          <div>IP сервера: <strong>${escapeHtml(s.last_ip || "—")}</strong></div>
          <div>Домен (DDNS): <strong>${escapeHtml(s.domain || "не настроен")}</strong></div>
          <div>Контейнер: <strong>${escapeHtml(s.awg_container || "—")}</strong></div>
        </div>
        <div class="btn-row">
          <button class="btn btn-sm btn-primary" onclick="window._focusIpChange('${s.id}')">Сменить IP</button>
          <button class="btn btn-sm" onclick="window._openDeploy('${s.id}')">Установить</button>
          <button class="btn btn-sm" onclick="window._updateDdns('${s.id}', this)">Обновить DNS</button>
          <button class="btn btn-sm" onclick="window._testServer('${s.id}', this)">Проверить</button>
          <button class="btn btn-sm" onclick="window._editServer('${s.id}')">Настройки</button>
          <button class="btn btn-sm btn-danger" onclick="window._deleteServer('${s.id}')">Удалить</button>
        </div>
      </div>
    `).join("");
  }

  // --- Tabs & Drawer ---
  function switchTab(tabName) {
    activeTab = tabName;
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === `tab-${tabName}`));
    if (tabName === "phones" && currentServer()) refreshClients(true);
    if (tabName === "ip" && currentServer()) refreshStatus(true);
    updateTimers();
  }
  document.querySelectorAll(".tab-btn").forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));
  $("top-clients-pill").addEventListener("click", () => switchTab("phones"));

  $("log-drawer-bar").addEventListener("click", () => setDrawerOpen(!drawerOpen));
  $("btn-drawer-toggle").addEventListener("click", (e) => { e.stopPropagation(); setDrawerOpen(!drawerOpen); });
  $("btn-drawer-close").addEventListener("click", () => setDrawerOpen(false));
  $("btn-drawer-clear").addEventListener("click", () => { eventLog = []; saveEventLog(); renderDrawer(); });
  $("btn-drawer-copy").addEventListener("click", () => {
    const text = eventLog.map((e) => `[${e.time}] [${e.level.toUpperCase()}] ${e.message}${e.detail ? "\n" + e.detail : ""}`).join("\n");
    if (!text) return;
    navigator.clipboard.writeText(text);
    toast("Журнал скопирован", "ok", false);
  });
  document.querySelectorAll("#drawer-filters .chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      drawerFilter = chip.dataset.filter;
      document.querySelectorAll("#drawer-filters .chip").forEach((c) => c.classList.toggle("active", c === chip));
      renderDrawer();
    });
  });

  // --- Global Server Selector & Status ---
  $("global-server").addEventListener("change", () => {
    selectedServerId = $("global-server").value;
    $("top-agent").textContent = "—";
    $("top-exit-ip").textContent = "—";
    $("top-clients").textContent = "—";
    state.liveDirectIp = "";
    state.liveExits = [];
    state.liveCheckedAt = "";
    state.clients = [];
    state.clientsMeta = { total: 0, online_count: 0, total_rx_bytes: 0, total_tx_bytes: 0, updatedAt: "" };
    resetBuilder();
    syncFromServer();
    renderAll();
    refreshStatus(true);
    if (activeTab === "phones") refreshClients(true);
  });

  async function refreshStatus(silent = false, triggerBtn = null) {
    const srv = currentServer();
    if (!srv) return;
    $("top-agent").textContent = "...";
    $("top-agent").className = "stat-val";
    try {
      await runTask("Проверка статуса и IP", async () => {
        const res = await api(`/api/servers/${srv.id}/status`, { method: "POST", body: "{}" });
        applyStatusResponse(res, srv);
        return res;
      }, silent ? null : (triggerBtn || $("btn-top-refresh")), {
        busyText: "Проверка...",
        silentStart: silent,
        silentSuccess: silent,
        silentError: silent,
        successMessage: (res) => {
          const ex = res.active_exits || [];
          if (!ex.length) return `Прямой выход: ${res.direct_ip || "—"}`;
          return ex.map((x) => `${x.rp_name}: ${x.ip || "нет ответа"}`).join(" | ");
        },
      });
    } catch {
      $("top-agent").textContent = "нет связи";
      $("top-agent").className = "stat-val warn";
    }
  }
  $("btn-top-refresh").addEventListener("click", () => refreshStatus(false, $("btn-top-refresh")));

  $("btn-shutdown").addEventListener("click", async () => {
    if (!confirm("Остановить фоновый процесс Amnezia Panel и закрыть окно?")) return;
    try { await api("/api/shutdown", { method: "POST", body: "{}" }); } catch { /* closing */ }
    toast("Панель остановлена", "info", false);
    setTimeout(() => { window.close(); }, 250);
  });

  // --- Modals ---
  function openModal(id) { $(id).classList.add("open"); }
  function closeModal(id) { $(id).classList.remove("open"); }
  function toggleServerFormFields() {
    $("srv-key-wrap").style.display = $("srv-auth-type").value === "key" ? "block" : "none";
    $("srv-cf-zone-wrap").style.display = $("srv-ddns-provider").value === "cloudflare" ? "block" : "none";
  }
  $("srv-auth-type").addEventListener("change", toggleServerFormFields);
  $("srv-ddns-provider").addEventListener("change", toggleServerFormFields);
  $("btn-add-server").addEventListener("click", () => {
    $("server-modal-title").textContent = "Добавить сервер";
    $("server-form").reset();
    $("srv-id").value = "";
    $("srv-port").value = "22";
    $("srv-user").value = "root";
    toggleServerFormFields();
    openModal("server-modal");
  });
  $("server-modal-close").addEventListener("click", () => closeModal("server-modal"));
  $("server-modal-cancel").addEventListener("click", () => closeModal("server-modal"));

  window._editServer = (id) => {
    const s = state.servers.find((x) => x.id === id);
    if (!s) return;
    $("server-modal-title").textContent = "Настройки сервера";
    $("srv-id").value = s.id;
    $("srv-name").value = s.name || "";
    $("srv-host").value = s.host || "";
    $("srv-port").value = s.ssh_port || 22;
    $("srv-user").value = s.ssh_user || "root";
    $("srv-auth-type").value = s.auth_type || "password";
    $("srv-password").value = s.ssh_password || "";
    $("srv-key-path").value = s.ssh_key_path || "";
    $("srv-proxy").value = s.proxy_url || "";
    $("srv-ddns-provider").value = s.ddns_provider || "none";
    $("srv-domain").value = s.domain || "";
    $("srv-ddns-token").value = s.ddns_token || "";
    $("srv-cf-zone").value = s.cf_zone_id || "";
    toggleServerFormFields();
    openModal("server-modal");
  };

  $("server-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = $("srv-id").value;
    const payload = {
      name: $("srv-name").value.trim(),
      host: $("srv-host").value.trim(),
      ssh_port: Number($("srv-port").value) || 22,
      ssh_user: $("srv-user").value.trim() || "root",
      auth_type: $("srv-auth-type").value,
      ssh_password: $("srv-password").value,
      ssh_key_path: $("srv-key-path").value.trim(),
      proxy_url: $("srv-proxy").value.trim(),
      ddns_provider: $("srv-ddns-provider").value,
      domain: $("srv-domain").value.trim(),
      ddns_token: $("srv-ddns-token").value.trim(),
      cf_zone_id: $("srv-cf-zone").value.trim(),
    };
    try {
      await runTask(id ? "Сохранение настроек сервера" : "Добавление сервера", async () => {
        if (id) await api(`/api/servers/${id}`, { method: "PUT", body: JSON.stringify(payload) });
        else { const res = await api("/api/servers", { method: "POST", body: JSON.stringify(payload) }); selectedServerId = res.server.id; }
        closeModal("server-modal");
        await loadState(true);
      }, null, { successMessage: id ? "Настройки сервера сохранены" : "Сервер добавлен" });
    } catch { /* logged */ }
  });

  window._deleteServer = async (id) => {
    if (!confirm("Удалить сервер из списка? (На самом VPS ничего не удаляется)")) return;
    try {
      await runTask("Удаление сервера из списка", async () => {
        await api(`/api/servers/${id}`, { method: "DELETE" });
        await loadState(true);
      }, null, { successMessage: "Сервер удалён из списка" });
    } catch { /* logged */ }
  };

  window._testServer = async (id, btnEl) => {
    try {
      await runTask("Проверка SSH-связи", async () => {
        const res = await api(`/api/servers/${id}/test`, { method: "POST", body: "{}" });
        await loadState(false);
        return res.info || {};
      }, btnEl, { busyText: "Проверка...", successMessage: (info) => `Связь ОК: ${info.public_ip || "?"} | AWG: ${info.awg_container || "нет"} | Агент: ${info.agent_running ? "да" : "нет"}` });
    } catch { /* logged */ }
  };

  window._updateDdns = async (id, btnEl) => {
    try {
      await runTask("Обновление домена (DNS)", async () => {
        const res = await api(`/api/servers/${id}/ddns`, { method: "POST", body: "{}" });
        await loadState(false);
        return res;
      }, btnEl, { busyText: "Обновление...", successMessage: (res) => `DNS обновлён: ${res.domain} → ${res.ip}` });
    } catch { /* logged */ }
  };

  $("btn-new-backup").addEventListener("click", () => {
    const srv = currentServer();
    if (!srv) return toast("Сначала добавь сервер", "error");
    backupServerId = srv.id;
    openModal("backup-modal");
  });
  $("backup-modal-close").addEventListener("click", () => closeModal("backup-modal"));
  $("backup-cancel").addEventListener("click", () => closeModal("backup-modal"));
  $("backup-start").addEventListener("click", async () => {
    if (!backupServerId) return;
    const includeImages = (document.querySelector('input[name="backup-mode"]:checked')?.value || "full") === "full";
    const srvId = backupServerId;
    closeModal("backup-modal");
    try {
      const res = await api(`/api/servers/${srvId}/backup`, {
        method: "POST",
        body: JSON.stringify({ include_images: includeImages }),
      });
      openLogStream(includeImages ? "Полный бэкап" : "Быстрый бэкап (только ключи)", res.job_id);
    } catch (err) { toast(err.message, "error"); }
  });

  window._deleteBackup = async (id) => {
    if (!confirm("Удалить файл бэкапа с диска?")) return;
    try {
      await runTask("Удаление бэкапа", async () => {
        await api(`/api/backups/${id}`, { method: "DELETE" });
        await loadState(false);
      }, null, { successMessage: "Бэкап удалён" });
    } catch { /* logged */ }
  };

  window._openDeploy = (id) => {
    deployServerId = id;
    const sel = $("deploy-backup-select");
    sel.innerHTML = `<option value="">Без бэкапа (подключиться к уже стоящей AmneziaWG)</option>` +
      state.backups.map((b) => `<option value="${b.id}">${escapeHtml(b.server_name)} — ${escapeHtml(b.container_name)} (${(b.size_bytes / 1048576).toFixed(1)} МБ)</option>`).join("");
    openModal("deploy-modal");
  };
  $("deploy-modal-close").addEventListener("click", () => closeModal("deploy-modal"));
  $("deploy-cancel").addEventListener("click", () => closeModal("deploy-modal"));
  $("deploy-start").addEventListener("click", async () => {
    if (!deployServerId) return;
    const backupId = $("deploy-backup-select").value || null;
    closeModal("deploy-modal");
    try {
      const res = await api(`/api/servers/${deployServerId}/deploy`, {
        method: "POST",
        body: JSON.stringify({ backup_id: backupId }),
      });
      openLogStream("Установка на сервер", res.job_id);
    } catch (err) { toast(err.message, "error"); }
  });

  function openLogStream(title, jobId) {
    if (activeEventSource) { activeEventSource.close(); activeEventSource = null; }
    $("log-modal-title").textContent = title;
    $("log-console").textContent = "";
    $("log-status").textContent = "Выполняется...";
    openModal("log-modal");

    const taskId = ++taskSeq;
    activeTasks.set(taskId, { label: title, startedAt: Date.now() });
    updateActivityBar();
    logEvent("info", `Старт: ${title}`);

    const es = new EventSource(`/api/jobs/${jobId}/stream`);
    activeEventSource = es;
    const cons = $("log-console");
    const finishTask = () => { activeTasks.delete(taskId); updateActivityBar(); };
    es.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.type === "log") {
        cons.textContent += msg.message + "\n";
        cons.scrollTop = cons.scrollHeight;
        logEvent("info", `[${title}] ${msg.message}`);
      } else if (msg.type === "done") {
        $("log-status").textContent = "Готово!";
        es.close();
        activeEventSource = null;
        finishTask();
        loadState(false);
        refreshStatus(true);
        toast(`${title}: завершено успешно!`, "ok");
      } else if (msg.type === "error") {
        $("log-status").textContent = "Ошибка";
        es.close();
        activeEventSource = null;
        finishTask();
        toast(`${title}: ${msg.error || "Ошибка"}`, "error");
      }
    };
    es.onerror = () => {
      if (activeEventSource === es) {
        $("log-status").textContent = "Соединение закрыто";
        es.close();
        activeEventSource = null;
        finishTask();
      }
    };
  }
  $("log-modal-close").addEventListener("click", () => closeModal("log-modal"));
  $("log-close-btn").addEventListener("click", () => closeModal("log-modal"));

  // --- Boot ---
  renderDrawer();
  loadState(true).then(() => {
    logEvent("ok", "Панель загружена");
    if (state.servers.length) {
      refreshStatus(true);
      updateTimers();
    }
  }).catch((err) => toast(`Ошибка загрузки: ${err.message}`, "error"));
})();
