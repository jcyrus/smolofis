/* Console interactions. */
(() => {
  "use strict";

  const root = document.documentElement;
  const themeKey = "smolofis.console.theme";
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  let preference = "system";
  let snapshot = null;
  let timer;
  let activeRequest = null;
  const text = (selector, value) => {
    document.querySelectorAll(selector).forEach((element) => {
      const next = String(value);
      if (element.textContent !== next) element.textContent = next;
    });
  };
  const feedback = (message) => text("#action-feedback", message);
  for (const section of document.querySelectorAll("[data-account-change]")) {
    const create = section.querySelector("form");
    const existing = create.elements.target !== undefined;
    const { membership, group } = create.elements;
    const disable = !membership && create.elements.password === undefined;
    const submit = create.querySelector("button[type='submit']");
    const status = section.querySelector("[data-create-status]");
    const history = section.querySelector("[data-create-history]");
    submit.disabled = false;
    if (disable) create.elements.target.addEventListener("change", () => {
      create.elements.confirm.checked = false;
    });
    create.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (submit.disabled) return;
      const { username, target, password } = create.elements;
      const account = existing
        ? { username: (target.selectedOptions?.[0] ?? target).dataset.name, guid: target.value }
        : { username: username.value };
      let endpoint = create.action;
      if (membership) {
        if (!["add", "remove"].includes(membership.value)) return;
        account.group = { guid: group.value, name: (group.selectedOptions?.[0] ?? group).dataset.name };
        endpoint = membership.value === "add" ? "/api/operations/group-add" : "/api/operations/group-remove";
      }
      if (password) account.password = password.value;
      const body = JSON.stringify({ csrf: create.dataset.csrf, account });
      if (password) password.value = "";
      submit.disabled = true;
      history.hidden = true;
      status.textContent = membership ? "Updating membership…" : disable ? "Disabling account…" : existing ? "Resetting password…" : "Creating account…";
      try {
        const response = await fetch(endpoint, { method: "POST", cache: "no-store", redirect: "error",
          headers: { "Content-Type": "application/json" }, body, signal: AbortSignal.timeout(20000) });
        if (response.status === 400 || response.status === 413) {
          status.textContent = membership ? "Choose a valid account, group, and change." : disable ? "Choose a valid office account." : "Choose a valid account and use a password of up to 128 bytes.";
          submit.disabled = false;
          return;
        }
        if (response.status === 401 || response.status === 403) {
          status.textContent = "Your administrator session expired. Sign in again.";
          return;
        }
        if (!response.ok) throw new Error("Unconfirmed response");
        const operation = await response.json();
        switch (operation.outcome) {
          case "group_member_added":
          case "group_member_removed":
            if (create.hasAttribute("data-file-sharing")) {
              window.location.reload();
              return;
            }
            create.reset();
            status.textContent = operation.outcome === "group_member_added"
              ? "Account added to the group. Reload this page to see its memberships."
              : "Account removed from the group. Reload this page to see its memberships.";
            break;
          case "account_disabled":
            create.reset();
            status.textContent = "Account disabled. Reload this page to see its updated status.";
            break;
          case "password_reset":
            create.reset();
            status.textContent = "Password reset.";
            break;
          case "account_protected":
            status.textContent = membership ? "The account or group is protected or has changed. Reload to see available choices." : "This account is protected or has changed. Reload to see available accounts.";
            break;
          case "account_created":
            create.reset();
            status.textContent = "Account created. Reload this page to see it in the list.";
            break;
          case "account_already_exists":
            status.textContent = "An account with that username already exists.";
            break;
          case "account_rejected":
            status.textContent = membership || disable ? "The directory rejected the change." : existing ? "The directory rejected the new password. Check the office password rules." : "The directory rejected the account. Check the username and password rules.";
            break;
          default: throw new Error("Unconfirmed outcome");
        }
        submit.disabled = false;
      } catch {
        status.textContent = "The change could not be confirmed. Check activity history before trying again.";
      } finally {
        history.hidden = false;
      }
    });
  }

  try {
    const saved = localStorage.getItem(themeKey);
    if (["system", "light", "dark"].includes(saved)) preference = saved;
  } catch { /* Appearance still works when browser storage is unavailable. */ }

  function applyTheme() {
    if (preference === "system") delete root.dataset.theme;
    else root.dataset.theme = preference;
    const dark = preference === "dark" || (preference === "system" && media.matches);
    document.querySelectorAll("[data-toggle-theme]").forEach((button) => {
      button.setAttribute("aria-label", dark ? "Switch to light appearance" : "Switch to dark appearance");
      button.querySelector("use")?.setAttribute("href", dark ? "#icon-sun" : "#icon-moon");
    });
    document.querySelectorAll('input[name="theme"]').forEach((input) => {
      input.checked = input.value === preference;
    });
  }

  function chooseTheme(next) {
    preference = next;
    try { localStorage.setItem(themeKey, next); } catch { /* Browser-local preference only. */ }
    applyTheme();
  }

  document.querySelectorAll("[data-toggle-theme]").forEach((button) => {
    button.disabled = false;
    button.addEventListener("click", () => {
      const dark = preference === "dark" || (preference === "system" && media.matches);
      chooseTheme(dark ? "light" : "dark");
    });
  });
  document.querySelectorAll('input[name="theme"]').forEach((input) => {
    input.addEventListener("change", () => chooseTheme(input.value));
  });
  document.querySelector(".theme-options")?.removeAttribute("disabled");
  media.addEventListener("change", applyTheme);
  applyTheme();

  const phases = {
    ready: ["Core services are running", "Git hosting and deployment tools are responding.", "Online"],
    initializing: ["Getting the office ready", "Core services are starting. Their status will update automatically.", "Starting"],
    degraded: ["A service needs attention", "One or more core services are not responding. Check their details to find out more.", "Needs attention"],
    live: ["You're running from USB", "Install SmolOfis to a disk to start Git hosting and deployment tools.", "Live mode"],
  };
  const healthLabels = { online: "Online", offline: "Unavailable", pending: "Starting" };
  const ids = ["docker", "gitea", "coolify"];
  const officeChecks = document.querySelector("[data-office-checks]");
  const officeRows = Array.from(document.querySelectorAll("[data-office-service]"));
  let hasOfficeResults = false;

  function validState(state) {
    return state && Object.hasOwn(phases, state.phase)
      && Array.isArray(state.services) && state.services.length === ids.length
      && ids.every((id) => state.services.filter((service) => service.id === id
        && Object.hasOwn(healthLabels, service.health) && typeof service.detail === "string").length === 1)
      && state.metrics && typeof state.metrics.hostname === "string"
      && ["cpu_percent", "mem_used", "mem_total", "disk_used", "disk_total", "uptime_secs"]
        .every((key) => Number.isFinite(state.metrics[key]) && state.metrics[key] >= 0)
      && Number.isFinite(state.updated_at) && state.updated_at > 0;
  }

  function capacity(used, total) {
    return total > 0 ? `${(used / 1073741824).toFixed(1)} / ${(total / 1073741824).toFixed(1)} GiB` : "Checking…";
  }

  function uptime(seconds) {
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor(seconds / 3600) % 24;
    const minutes = Math.floor(seconds / 60) % 60;
    if (days) return `${days}d ${hours}h ${minutes}m`;
    if (hours) return `${hours}h ${minutes}m`;
    return `${minutes}m ${Math.floor(seconds) % 60}s`;
  }

  function meter(name, value) {
    const element = document.querySelector(`[data-meter="${name}"]`);
    if (!element) return;
    const percent = Math.max(0, Math.min(100, Number.isFinite(value) ? value : 0));
    element.value = percent;
    element.textContent = `${Math.round(percent)}%`;
    element.dataset.level = percent >= 90 ? "critical" : percent >= 75 ? "warning" : "normal";
  }

  function lastChecked() {
    if (!snapshot) return;
    const age = Math.max(0, Math.floor(Date.now() / 1000 - snapshot.updated_at));
    const label = age < 10 ? "Checked just now" : age < 60 ? `Checked ${age}s ago` : `Checked ${Math.floor(age / 60)}m ago`;
    text("[data-last-check]", label);
  }

  function render(state) {
    snapshot = state;
    const metrics = state.metrics;
    const sampled = metrics.hostname.length > 0;
    const [title, detail, label] = phases[state.phase];
    document.body.dataset.phase = state.phase;
    delete document.body.dataset.connection;
    text("[data-phase-title]", title);
    text("[data-phase-detail]", detail);
    text("[data-phase-label]", label);
    text("[data-online]", state.services.filter((service) => service.health === "online").length);
    text("[data-total]", state.services.length);
    text("[data-hostname]", sampled ? metrics.hostname : "SmolOfis");
    text("[data-cpu]", sampled ? `${metrics.cpu_percent.toFixed(1)}%` : "Checking…");
    text("[data-memory]", capacity(metrics.mem_used, metrics.mem_total));
    text("[data-disk]", capacity(metrics.disk_used, metrics.disk_total));
    text("[data-uptime]", sampled ? uptime(metrics.uptime_secs) : "Checking…");
    text("[data-tailscale-ip]", metrics.tailscale_ip || "Not detected");
    text("[data-image-version]", state.panel?.image_version || "Not reported");
    text("[data-boot-mode]", state.panel?.boot_slot || (state.phase === "live" ? "USB live image" : "Development / live image"));
    meter("cpu", metrics.cpu_percent);
    meter("memory", metrics.mem_total > 0 ? 100 * metrics.mem_used / metrics.mem_total : 0);
    meter("disk", metrics.disk_total > 0 ? 100 * metrics.disk_used / metrics.disk_total : 0);
    for (const id of ids) {
      const service = state.services.find((entry) => entry.id === id);
      const nodes = document.querySelectorAll(`[data-service="${id}"]`);
      nodes.forEach((node) => {
        node.dataset.health = service.health;
        const status = node.querySelector("[data-service-status]");
        if (status) status.textContent = healthLabels[service.health];
        const detailNode = node.querySelector("[data-service-detail]");
        if (detailNode) detailNode.textContent = service.detail;
        const latency = node.querySelector("[data-service-latency]");
        if (latency) latency.textContent = Number.isFinite(service.latency_ms) ? `${service.latency_ms} ms` : "Not measured";
      });
      document.querySelectorAll(`[data-launch="${id}"]`).forEach((link) => {
        const port = state.links?.[`${id}_port`];
        const validPort = Number.isInteger(port) && port > 0 && port <= 65535;
        link.hidden = service.health !== "online" || !validPort;
        if (validPort) {
          const url = new URL(window.location.href);
          url.protocol = "http:";
          url.port = String(port);
          url.pathname = "/";
          url.search = "";
          url.hash = "";
          link.href = url.href;
        }
      });
      document.querySelectorAll(`[data-launch-unavailable="${id}"]`).forEach((node) => {
        node.hidden = service.health === "online";
        node.textContent = healthLabels[service.health];
      });
    }
    lastChecked();
  }

  function busy(value) {
    document.querySelectorAll("[data-refresh]").forEach((button) => {
      button.disabled = value;
      button.setAttribute("aria-busy", String(value));
    });
  }

  function markOfficeChecksUnavailable() {
    if (!officeChecks) return;
    if (officeChecks.matches(".backup-summary")) {
      officeRows.forEach((row) => { row.dataset.health = "unknown"; });
      text("[data-office-status]", "Unavailable");
      text("[data-office-detail]", "Could not refresh status. Check the appliance or try again.");
      return;
    }
    text("[data-office-check-state]", hasOfficeResults ? "Showing last results" : "Checks unavailable");
    if (!hasOfficeResults) {
      officeRows.forEach((row) => { row.dataset.health = "unknown"; });
      text("[data-office-status]", "Unknown");
      text("[data-office-detail]", "Use Check again to retry.");
    }
  }

  function renderOfficeChecks(checks) {
    const byId = new Map(Array.isArray(checks) ? checks.map((check) => [check?.id, check]) : []);
    const services = officeRows.map((row) => byId.get(row.dataset.officeService));
    if (byId.size !== checks?.length || services.some((service) => !service
      || !["online", "offline", "pending", "unknown"].includes(service.health)
      || typeof service.label !== "string" || typeof service.detail !== "string")) {
      markOfficeChecksUnavailable();
      return false;
    }
    officeRows.forEach((row, index) => {
      const service = services[index];
      row.dataset.health = service.health;
      const status = row.querySelector("[data-office-status]");
      const detail = row.querySelector("[data-office-detail]");
      if (status.textContent !== service.label) status.textContent = service.label;
      if (detail.textContent !== service.detail) detail.textContent = service.detail;
    });
    hasOfficeResults = true;
    text("[data-office-check-state]", "");
    return true;
  }

  async function poll(manual = false) {
    clearTimeout(timer);
    if (activeRequest || document.visibilityState === "hidden") return;
    const request = new AbortController();
    activeRequest = request;
    busy(true);
    const timeout = setTimeout(() => request.abort(), 8000);
    try {
      const endpoint = officeChecks ? "/api/console/service-health" : "/api/state";
      const response = await fetch(endpoint, { cache: "no-store", credentials: "same-origin", signal: request.signal });
      if (!response.ok) throw new Error("State unavailable");
      const payload = await response.json();
      const state = officeChecks ? payload.state : payload;
      if (!validState(state)) throw new Error("Incomplete state");
      render(state);
      document.querySelector("#connection-error").hidden = true;
      const officeUpdated = !officeChecks || renderOfficeChecks(payload.checks);
      if (manual) {
        feedback(officeUpdated ? "Service status updated." : "Core service status updated. Office checks were unavailable.");
      }
    } catch {
      if (document.visibilityState !== "hidden" && !["hidden", "navigation"].includes(request.signal.reason)) {
        markOfficeChecksUnavailable();
        document.querySelector("#connection-error").hidden = false;
        document.body.dataset.connection = "lost";
        text("[data-phase-label]", "Connection lost");
        if (manual) feedback("Could not reach the server. Showing the last successful check.");
      }
    } finally {
      clearTimeout(timeout);
      activeRequest = null;
      busy(false);
      lastChecked();
      if (document.visibilityState !== "hidden") timer = setTimeout(poll, 3000);
    }
  }

  document.querySelectorAll("[data-refresh]").forEach((button) => {
    button.disabled = false;
    button.addEventListener("click", () => poll(true));
  });

  document.querySelectorAll("[data-copy-service]").forEach((button) => {
    button.disabled = false;
    button.addEventListener("click", async () => {
      const row = button.closest("[data-service], [data-office-service]");
      const office = row.hasAttribute("data-office-service");
      const name = row.querySelector(".service-name strong").textContent;
      const status = row.querySelector("[data-service-status], [data-office-status]").textContent;
      const explanation = row.querySelector("[data-copy-impact], [data-office-detail]").textContent;
      const stale = document.body.dataset.connection === "lost"
        || (office && document.querySelector("[data-office-check-state]").textContent === "Showing last results");
      const lines = [
        "SmolOfis service diagnostics",
        `${name}: ${status}`,
        explanation,
        stale ? "Showing last known results." : "",
      ].filter(Boolean).join("\n");
      let result = row.querySelector(".copy-result");
      if (!result) {
        result = document.createElement("span");
        result.className = "copy-result";
        result.setAttribute("aria-hidden", "true");
        row.querySelector(".service-actions").append(result);
      }
      try {
        if (!navigator.clipboard?.writeText) throw new Error("Clipboard unavailable");
        await navigator.clipboard.writeText(lines);
        result.textContent = "Copied";
        row.querySelector("[data-copy-fallback]").hidden = true;
        feedback(`${name} diagnostics copied.`);
      } catch {
        const fallback = row.querySelector("[data-copy-fallback]");
        fallback.value = lines;
        fallback.hidden = false;
        fallback.focus();
        fallback.select();
        result.textContent = "Select and copy below";
        feedback("Clipboard access is unavailable. Select and copy the diagnostics below.");
      }
    });
  });

  document.addEventListener("visibilitychange", () => {
    clearTimeout(timer);
    if (document.visibilityState === "hidden") activeRequest?.abort("hidden");
    else poll();
  });
  window.addEventListener("pagehide", () => { clearTimeout(timer); activeRequest?.abort("navigation"); });
  window.addEventListener("pageshow", (event) => { if (event.persisted) poll(); });
  poll();
})();
