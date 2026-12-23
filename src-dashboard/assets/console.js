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
  const people = document.querySelector("[data-people]");
  if (people) setUpPeople(people);

  function setUpPeople(page) {
    const csrf = page.dataset.csrf;
    const flashKey = "smolofis.people.flash";
    const flash = page.querySelector("[data-people-flash]");
    try {
      const message = sessionStorage.getItem(flashKey);
      sessionStorage.removeItem(flashKey);
      if (message && flash) {
        flash.textContent = message;
        flash.hidden = false;
      }
    } catch { /* The page still works without a carried-over message. */ }
    const reloadWith = (message) => {
      try { sessionStorage.setItem(flashKey, message); } catch { /* Reload still shows the result in the list. */ }
      window.location.reload();
    };

    // One request to the operation API. Resolves to an outcome string, or to
    // "invalid" / "expired"; throws when the result cannot be confirmed.
    const send = async (endpoint, account) => {
      const response = await fetch(endpoint, { method: "POST", cache: "no-store", redirect: "error",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ csrf, account }), signal: AbortSignal.timeout(20000) });
      if (response.status === 400 || response.status === 413) return "invalid";
      if (response.status === 401 || response.status === 403) return "expired";
      if (!response.ok) throw new Error("Unconfirmed response");
      const { outcome } = await response.json();
      if (typeof outcome !== "string") throw new Error("Unconfirmed outcome");
      return outcome;
    };
    const expired = "Your sign-in to the console expired. Sign in again, then retry.";
    const unconfirmed = "The change could not be confirmed. Check activity history before trying again.";
    const protectedText = "This account or group changed outside the console. Reload the page to see it as it is now.";

    // Readable 16-character passwords: no 0/O or 1/l/I, always upper, lower and digit.
    const generatePassword = () => {
      const sets = ["ABCDEFGHJKMNPQRSTUVWXYZ", "abcdefghijkmnpqrstuvwxyz", "23456789"];
      const all = sets.join("");
      const pick = (chars) => {
        const limit = 256 - (256 % chars.length);
        const byte = new Uint8Array(1);
        do crypto.getRandomValues(byte); while (byte[0] >= limit);
        return chars[byte[0] % chars.length];
      };
      const letters = sets.map(pick);
      while (letters.length < 16) letters.push(pick(all));
      for (let i = letters.length - 1; i > 0; i -= 1) {
        const j = Number.parseInt(pick("0123456789abcdef"), 16) % (i + 1);
        [letters[i], letters[j]] = [letters[j], letters[i]];
      }
      return letters.join("");
    };
    for (const control of page.querySelectorAll(".password-control")) {
      const input = control.querySelector("input");
      const show = control.querySelector("[data-password-show]");
      const generate = control.querySelector("[data-password-generate]");
      const reveal = (visible) => {
        input.type = visible ? "text" : "password";
        show.textContent = visible ? "Hide" : "Show";
        show.setAttribute("aria-pressed", String(visible));
      };
      show.addEventListener("click", () => reveal(input.type === "password"));
      generate.addEventListener("click", () => {
        input.value = generatePassword();
        reveal(true);
        input.focus();
        input.select();
      });
      input.form?.addEventListener("reset", () => reveal(false));
      show.disabled = false;
      generate.disabled = false;
    }

    const report = (holder, message, { failed = false } = {}) => {
      const status = holder.querySelector("[data-status]");
      const history = holder.querySelector("[data-history]");
      status.textContent = message;
      status.classList.toggle("is-error", failed);
      if (history) history.hidden = !failed;
    };

    // The user name a person types for shared folders, when the file service is set up.
    const domain = page.dataset.signinDomain;
    const signIn = (name) => domain ? ` They sign in to shared folders as ${domain}\\${name}.` : "";

    // Add person.
    const panel = page.querySelector("[data-add-person-panel]");
    const openers = document.querySelectorAll("[data-add-person-open]");
    if (panel) {
      const form = panel.querySelector("form");
      const cancel = panel.querySelector("[data-add-person-cancel]");
      const submit = form.querySelector("button[type='submit']");
      let opener = null;
      const close = () => {
        panel.hidden = true;
        openers.forEach((button) => button.setAttribute("aria-expanded", "false"));
        form.reset();
        report(panel, "");
        opener?.focus();
      };
      openers.forEach((button) => {
        button.addEventListener("click", () => {
          if (!panel.hidden) { form.elements.username.focus(); return; }
          opener = button;
          panel.hidden = false;
          openers.forEach((other) => other.setAttribute("aria-expanded", "true"));
          form.elements.username.focus();
        });
        button.disabled = false;
      });
      cancel.addEventListener("click", close);
      panel.addEventListener("keydown", (event) => { if (event.key === "Escape") close(); });
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (submit.disabled) return;
        const { username, password } = form.elements;
        const name = username.value.trim();
        if (!/^[A-Za-z0-9._-]{1,64}$/.test(name)) {
          report(panel, "Use letters, numbers, dots, dashes or underscores for the username.", { failed: true });
          username.focus();
          return;
        }
        if (!password.value) {
          report(panel, "Choose a password, or use Generate.", { failed: true });
          password.focus();
          return;
        }
        submit.disabled = true;
        report(panel, `Adding ${name}…`);
        try {
          const outcome = await send(form.action, { username: name, password: password.value });
          switch (outcome) {
            case "account_created":
              password.value = "";
              reloadWith(`${name} was added.${signIn(name)} Choose what they can open below.`);
              return;
            case "account_already_exists":
              report(panel, `Someone called ${name} already exists. Pick another username.`, { failed: true });
              username.focus();
              break;
            case "account_rejected":
            case "invalid":
              report(panel, "The directory turned this down. Passwords need at least 8 characters, with three of: capitals, small letters, numbers and symbols.", { failed: true });
              password.focus();
              break;
            case "expired": report(panel, expired, { failed: true }); return;
            default: throw new Error("Unconfirmed outcome");
          }
          submit.disabled = false;
        } catch {
          report(panel, unconfirmed, { failed: true });
        }
      });
      submit.disabled = false;
      cancel.disabled = false;
    }

    // Each person.
    for (const person of page.querySelectorAll("[data-person][data-guid]")) {
      const account = { username: person.dataset.name, guid: person.dataset.guid };
      const membership = async (group, add) => send(add ? "/api/operations/group-add" : "/api/operations/group-remove",
        { ...account, group });

      for (const access of person.querySelectorAll("[data-folder-access]")) {
        const folder = access.querySelector(".access-label").textContent.trim();
        const editor = { guid: access.dataset.editorGuid, name: access.dataset.editorName };
        const viewer = access.dataset.viewerGuid ? { guid: access.dataset.viewerGuid, name: access.dataset.viewerName } : null;
        const member = { editor: access.dataset.editorMember === "true", viewer: access.dataset.viewerMember === "true" };
        const level = () => member.editor ? "edit" : member.viewer ? "view" : "none";
        const show = () => {
          const current = level();
          access.dataset.level = current;
          access.querySelectorAll("input").forEach((input) => {
            input.checked = input.type === "checkbox" ? current === "edit" : input.value === current;
          });
        };
        const words = { edit: "can edit", view: "can view", none: viewer ? "can't open" : "can't edit" };
        access.addEventListener("change", async (event) => {
          const input = event.target;
          const target = input.type === "checkbox" ? (input.checked ? "edit" : "none") : input.value;
          if (target === level()) return;
          const steps = [];
          if (target === "edit" && !member.editor) steps.push([editor, true, "editor"]);
          if (target === "view" && viewer && !member.viewer) steps.push([viewer, true, "viewer"]);
          if (target !== "edit" && member.editor) steps.push([editor, false, "editor"]);
          if (target === "none" && viewer && member.viewer) steps.push([viewer, false, "viewer"]);
          access.disabled = true;
          access.setAttribute("aria-busy", "true");
          report(person, `Saving ${folder} access…`);
          try {
            for (const [group, add, role] of steps) {
              const outcome = await membership(group, add);
              if (outcome === (add ? "group_member_added" : "group_member_removed")) { member[role] = add; continue; }
              show();
              report(person, outcome === "expired" ? expired : outcome === "account_protected" ? protectedText : `The directory didn't accept the ${folder} change.`, { failed: true });
              return;
            }
            show();
            report(person, `Saved. ${person.dataset.name} ${words[level()]} ${folder}.`);
          } catch {
            show();
            report(person, unconfirmed, { failed: true });
          } finally {
            access.disabled = false;
            access.removeAttribute("aria-busy");
          }
        });
        access.disabled = false;
      }

      const manage = person.querySelector("[data-person-manage]");
      const details = person.querySelector("[data-person-panel]");
      if (!manage || !details) continue;
      manage.addEventListener("click", () => {
        const open = details.hidden;
        details.hidden = !open;
        manage.setAttribute("aria-expanded", String(open));
        person.classList.toggle("is-open", open);
      });
      manage.disabled = false;

      const reset = details.querySelector("[data-person-reset]");
      const resetButton = reset.querySelector("button[type='submit']");
      reset.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (resetButton.disabled) return;
        const { password } = reset.elements;
        if (!password.value) { report(person, "Type a new password, or use Generate.", { failed: true }); password.focus(); return; }
        resetButton.disabled = true;
        report(person, "Setting the new password…");
        try {
          const outcome = await send(reset.action, { ...account, password: password.value });
          if (outcome === "password_reset") {
            reset.reset();
            report(person, `New password set. Give it to ${account.username} in person.${signIn(account.username)}`);
          } else if (outcome === "account_rejected" || outcome === "invalid") {
            report(person, "The directory turned this password down. Use at least 8 characters, with three of: capitals, small letters, numbers and symbols.", { failed: true });
          } else if (outcome === "expired") {
            report(person, expired, { failed: true }); return;
          } else if (outcome === "account_protected") {
            report(person, protectedText, { failed: true });
          } else throw new Error("Unconfirmed outcome");
          resetButton.disabled = false;
        } catch {
          report(person, unconfirmed, { failed: true });
        }
      });
      resetButton.disabled = false;

      const groups = details.querySelector("[data-person-groups]");
      if (groups) {
        groups.addEventListener("change", async (event) => {
          const box = event.target;
          const group = { guid: box.dataset.groupGuid, name: box.dataset.groupName };
          groups.disabled = true;
          report(person, `Updating ${group.name}…`);
          try {
            const outcome = await membership(group, box.checked);
            if (outcome === (box.checked ? "group_member_added" : "group_member_removed")) {
              report(person, box.checked ? `Added to ${group.name}.` : `Removed from ${group.name}.`);
            } else {
              box.checked = !box.checked;
              report(person, outcome === "expired" ? expired : outcome === "account_protected" ? protectedText : `The directory didn't accept the ${group.name} change.`, { failed: true });
            }
          } catch {
            box.checked = !box.checked;
            report(person, unconfirmed, { failed: true });
          } finally {
            groups.disabled = false;
          }
        });
        groups.disabled = false;
      }

      const disable = details.querySelector("[data-person-disable]");
      const disableButton = disable.querySelector("button[type='submit']");
      disable.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (disableButton.disabled) return;
        if (!disable.elements.confirm.checked) {
          report(person, `Tick the box to confirm you want to disable ${account.username}.`, { failed: true });
          disable.elements.confirm.focus();
          return;
        }
        disableButton.disabled = true;
        report(person, `Disabling ${account.username}…`);
        try {
          const outcome = await send(disable.action, account);
          if (outcome === "account_disabled") { reloadWith(`${account.username} is disabled and can no longer sign in.`); return; }
          if (outcome === "expired") { report(person, expired, { failed: true }); return; }
          report(person, outcome === "account_protected" ? protectedText : "The directory didn't disable the account.", { failed: true });
          disableButton.disabled = false;
        } catch {
          report(person, unconfirmed, { failed: true });
        }
      });
      disableButton.disabled = false;
    }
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
