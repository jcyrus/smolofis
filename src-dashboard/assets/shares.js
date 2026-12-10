(() => {
  "use strict";
  const panel = document.querySelector("[data-share-panel]");
  if (!panel) return;
  const forms = [...panel.querySelectorAll("[data-share-change]")];
  const buttons = forms.map(form => form.querySelector('button[type="submit"]')).filter(Boolean);
  const notice = panel.querySelector("[data-share-notice]");
  const refresh = panel.querySelector("[data-share-refresh]");
  const outcomes = {
    share_applied: "Change applied. Refresh to see the file server’s current settings.",
    share_stale: "The file server changed after this page loaded. Refresh before editing.",
    share_busy: "Maintenance is in progress. Your change was not applied. Refresh and retry when maintenance finishes.",
    share_restored: "Samba could not apply the change. The previous settings were restored. Refresh before retrying.",
    share_refused: "The file server refused the change. Refresh to check which folders and groups are available.",
    interrupted: "Result unknown. Refresh the inventory and inspect operation history before submitting again.",
  };
  buttons.forEach(button => { button.disabled = false; });
  let dispatched = false;

  for (const form of forms) form.addEventListener("submit", async event => {
    event.preventDefault();
    if (dispatched || !form.reportValidity()) return;
    const data = new FormData(form);
    const selected = [...form.querySelectorAll("[data-share-group]")];
    const read = selected.filter(input => input.value === "read").map(input => input.dataset.shareGroup);
    const write = selected.filter(input => input.value === "write").map(input => input.dataset.shareGroup);
    if (read.length + write.length > 16) {
      notice.textContent = "Choose at most 16 groups for this folder.";
      return;
    }

    dispatched = true;
    buttons.forEach(button => { button.disabled = true; });
    refresh.hidden = true;
    notice.textContent = "Sending change to the file server…";
    try {
      const response = await fetch("/api/operations/share-change", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        redirect: "error",
        signal: AbortSignal.timeout(45000),
        body: JSON.stringify({ csrf: panel.dataset.csrf, change: {
          ...(data.has("user") ? {user: data.get("user")} : {}), action: form.dataset.shareChange, name: data.get("name"), revision: panel.dataset.revision, read, write,
        } }),
      });
      if ([401, 403].includes(response.status)) {
        notice.textContent = "Your administrator session expired. Sign in again.";
        return;
      }
      if (response.status === 400 || response.status === 422) {
        notice.textContent = "The share request was invalid. Refresh before editing.";
        return;
      }
      if (!response.ok) throw new Error("Worker unavailable");
      const result = await response.json();
      if (data.has("user") && result.outcome === "share_applied") {
        location.reload();
        return;
      }
      notice.textContent = data.has("user") && result.outcome === "share_refused"
        ? "The account or Office filesystem permissions no longer allow this change. Refresh access before retrying."
        : outcomes[result.outcome] || outcomes.interrupted;
      if (/^[a-f0-9]{64}$/.test(result.id)) notice.textContent += " Operation " + result.id + ".";
    } catch {
      notice.textContent = outcomes.interrupted;
    } finally {
      refresh.hidden = false;
      notice.focus();
    }
  });
})();
