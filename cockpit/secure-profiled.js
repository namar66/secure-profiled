const SecureProfileOneWay = (() => {
  function irreversibleSysctlSelections(catalog, selected) {
    const entries = new Map((Array.isArray(catalog) ? catalog : []).map(entry => [String(entry.key), entry]));
    const selections = [];
    for (const [key, value] of Object.entries(selected || {})) {
      const entry = entries.get(key);
      if (!entry) continue;
      const choices = Array.isArray(entry.choices) ? entry.choices : [];
      const choice = choices.find(ch => String(ch.value) === String(value) && ch.irreversible === true);
      if (choice) {
        selections.push({ key: key, value: value, label: String(choice.label || "") });
      }
    }
    return selections;
  }

  function formatOneWaySelection(selection) {
    const label = String(selection.label || "").trim();
    const detail = label ? " — " + label : "";
    return selection.key + "=" + selection.value + detail + "; lowering this value requires a reboot.";
  }

  function parseApplyTimeout(raw) {
    const value = String(raw === null || raw === undefined ? "" : raw).trim();
    if (!/^\d+$/.test(value)) return null;
    const timeout = Number(value);
    if (!Number.isSafeInteger(timeout) || timeout < 5 || timeout > 3600) return null;
    return timeout;
  }

  return { irreversibleSysctlSelections, formatOneWaySelection, parseApplyTimeout };
})();

if (typeof module !== "undefined" && module.exports) {
  module.exports = SecureProfileOneWay;
}

if (typeof document !== "undefined") {
(function () {
  "use strict";

  const BUS_NAME = "io.github.namar66.SecureProfile1";
  const OBJ_PATH = "/io/github/namar66/SecureProfile1";
  const IFACE = "io.github.namar66.SecureProfile1.Manager";

  let dbus = null;
  let manager = null;
  let listenersBound = false;
  let latestPosture = null;
  let currentPendingTxId = "";
  let pendingDeadlineMs = 0;
  let countdownTimer = null;
  let sysctlCatalog = [];
  const selectedSysctlOverrides = {};
  let wizardPreviewDirty = true;
  let wizardTomlDirty = false;

  function selectedOneWayValues() {
    return SecureProfileOneWay.irreversibleSysctlSelections(
      sysctlCatalog,
      selectedSysctlOverrides
    );
  }

  function updateOneWayWarning(selections = null) {
    const warningEl = document.getElementById("wiz-one-way-warning");
    if (!warningEl) return;
    const effectiveSelections = selections === null ? selectedOneWayValues() : selections;
    const lines = effectiveSelections.map(SecureProfileOneWay.formatOneWaySelection);
    warningEl.textContent = lines.length > 0
      ? "ONE-WAY selection until reboot: " + lines.join(" | ")
      : "";
    warningEl.classList.toggle("hidden", lines.length === 0);
  }

  function confirmOneWayOverrides(selections = null, action = "Save") {
    const effectiveSelections = selections === null ? selectedOneWayValues() : selections;
    if (effectiveSelections.length === 0) return true;
    const details = effectiveSelections.map(SecureProfileOneWay.formatOneWaySelection).join("\n");
    return window.confirm(
      "The selected overrides include one-way kernel values:\n\n" + details +
      "\n\nApplying these values can prevent lowering them until reboot; " +
      "a profile rollback does not undo the kernel lock.\n\n" + action + " this profile anyway?"
    );
  }

  function markWizardDirty() {
    updateOneWayWarning();
    wizardPreviewDirty = true;
    const notesEl = document.getElementById("wiz-notes");
    const outEl = document.getElementById("wiz-toml-output");
    if (notesEl && outEl && outEl.value.trim()) {
      notesEl.textContent = "Preview outdated — click 'Scan Host & Preview TOML' or 'Save Profile to /etc' to regenerate.";
    }
  }

  function updateCountdownBadge() {
    const badge = document.getElementById("tx-countdown");
    if (!badge || !pendingDeadlineMs) return;
    const rem = Math.max(0, Math.ceil((pendingDeadlineMs - Date.now()) / 1000));
    badge.textContent = rem > 0 ? "Watchdog: " + rem + "s left" : "Rollback window elapsed";
  }

  async function withButtonBusy(btnId, fn) {
    const btn = document.getElementById(btnId);
    if (btn) btn.disabled = true;
    try {
      await fn();
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  const adminPerm = cockpit.permission({ admin: true });

  function showBanner(msg, isInfo, showUnlock) {
    const el = document.getElementById("alert-banner");
    const txt = document.getElementById("alert-text");
    const btn = document.getElementById("btn-unlock-admin");
    txt.textContent = msg;
    el.classList.remove("hidden", "info");
    if (isInfo) el.classList.add("info");
    if (showUnlock) {
      btn.classList.remove("hidden");
    } else {
      btn.classList.add("hidden");
    }
  }

  function clearBanner() {
    document.getElementById("alert-banner").classList.add("hidden");
    document.getElementById("btn-unlock-admin").classList.add("hidden");
  }

  function handleActionError(prefix, err) {
    const raw = (err && (err.message || err.toString())) || String(err);
    if (
      adminPerm.allowed === false ||
      raw.indexOf("Not authorized by Polkit") !== -1 ||
      raw.indexOf("AccessDenied") !== -1 ||
      raw.indexOf("is not a function") !== -1
    ) {
      showBanner(
        prefix + ": Cockpit is in Limited Access mode. Click 'Enable Administrative Access' (or toggle Limited Access in the top bar) and retry.",
        false,
        true
      );
    } else {
      showBanner(prefix + ": " + raw, false, false);
    }
  }

  function resetClient() {
    if (dbus) {
      try {
        dbus.close();
      } catch (_e) {
        // ignore close errors on reconnect
      }
    }
    dbus = cockpit.dbus(BUS_NAME, { superuser: "try" });
    manager = dbus.proxy(IFACE, OBJ_PATH);
    listenersBound = false;
  }

  async function ensureManagerReady() {
    if (!manager) {
      resetClient();
    }
    await manager.wait();
    if (typeof manager.ListProfiles !== "function") {
      // Retry once in case initial introspection raced with admin permission resolution.
      resetClient();
      await manager.wait();
    }
    if (!listenersBound) {
      manager.addEventListener("DriftDetected", (_ev, count) => {
        showBanner("Drift detected (" + count + " control(s)).", false, false);
        refreshAll();
      });
      manager.addEventListener("TransactionEvent", () => {
        refreshAll();
      });
      listenersBound = true;
    }
    if (typeof manager.ListProfiles !== "function") {
      throw new Error("D-Bus proxy not initialized in Limited Access mode");
    }
    return manager;
  }

  document.getElementById("btn-unlock-admin").addEventListener("click", () => {
    if (adminPerm && typeof adminPerm.trigger === "function") {
      adminPerm.trigger();
    } else {
      showBanner("Click 'Limited access' in Cockpit's top navigation bar to authenticate as administrator.", true, false);
    }
  });

  if (adminPerm && typeof adminPerm.addEventListener === "function") {
    adminPerm.addEventListener("changed", () => {
      clearBanner();
      resetClient();
      refreshAll();
    });
  }

  function renderPostureTable() {
    const tbody = document.getElementById("posture-tbody");
    tbody.innerHTML = "";
    if (!latestPosture) return;

    const onlyVuln = document.getElementById("chk-only-vuln").checked;
    const items = latestPosture.items.filter(i => !onlyVuln || i.status === "VULNERABLE");

    for (const item of items) {
      const tr = document.createElement("tr");

      const tdStatus = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "badge badge-" + item.status;
      badge.textContent = item.status === "UNSUPPORTED" ? "N/A" : item.status;
      tdStatus.appendChild(badge);

      const tdSub = document.createElement("td");
      tdSub.textContent = item.subsystem;

      const tdKey = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = item.key;
      tdKey.appendChild(code);

      const tdActual = document.createElement("td");
      tdActual.textContent = item.actual;

      const tdRec = document.createElement("td");
      tdRec.textContent = item.recommended;

      const tdDetail = document.createElement("td");
      tdDetail.textContent = item.detail;

      tr.append(tdStatus, tdSub, tdKey, tdActual, tdRec, tdDetail);
      tbody.appendChild(tr);
    }
  }

  async function loadFirewallZones() {
    const datalist = document.getElementById("wiz-zone-list");
    if (!datalist || typeof cockpit.spawn !== "function") return;
    try {
      const out = await cockpit.spawn(["firewall-cmd", "--get-zones"], { err: "ignore" });
      const zones = (out || "").trim().split(/\s+/).filter(Boolean);
      if (zones.length > 0) {
        datalist.innerHTML = "";
        for (const z of zones) {
          const opt = document.createElement("option");
          opt.value = z;
          datalist.appendChild(opt);
        }
      }
    } catch (_e) {
      // Keep static fallback zone list when firewalld is inactive or unavailable.
    }
  }

  async function refreshAll() {
    if (adminPerm && adminPerm.allowed === null) {
      // Wait for initial permission check to settle so we don't flash a false error banner.
      return;
    }
    if (adminPerm && adminPerm.allowed === false) {
      document.getElementById("active-profile-name").textContent = "<locked — Limited Access>";
      showBanner(
        "Cockpit is currently in Limited Access mode. Click 'Enable Administrative Access' (or switch to Administrative Access in the top bar) to inspect and manage security profiles.",
        true,
        true
      );
      return;
    }

    try {
      const proxy = await ensureManagerReady();
      if (typeof proxy.GetPostureQuiet !== "function") {
        throw new Error(
          "Connected secure-profiled daemon does not support GetPostureQuiet; update and restart secure-profiled before using this client."
        );
      }
      const [profiles, statusRaw, postureRaw] = await Promise.all([
        proxy.ListProfiles(),
        proxy.GetStatus(),
        proxy.GetPostureQuiet()
      ]);

      const status = JSON.parse(statusRaw);
      latestPosture = JSON.parse(postureRaw);

      document.getElementById("active-profile-name").textContent =
        status.active_profile || "<none>";

      const rebootEl = document.getElementById("reboot-status");
      if (status.recovery_required) {
        rebootEl.textContent = "RECOVERY REQUIRED: " + (status.recovery_reason || "");
      } else if (status.pending_reboot) {
        rebootEl.textContent = "Reboot required: " + status.pending_reboot_reasons.join("; ");
      } else {
        rebootEl.textContent = "No pending reboot";
      }

      const txCard = document.getElementById("pending-tx-card");
      if (status.pending_transaction) {
        const tx = status.pending_transaction;
        currentPendingTxId = tx.transaction_id || "";
        const startedMs = (tx.started_epoch_secs || 0) * 1000;
        pendingDeadlineMs = startedMs > 0 ? startedMs + (tx.timeout_secs || 30) * 1000 : 0;
        txCard.classList.remove("hidden");
        document.getElementById("tx-summary").textContent =
          "Profile '" + tx.target_profile + "' applied to runtime (tx: " +
          tx.transaction_id + ", timeout: " + tx.timeout_secs + "s). Confirm to persist to /etc.";
        updateCountdownBadge();
        if (!countdownTimer) {
          countdownTimer = setInterval(updateCountdownBadge, 1000);
        }
      } else {
        currentPendingTxId = "";
        pendingDeadlineMs = 0;
        if (countdownTimer) {
          clearInterval(countdownTimer);
          countdownTimer = null;
        }
        txCard.classList.add("hidden");
      }

      const sel = document.getElementById("profile-select");
      const prev = sel.value;
      sel.innerHTML = "";
      for (const p of profiles) {
        const opt = document.createElement("option");
        opt.value = p;
        opt.textContent = p;
        sel.appendChild(opt);
      }
      if (prev && profiles.includes(prev)) {
        sel.value = prev;
      } else if (status.active_profile && profiles.includes(status.active_profile)) {
        sel.value = status.active_profile;
      }

      const wizInh = document.getElementById("wiz-inherits");
      if (wizInh) {
        const prevInh = wizInh.value;
        wizInh.innerHTML = "";
        for (const p of profiles) {
          const opt = document.createElement("option");
          opt.value = p;
          opt.textContent = p;
          wizInh.appendChild(opt);
        }
        if (prevInh && profiles.includes(prevInh)) {
          wizInh.value = prevInh;
        } else if (profiles.includes("cis-workstation-l1")) {
          wizInh.value = "cis-workstation-l1";
        } else if (profiles.includes("base")) {
          wizInh.value = "base";
        }
      }

      const s = latestPosture.summary;
      document.getElementById("baseline-score").textContent =
        s.baseline_score !== null && s.baseline_score !== undefined ? s.baseline_score + " / 100" : "N/A";
      document.getElementById("profile-score").textContent =
        s.profile_score !== null && s.profile_score !== undefined ? s.profile_score + " / 100" : "N/A";
      document.getElementById("posture-counts").textContent =
        s.secured + " secured, " + s.expected + " expected, " + s.vulnerable + " vulnerable";

      renderPostureTable();
    } catch (err) {
      handleActionError("Failed communicating with secure-profiled", err);
    }
  }

  document.getElementById("btn-refresh").addEventListener("click", () => {
    clearBanner();
    resetClient();
    refreshAll();
  });

  document.getElementById("chk-only-vuln").addEventListener("change", renderPostureTable);

  document.getElementById("btn-drift-check").addEventListener("click", () => withButtonBusy("btn-drift-check", async () => {
    clearBanner();
    try {
      const proxy = await ensureManagerReady();
      const drifted = await proxy.TriggerDriftCheck();
      if (drifted > 0) {
        showBanner("Runtime configuration drift detected against active profile!", false, false);
      } else {
        showBanner("Runtime audit passed: 0 drift detected.", true, false);
      }
      await refreshAll();
    } catch (err) {
      handleActionError("Drift check failed", err);
    }
  }));

  document.getElementById("btn-preview-diff").addEventListener("click", () => withButtonBusy("btn-preview-diff", async () => {
    clearBanner();
    const target = document.getElementById("profile-select").value;
    try {
      const proxy = await ensureManagerReady();
      const diffRaw = await proxy.Diff(target);
      const items = JSON.parse(diffRaw);
      const box = document.getElementById("diff-container");
      const tbody = document.getElementById("diff-tbody");
      tbody.innerHTML = "";
      box.classList.remove("hidden");

      if (items.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 4;
        td.textContent = "System already matches '" + target + "'.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      for (const item of items) {
        const tr = document.createElement("tr");
        for (const val of [item.subsystem, item.key, item.current, item.target]) {
          const td = document.createElement("td");
          td.textContent = val;
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
    } catch (err) {
      handleActionError("Diff failed", err);
    }
  }));

  document.getElementById("btn-apply").addEventListener("click", () => withButtonBusy("btn-apply", async () => {
    clearBanner();
    const target = document.getElementById("profile-select").value;
    const timeout = SecureProfileOneWay.parseApplyTimeout(document.getElementById("timeout-input").value);
    if (timeout === null) {
      showBanner("Apply failed: Timeout must be a whole number between 5 and 3600 seconds.", false, false);
      return;
    }
    try {
      const proxy = await ensureManagerReady();
      const reviewRaw = await proxy.ReviewProfile(target);
      const selections = JSON.parse(reviewRaw);
      if (!confirmOneWayOverrides(selections, "Apply")) return;
      const txId = selections.length > 0
        ? await proxy.ApplyProfileWithOneWayAcknowledgment(target, timeout, true)
        : await proxy.ApplyProfile(target, timeout);
      showBanner("Applied runtime profile '" + target + "' (tx: " + txId + "). Confirm before timer expires.", true, false);
      await refreshAll();
    } catch (err) {
      handleActionError("Apply failed", err);
    }
  }));

  document.getElementById("btn-confirm").addEventListener("click", () => withButtonBusy("btn-confirm", async () => {
    clearBanner();
    try {
      const proxy = await ensureManagerReady();
      const active = await proxy.Confirm(currentPendingTxId);
      showBanner("Confirmed and persisted profile '" + active + "' to /etc.", true, false);
      await refreshAll();
    } catch (err) {
      handleActionError("Confirm failed", err);
    }
  }));

  document.getElementById("btn-rollback").addEventListener("click", () => withButtonBusy("btn-rollback", async () => {
    clearBanner();
    try {
      const proxy = await ensureManagerReady();
      const txId = await proxy.Rollback(currentPendingTxId);
      showBanner("Rolled back transaction " + txId + ".", true, false);
      await refreshAll();
    } catch (err) {
      handleActionError("Rollback failed", err);
    }
  }));

  function collectWizardSpec() {
    const name = document.getElementById("wiz-name").value.trim();
    const role = document.getElementById("wiz-role").value;
    const inherits = document.getElementById("wiz-inherits").value || "base";
    const zoneRaw = document.getElementById("wiz-zone").value.trim();
    const svcsRaw = document.getElementById("wiz-services").value.trim();
    const unitsRaw = document.getElementById("wiz-units").value.trim();
    const containers = document.getElementById("wiz-containers").checked;
    const sbRaw = document.getElementById("wiz-secure-boot").value;
    const secureBoot = sbRaw === "true" ? true : sbRaw === "false" ? false : null;

    return {
      name: name,
      role: role,
      inherits: inherits,
      firewall_zone: zoneRaw ? zoneRaw : null,
      open_services: svcsRaw ? svcsRaw.split(",").map(s => s.trim()).filter(Boolean) : null,
      containers_or_flatpak: containers,
      check_secure_boot: secureBoot,
      harden_units: unitsRaw ? unitsRaw.split(",").map(s => s.trim()).filter(Boolean) : [],
      unit_strictness: "balanced",
      probe_units: false,
      sysctl_overrides: Object.assign({}, selectedSysctlOverrides)
    };
  }

  function renderWizardCatalog() {
    const tbody = document.getElementById("wiz-cat-tbody");
    if (!tbody) return;
    const cat = (document.getElementById("wiz-cat-select") || { value: "all" }).value;
    const filtered = sysctlCatalog.filter(e => cat === "all" || e.category === cat);
    tbody.innerHTML = "";
    if (filtered.length === 0) {
      updateOneWayWarning();
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.textContent = sysctlCatalog.length === 0
        ? "Catalog not loaded yet. Click 'Load Catalog'."
        : "No entries in this category.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const entry of filtered) {
      const tr = document.createElement("tr");
      const tdUse = document.createElement("td");
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = Object.prototype.hasOwnProperty.call(selectedSysctlOverrides, entry.key);
      tdUse.appendChild(chk);

      const tdCat = document.createElement("td");
      tdCat.textContent = entry.category || "";

      const tdKey = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = entry.key;
      tdKey.appendChild(code);
      if (entry.one_way_lock) {
        const lock = document.createElement("span");
        lock.className = "badge badge-warn";
        lock.style.marginLeft = "0.35rem";
        lock.textContent = "ONE-WAY VALUE";
        tdKey.appendChild(lock);
      }

      const tdVal = document.createElement("td");
      const choices = Array.isArray(entry.choices) ? entry.choices : [];
      let valEl;
      if (choices.length > 0) {
        valEl = document.createElement("select");
        valEl.style.width = "auto";
        valEl.style.maxWidth = "220px";
        for (const ch of choices) {
          const opt = document.createElement("option");
          opt.value = String(ch.value);
          opt.textContent = ch.value + " — " + ch.label;
          valEl.appendChild(opt);
        }
      } else {
        valEl = document.createElement("input");
        valEl.type = "number";
        valEl.style.width = "90px";
      }
      valEl.value = chk.checked ? String(selectedSysctlOverrides[entry.key]) : String(entry.recommended || "0");
      tdVal.appendChild(valEl);

      const parseVal = () => {
        const raw = String(valEl.value || "").trim();
        if (!/^-?\d+$/.test(raw)) {
          showBanner("Invalid integer value '" + raw + "' for " + entry.key + ".", false, false);
          return null;
        }
        const n = Number(raw);
        if (!Number.isSafeInteger(n)) {
          showBanner("Value out of safe integer range for " + entry.key + ".", false, false);
          return null;
        }
        return n;
      };
      chk.addEventListener("change", () => {
        if (chk.checked) {
          const parsed = parseVal();
          if (parsed === null) {
            chk.checked = false;
            return;
          }
          selectedSysctlOverrides[entry.key] = parsed;
        } else {
          delete selectedSysctlOverrides[entry.key];
        }
        markWizardDirty();
      });
      valEl.addEventListener("change", () => {
        if (chk.checked) {
          const parsed = parseVal();
          if (parsed === null) {
            chk.checked = false;
            delete selectedSysctlOverrides[entry.key];
            return;
          }
          selectedSysctlOverrides[entry.key] = parsed;
          markWizardDirty();
        }
      });

      const tdDesc = document.createElement("td");
      tdDesc.textContent = entry.note ? entry.description + " (" + entry.note + ")" : (entry.description || "");

      tr.append(tdUse, tdCat, tdKey, tdVal, tdDesc);
      tbody.appendChild(tr);
    }
    updateOneWayWarning();
  }

  const btnLoadCat = document.getElementById("btn-wiz-load-cat");
  if (btnLoadCat) {
    btnLoadCat.addEventListener("click", () => withButtonBusy("btn-wiz-load-cat", async () => {
      clearBanner();
      try {
        const proxy = await ensureManagerReady();
        const raw = await proxy.GetSysctlCatalog();
        const parsed = JSON.parse(raw);
        sysctlCatalog = Array.isArray(parsed) ? parsed : [];
        renderWizardCatalog();
      } catch (err) {
        handleActionError("Failed loading sysctl catalog", err);
      }
    }));
  }
  const catSelect = document.getElementById("wiz-cat-select");
  if (catSelect) {
    catSelect.addEventListener("change", renderWizardCatalog);
  }

  document.getElementById("btn-wiz-preview").addEventListener("click", () => withButtonBusy("btn-wiz-preview", async () => {
    clearBanner();
    try {
      const proxy = await ensureManagerReady();
      const spec = collectWizardSpec();
      if (!spec.name) {
        showBanner("Please enter a profile name first.", false, false);
        return;
      }
      const raw = await proxy.SuggestWizardProfile(JSON.stringify(spec));
      const rep = JSON.parse(raw);
      document.getElementById("wiz-preview-box").classList.remove("hidden");
      document.getElementById("wiz-toml-output").value = rep.rendered_profile_toml;
      wizardPreviewDirty = false;
      wizardTomlDirty = false;
      updateOneWayWarning();
      const notesEl = document.getElementById("wiz-notes");
      notesEl.textContent = (rep.warnings.concat(rep.notes)).join(" | ");
      showBanner("Generated profile preview for '" + rep.name + "'. Review and click 'Save Profile to /etc'.", true, false);
    } catch (err) {
      handleActionError("Wizard preview failed", err);
    }
  }));

  document.getElementById("btn-wiz-save").addEventListener("click", () => withButtonBusy("btn-wiz-save", async () => {
    clearBanner();
    try {
      const proxy = await ensureManagerReady();
      const name = document.getElementById("wiz-name").value.trim();
      if (!name) {
        showBanner("Please enter a profile name first.", false, false);
        return;
      }
      let tomlText = document.getElementById("wiz-toml-output").value;
      if (!tomlText.trim() || (wizardPreviewDirty && !wizardTomlDirty)) {
        const spec = collectWizardSpec();
        const raw = await proxy.SuggestWizardProfile(JSON.stringify(spec));
        const rep = JSON.parse(raw);
        tomlText = rep.rendered_profile_toml;
        wizardPreviewDirty = false;
        wizardTomlDirty = false;
        document.getElementById("wiz-preview-box").classList.remove("hidden");
        document.getElementById("wiz-toml-output").value = tomlText;
        document.getElementById("wiz-notes").textContent =
          (rep.warnings.concat(rep.notes)).join(" | ");
        updateOneWayWarning();
      }
      const reviewRaw = await proxy.ReviewCustomProfile(name, tomlText);
      const selections = JSON.parse(reviewRaw);
      updateOneWayWarning(selections);
      if (!confirmOneWayOverrides(selections)) return;
      const sign = document.getElementById("wiz-sign").checked;
      const savedPath = selections.length > 0
        ? await proxy.SaveCustomProfileWithOneWayAcknowledgment(name, tomlText, sign, true)
        : await proxy.SaveCustomProfile(name, tomlText, sign);
      wizardTomlDirty = false;
      wizardPreviewDirty = false;
      showBanner("Saved custom profile '" + name + "' to " + savedPath + ".", true, false);
      await refreshAll();
    } catch (err) {
      handleActionError("Saving custom profile failed", err);
    }
  }));

  const tomlOutput = document.getElementById("wiz-toml-output");
  if (tomlOutput) {
    tomlOutput.addEventListener("input", () => {
      wizardTomlDirty = true;
      const warningEl = document.getElementById("wiz-one-way-warning");
      if (warningEl) {
        warningEl.textContent = "TOML changed — one-way review is required before Save.";
        warningEl.classList.remove("hidden");
      }
    });
  }

  for (const wid of ["wiz-name", "wiz-role", "wiz-inherits", "wiz-zone", "wiz-services", "wiz-units", "wiz-containers", "wiz-secure-boot"]) {
    const el = document.getElementById(wid);
    if (el) {
      el.addEventListener("change", markWizardDirty);
      el.addEventListener("input", markWizardDirty);
    }
  }
  resetClient();
  loadFirewallZones();
  if (!adminPerm || adminPerm.allowed !== null) {
    refreshAll();
  }
})();
}
