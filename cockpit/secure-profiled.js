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
    if (!listenersBound) {
      manager.addEventListener("DriftDetected", (_ev, profileName, count) => {
        showBanner("Drift detected on active profile '" + profileName + "' (" + count + " control(s)).", false, false);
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

  async function refreshAll() {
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
      const [profiles, statusRaw, postureRaw] = await Promise.all([
        proxy.ListProfiles(),
        proxy.GetStatus(),
        proxy.GetPosture()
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
    const timeout = parseInt(document.getElementById("timeout-input").value, 10) || 30;
    try {
      const proxy = await ensureManagerReady();
      const txId = await proxy.ApplyProfile(target, timeout);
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
    const secureBoot = document.getElementById("wiz-secure-boot").checked;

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
      probe_units: false
    };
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
      if (!tomlText.trim()) {
        const spec = collectWizardSpec();
        const raw = await proxy.SuggestWizardProfile(JSON.stringify(spec));
        const rep = JSON.parse(raw);
        tomlText = rep.rendered_profile_toml;
        document.getElementById("wiz-preview-box").classList.remove("hidden");
        document.getElementById("wiz-toml-output").value = tomlText;
      }
      const sign = document.getElementById("wiz-sign").checked;
      const savedPath = await proxy.SaveCustomProfile(name, tomlText, sign);
      showBanner("Saved custom profile '" + name + "' to " + savedPath + ".", true, false);
      await refreshAll();
    } catch (err) {
      handleActionError("Saving custom profile failed", err);
    }
  }));

  resetClient();
  refreshAll();
})();
