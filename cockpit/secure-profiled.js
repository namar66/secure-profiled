(function () {
  "use strict";

  const BUS_NAME = "io.github.namar66.SecureProfile1";
  const OBJ_PATH = "/io/github/namar66/SecureProfile1";
  const IFACE = "io.github.namar66.SecureProfile1.Manager";

  const dbus = cockpit.dbus(BUS_NAME, { superuser: "try" });
  const manager = dbus.proxy(IFACE, OBJ_PATH);

  let latestPosture = null;
  let currentPendingTxId = "";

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
    if (raw.indexOf("Not authorized by Polkit") !== -1 || raw.indexOf("AccessDenied") !== -1) {
      showBanner(
        prefix + ": Cockpit is in Limited Access mode. Click 'Enable Administrative Access' (or toggle Limited Access in the top bar) and retry.",
        false,
        true
      );
    } else {
      showBanner(prefix + ": " + raw, false, false);
    }
  }

  document.getElementById("btn-unlock-admin").addEventListener("click", () => {
    if (adminPerm && typeof adminPerm.trigger === "function") {
      adminPerm.trigger();
    } else {
      showBanner("Click 'Limited access' in Cockpit's top navigation bar to authenticate as administrator.", true, false);
    }
  });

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
    try {
      const [profiles, statusRaw, postureRaw] = await Promise.all([
        manager.ListProfiles(),
        manager.GetStatus(),
        manager.GetPosture()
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
        txCard.classList.remove("hidden");
        document.getElementById("tx-summary").textContent =
          "Profile '" + tx.target_profile + "' applied to runtime (tx: " +
          tx.transaction_id + ", timeout: " + tx.timeout_secs + "s). Confirm to persist to /etc.";
      } else {
        currentPendingTxId = "";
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

      const s = latestPosture.summary;
      document.getElementById("baseline-score").textContent =
        s.baseline_score !== null && s.baseline_score !== undefined ? s.baseline_score + " / 100" : "N/A";
      document.getElementById("profile-score").textContent =
        s.profile_score !== null && s.profile_score !== undefined ? s.profile_score + " / 100" : "N/A";
      document.getElementById("posture-counts").textContent =
        s.secured + " secured, " + s.expected + " expected, " + s.vulnerable + " vulnerable";

      renderPostureTable();
    } catch (err) {
      showBanner("Failed communicating with secure-profiled: " + (err.message || err), false);
    }
  }

  document.getElementById("btn-refresh").addEventListener("click", () => {
    clearBanner();
    refreshAll();
  });

  document.getElementById("chk-only-vuln").addEventListener("change", renderPostureTable);

  document.getElementById("btn-drift-check").addEventListener("click", async () => {
    clearBanner();
    try {
      const drifted = await manager.TriggerDriftCheck();
      if (drifted > 0) {
        showBanner("Runtime configuration drift detected against active profile!", false);
      } else {
        showBanner("Runtime audit passed: 0 drift detected.", true);
      }
      await refreshAll();
    } catch (err) {
      showBanner("Drift check failed: " + (err.message || err), false);
    }
  });

  document.getElementById("btn-preview-diff").addEventListener("click", async () => {
    clearBanner();
    const target = document.getElementById("profile-select").value;
    try {
      const diffRaw = await manager.Diff(target);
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
      showBanner("Diff failed: " + (err.message || err), false);
    }
  });

  document.getElementById("btn-apply").addEventListener("click", async () => {
    clearBanner();
    const target = document.getElementById("profile-select").value;
    const timeout = parseInt(document.getElementById("timeout-input").value, 10) || 30;
    try {
      const txId = await manager.ApplyProfile(target, timeout);
      showBanner("Applied runtime profile '" + target + "' (tx: " + txId + "). Confirm before timer expires.", true);
      await refreshAll();
    } catch (err) {
      handleActionError("Apply failed", err);
    }
  });

  document.getElementById("btn-confirm").addEventListener("click", async () => {
    clearBanner();
    try {
      const active = await manager.Confirm(currentPendingTxId);
      showBanner("Confirmed and persisted profile '" + active + "' to /etc.", true);
      await refreshAll();
    } catch (err) {
      handleActionError("Confirm failed", err);
    }
  });

  document.getElementById("btn-rollback").addEventListener("click", async () => {
    clearBanner();
    try {
      const txId = await manager.Rollback(currentPendingTxId);
      showBanner("Rolled back transaction " + txId + ".", true);
      await refreshAll();
    } catch (err) {
      handleActionError("Rollback failed", err);
    }
  });

  manager.addEventListener("DriftDetected", (_ev, profileName, count) => {
    showBanner("Drift detected on active profile '" + profileName + "' (" + count + " control(s)).", false);
    refreshAll();
  });

  manager.addEventListener("TransactionEvent", () => {
    refreshAll();
  });

  refreshAll();
})();
