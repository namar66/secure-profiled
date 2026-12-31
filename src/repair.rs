use crate::audit_log::{AuditActor, AuditLogger};
use crate::backends::firewalld::FirewalldBackend;
use crate::backends::sysctl::SYSCTL_KERNEL_MISSING;
use crate::backends::{
    atomic_write_synced_and_root, relabel_if_selinux, AuditItem, AuditStatus, SystemPaths,
};
use crate::profile::{Profile, ProfileLoader};
use crate::signing::SignaturePolicy;
use crate::transaction::{ActiveState, TransactionManager, TransactionPhase};
use crate::AppConfig;
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckHealth {
    Ok,
    Warn,
    Error,
    Missing,
    Orphaned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairFinding {
    pub component: String,
    pub status: CheckHealth,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairReport {
    pub state: CheckHealth,
    pub audit_log: CheckHealth,
    pub firewalld_manifest: CheckHealth,
    pub snapshots: Vec<String>,
    pub orphaned_tmp_files: Vec<String>,
    pub orphaned_dirty_markers: Vec<String>,
    pub orphaned_watchdogs: Vec<String>,
    pub signatures: CheckHealth,
    pub active_profile: Option<String>,
    pub recovery_required: Option<bool>,
    pub pending_transaction_id: Option<String>,
    pub repairable: bool,
    pub suggested_actions: Vec<String>,
    pub findings: Vec<RepairFinding>,
    pub actions_taken: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RepairOptions {
    pub fix_safe: bool,
    pub rebuild_state: bool,
    pub rebuild_firewalld_manifest: bool,
    pub exit_recovery: bool,
    pub force: bool,
}

impl RepairOptions {
    pub fn has_mutations(&self) -> bool {
        self.fix_safe || self.rebuild_state || self.rebuild_firewalld_manifest || self.exit_recovery
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct ReconstructedFirewallManifest {
    managed_zone: String,
    owned_runtime_services: Vec<String>,
    owned_permanent_services: Vec<String>,
    managed_services: Vec<String>,
    reconstructed: bool,
    ownership_verified: bool,
    reconstructed_at: u64,
}

fn signature_policy_rank(policy: SignaturePolicy) -> u8 {
    match policy {
        SignaturePolicy::Off => 0,
        SignaturePolicy::Warn => 1,
        SignaturePolicy::Enforce => 2,
    }
}

pub(crate) fn stricter_signature_policy(a: SignaturePolicy, b: SignaturePolicy) -> SignaturePolicy {
    if signature_policy_rank(a) >= signature_policy_rank(b) {
        a
    } else {
        b
    }
}

/// Splits non-passing audit items into `(drifted, unsupported)`.
/// A sysctl key that the running kernel does not expose (`SYSCTL_KERNEL_MISSING`,
/// e.g. `net.mptcp.enabled` without `CONFIG_MPTCP`) is excluded from `unsupported`
/// so it does not keep recovery markers or idempotent `--auto-confirm` stuck forever.
pub fn partition_unverified_audit_items(items: &[AuditItem]) -> (Vec<String>, Vec<String>) {
    let mut drifted = Vec::new();
    let mut unsupported = Vec::new();
    for item in items {
        let label = format!("{}:{}", item.subsystem, item.key);
        match item.status {
            AuditStatus::Pass => {}
            AuditStatus::Drift => drifted.push(label),
            AuditStatus::Unsupported => {
                if !(item.subsystem == "sysctl" && item.actual == SYSCTL_KERNEL_MISSING) {
                    unsupported.push(label);
                }
            }
        }
    }
    (drifted, unsupported)
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn acquire_state_lock(state_dir: &Path, dry_run_root: Option<&Path>) -> Result<File> {
    crate::dry_run::create_dir_all_with_root(dry_run_root, state_dir)
        .with_context(|| format!("Failed creating state directory {}", state_dir.display()))?;
    let lock_path = state_dir.join("state.lock");
    let file = crate::dry_run::create_lock_with_root(dry_run_root, &lock_path, 0o600)
        .with_context(|| format!("Failed opening state lock {}", lock_path.display()))?;
    file.lock_exclusive()
        .with_context(|| "Failed acquiring exclusive state lock")?;
    Ok(file)
}

fn parse_managed_profile_header(content: &str) -> Option<String> {
    for line in content.lines().take(5) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("# Managed by secure-profiled (profile:") {
            if let Some(name) = rest.strip_suffix(')') {
                let clean = name.trim();
                if ProfileLoader::validate_profile_name(clean).is_ok() {
                    return Some(clean.to_string());
                }
            }
        }
    }
    None
}

/// Discovers the profile name recorded in `/etc` managed drop-ins (sysctl, resolved, or unit drop-ins).
pub fn detect_profile_from_etc(etc_root: &Path) -> Result<Option<String>> {
    let mut found: BTreeSet<String> = BTreeSet::new();

    for rel in [
        "sysctl.d/80-secure-profiled-managed.conf",
        "systemd/resolved.conf.d/80-secure-profiled-managed.conf",
    ] {
        let p = etc_root.join(rel);
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Some(name) = parse_managed_profile_header(&raw) {
                found.insert(name);
            }
        }
    }

    let sys_dir = etc_root.join("systemd/system");
    if let Ok(entries) = fs::read_dir(&sys_dir) {
        for entry in entries.flatten() {
            let dir = entry.path();
            if dir.is_dir()
                && dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.ends_with(".d"))
            {
                let dropin = dir.join("80-secure-profiled-managed.conf");
                if let Ok(raw) = fs::read_to_string(&dropin) {
                    if let Some(name) = parse_managed_profile_header(&raw) {
                        found.insert(name);
                    }
                }
            }
        }
    }

    if found.len() > 1 {
        let names: Vec<String> = found.into_iter().collect();
        bail!(
            "Conflicting managed drop-in headers found in /etc ({}); clean up stale drop-ins before rebuilding state",
            names.join(", ")
        );
    }

    Ok(found.into_iter().next())
}

fn find_stale_tmp_files(state_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(state_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                if name.contains(".tmp.") || name.ends_with(".tmp") {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StateFileStatus {
    Regular,
    Missing,
    Invalid(String),
}

fn inspect_state_file(state_path: &Path) -> StateFileStatus {
    match fs::symlink_metadata(state_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                StateFileStatus::Invalid(format!(
                    "{} is a symlink (refusing symlinked or dangling state file)",
                    state_path.display()
                ))
            } else if !meta.file_type().is_file() {
                StateFileStatus::Invalid(format!("{} is not a regular file", state_path.display()))
            } else {
                StateFileStatus::Regular
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => StateFileStatus::Missing,
        Err(e) => {
            StateFileStatus::Invalid(format!("failed inspecting {}: {}", state_path.display(), e))
        }
    }
}

fn load_state_checked(
    state_path: &Path,
    tx_mgr: &TransactionManager,
) -> (StateFileStatus, Result<ActiveState>) {
    let status = inspect_state_file(state_path);
    let res = match &status {
        StateFileStatus::Regular => tx_mgr.load_state(),
        StateFileStatus::Missing => Ok(ActiveState::default()),
        StateFileStatus::Invalid(reason) => Err(anyhow::anyhow!("{}", reason)),
    };
    (status, res)
}

fn find_orphaned_watchdogs(run_root: &Path, active_tx_id: Option<&str>) -> Result<Vec<String>> {
    let mut units = Vec::new();
    for sub in ["systemd/system", "systemd/transient"] {
        let dir = run_root.join(sub);
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Failed inspecting watchdog directory {}", dir.display())
                });
            }
        };
        for entry_res in entries {
            let entry = entry_res.with_context(|| {
                format!(
                    "Failed reading watchdog directory entry in {}",
                    dir.display()
                )
            })?;
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !name.starts_with("secure-profile-rollback-") {
                continue;
            }
            if !(name.ends_with(".timer") || name.ends_with(".service")) {
                continue;
            }
            let belongs_to_active = active_tx_id.is_some_and(|tx| {
                name == format!("secure-profile-rollback-{}.timer", tx)
                    || name == format!("secure-profile-rollback-{}.service", tx)
                    || name == format!("secure-profile-rollback-{}-confirm.timer", tx)
                    || name == format!("secure-profile-rollback-{}-confirm.service", tx)
            });
            if !belongs_to_active && !units.contains(&name) {
                units.push(name);
            }
        }
    }
    units.sort();
    Ok(units)
}

fn preflight_mutating_repair(
    cfg: &AppConfig,
    tx_mgr: &TransactionManager,
    opts: &RepairOptions,
) -> Result<(StateFileStatus, Result<ActiveState>)> {
    let state_path = cfg.state_dir.join("state.json");
    let (state_status, initial_state_res) = load_state_checked(&state_path, tx_mgr);
    let all_watchdogs = find_orphaned_watchdogs(&cfg.run_root, None).with_context(|| {
        "Refusing mutating repair because rollback watchdog units in /run/systemd could not be inspected"
    })?;

    if let StateFileStatus::Invalid(ref reason) = state_status {
        bail!(
            "Refusing mutating repair because {}; resolve manually before repairing",
            reason
        );
    }

    if state_status == StateFileStatus::Missing && !all_watchdogs.is_empty() {
        bail!(
            "Refusing mutating repair because {} is missing while rollback watchdog unit(s) ({}) exist in /run/systemd; wait for rollback or inspect manually",
            state_path.display(),
            all_watchdogs.join(", ")
        );
    }

    if let Ok(ref st) = initial_state_res {
        if let Some(ref pending) = st.pending_transaction {
            let recovery_exit_only = opts.exit_recovery
                && !opts.fix_safe
                && !opts.rebuild_state
                && !opts.rebuild_firewalld_manifest
                && !opts.force
                && st.recovery_required
                && pending.phase == TransactionPhase::RecoveryRequired;
            if !recovery_exit_only {
                if pending.phase == TransactionPhase::RecoveryRequired {
                    bail!(
                        "Refusing mutating repair while transaction '{}' (target '{}') is RecoveryRequired; run 'secureprofilectl rollback' first, or use only '--exit-recovery'",
                        pending.transaction_id,
                        pending.target_profile
                    );
                }
                bail!(
                    "Refusing mutating repair while transaction '{}' (target '{}') is active; run 'secureprofilectl confirm' or 'secureprofilectl rollback' first",
                    pending.transaction_id,
                    pending.target_profile
                );
            }
        }
    } else if !all_watchdogs.is_empty() {
        bail!(
            "Refusing mutating repair because state.json is unreadable while rollback watchdog unit(s) ({}) exist in /run/systemd; wait for rollback or inspect manually",
            all_watchdogs.join(", ")
        );
    }

    Ok((state_status, initial_state_res))
}

fn cleanup_stale_pending_dropins(run_root: &Path, dry_run_root: Option<&Path>) -> Result<usize> {
    let mut removed = 0usize;
    for rel in [
        "sysctl.d/85-secure-profiled-pending.conf",
        "systemd/resolved.conf.d/85-secure-profiled-pending.conf",
    ] {
        let pending = run_root.join(rel);
        if pending.exists() {
            crate::dry_run::remove_file_with_root(dry_run_root, &pending).with_context(|| {
                format!(
                    "Failed removing stale pending drop-in {}",
                    pending.display()
                )
            })?;
            removed += 1;
        }
    }
    let sys_dir = run_root.join("systemd/system");
    if let Ok(entries) = fs::read_dir(&sys_dir) {
        for entry in entries.flatten() {
            let dir = entry.path();
            if dir.is_dir()
                && dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.ends_with(".d"))
            {
                let p = dir.join("85-secure-profiled-pending.conf");
                if p.exists() {
                    crate::dry_run::remove_file_with_root(dry_run_root, &p).with_context(|| {
                        format!("Failed removing stale pending drop-in {}", p.display())
                    })?;
                    removed += 1;
                    crate::dry_run::remove_dir_with_root(dry_run_root, &dir).ok();
                }
            }
        }
    }
    Ok(removed)
}

fn check_audit_journal(logger: &AuditLogger) -> (CheckHealth, String, Option<String>) {
    let log_path = logger.log_path();
    let bak_path = logger.backup_log_path();

    match fs::read_to_string(&log_path) {
        Ok(raw) => {
            let mut malformed = 0usize;
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if serde_json::from_str::<serde_json::Value>(trimmed).is_err() {
                    malformed += 1;
                }
            }
            if malformed > 0 {
                (
                    CheckHealth::Warn,
                    format!("audit.jsonl contains {} malformed JSON line(s)", malformed),
                    None,
                )
            } else {
                (CheckHealth::Ok, "audit journal valid".to_string(), None)
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if bak_path.exists() {
                (
                    CheckHealth::Missing,
                    "audit.jsonl.1 exists but audit.jsonl is missing".to_string(),
                    Some("sudo secureprofilectl --offline repair --fix-safe".to_string()),
                )
            } else {
                (
                    CheckHealth::Ok,
                    "audit journal not yet created (no mutations recorded)".to_string(),
                    None,
                )
            }
        }
        Err(e) => (
            CheckHealth::Error,
            format!("Failed reading audit.jsonl: {}", e),
            None,
        ),
    }
}

fn check_firewalld_manifest(
    paths: &SystemPaths,
    active_profile: Option<&Profile>,
) -> (CheckHealth, String, Option<String>) {
    let manifest_path = FirewalldBackend::manifest_path(paths);
    let needs_fw = active_profile.is_some_and(|p| {
        p.network.firewall.required
            || p.network.firewall.default_zone.is_some()
            || !p.network.firewall.open_services.is_empty()
    });

    match fs::read_to_string(&manifest_path) {
        Ok(raw) => match FirewalldBackend::validate_manifest_json(&raw) {
            Ok(warnings) => {
                let zone = serde_json::from_str::<serde_json::Value>(&raw)
                    .ok()
                    .and_then(|v| {
                        v.get("managed_zone")
                            .and_then(|z| z.as_str())
                            .map(str::to_string)
                    })
                    .unwrap_or_default();
                if zone.is_empty() && needs_fw {
                    (
                        CheckHealth::Warn,
                        "firewalld-owned.json has empty managed_zone".to_string(),
                        Some(
                            "sudo secureprofilectl --offline repair --rebuild-firewalld-manifest"
                                .to_string(),
                        ),
                    )
                } else if !warnings.is_empty() {
                    (
                        CheckHealth::Warn,
                        format!(
                            "firewalld-owned.json valid with warnings: {}",
                            warnings.join("; ")
                        ),
                        Some(
                            "sudo secureprofilectl --offline repair --rebuild-firewalld-manifest"
                                .to_string(),
                        ),
                    )
                } else {
                    (
                        CheckHealth::Ok,
                        "firewalld-owned.json valid".to_string(),
                        None,
                    )
                }
            }
            Err(e) => (
                CheckHealth::Error,
                format!("firewalld-owned.json is invalid/corrupted: {}", e),
                Some(
                    "sudo secureprofilectl --offline repair --rebuild-firewalld-manifest"
                        .to_string(),
                ),
            ),
        },
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if needs_fw {
                (
                    CheckHealth::Missing,
                    "firewalld-owned.json missing while active profile manages firewalld"
                        .to_string(),
                    Some(
                        "sudo secureprofilectl --offline repair --rebuild-firewalld-manifest"
                            .to_string(),
                    ),
                )
            } else {
                (
                    CheckHealth::Ok,
                    "firewalld-owned.json not needed (no firewalld policy active)".to_string(),
                    None,
                )
            }
        }
        Err(e) => (
            CheckHealth::Error,
            format!("Failed reading firewalld-owned.json: {}", e),
            None,
        ),
    }
}

pub async fn run_repair(
    cfg: &AppConfig,
    tx_mgr: &TransactionManager,
    paths: &SystemPaths,
    opts: &RepairOptions,
) -> Result<RepairReport> {
    if !opts.has_mutations() {
        return scan_repair_state(cfg, tx_mgr, paths, Vec::new()).await;
    }

    paths.validate_dry_run_roots()?;
    // TX-08: preflight before acquiring state.lock so refused mutating repair never creates
    // state_dir or state.lock on disk, then re-verify under the exclusive lock against races.
    let (_pre_status, _pre_state_res) = preflight_mutating_repair(cfg, tx_mgr, opts)?;
    let _lock = acquire_state_lock(&cfg.state_dir, cfg.dry_run_root_opt())?;
    let (state_status, initial_state_res) = preflight_mutating_repair(cfg, tx_mgr, opts)?;

    let actor = AuditActor::current_process_async("offline-cli").await;
    let mut actions_taken = Vec::new();

    let effective_initial_sig_policy = match initial_state_res
        .as_ref()
        .ok()
        .and_then(|s| s.signature_policy)
    {
        Some(prev_pol) => stricter_signature_policy(prev_pol, cfg.signature_policy),
        None => cfg.signature_policy,
    };
    let loader = crate::build_loader_with_policy(cfg, effective_initial_sig_policy);

    // 1. `--fix-safe`: remove harmless leftovers without altering system security policy
    if opts.fix_safe {
        let logger = tx_mgr.audit_logger();
        if !logger.log_path().exists() && logger.backup_log_path().exists() {
            logger.try_append(
                &actor,
                "repair_fix_safe",
                "<system>",
                None,
                "success",
                Some("Recreated missing audit.jsonl alongside existing audit.jsonl.1".to_string()),
            )?;
            actions_taken.push("Recreated missing audit.jsonl".to_string());
        }

        for tmp in find_stale_tmp_files(&cfg.state_dir) {
            if crate::dry_run::remove_file_with_root(paths.dry_run_root_opt(), &tmp).is_ok() {
                actions_taken.push(format!("Removed stale temporary file {}", tmp.display()));
            }
        }

        if let Ok(ref st) = initial_state_res {
            let active_tx = st
                .pending_transaction
                .as_ref()
                .map(|p| p.transaction_id.as_str());
            let mut removed_watchdogs = 0usize;
            for unit in find_orphaned_watchdogs(&cfg.run_root, active_tx)? {
                if paths.dry_run_mode {
                    actions_taken.push(format!(
                        "Dry-run: skipped removing orphaned watchdog unit {}",
                        unit
                    ));
                    continue;
                }
                // Fail closed: if ActiveState cannot be queried or is missing, assume the timer
                // may be loaded and try to stop it before removing its unit file.
                let may_be_active = match paths
                    .ops
                    .query_unit_properties(&unit, &["ActiveState"])
                    .await
                {
                    Ok(props) => match props.get("ActiveState").map(String::as_str) {
                        Some(state) if !state.is_empty() => {
                            matches!(
                                state,
                                "active" | "activating" | "reloading" | "deactivating"
                            )
                        }
                        _ => true,
                    },
                    Err(_) => true,
                };
                if may_be_active {
                    paths
                        .ops
                        .run_systemctl(&["stop", &unit])
                        .await
                        .with_context(|| {
                            format!("Failed stopping orphaned watchdog unit '{}'", unit)
                        })?;
                }
                for sub in ["systemd/system", "systemd/transient"] {
                    let p = cfg.run_root.join(sub).join(&unit);
                    if p.exists() {
                        crate::dry_run::remove_file_with_root(paths.dry_run_root_opt(), &p)
                            .with_context(|| {
                                format!("Failed removing orphaned watchdog unit {}", p.display())
                            })?;
                        removed_watchdogs += 1;
                    }
                }
                actions_taken.push(format!("Removed orphaned watchdog unit {}", unit));
            }

            // When a transaction is in flight the block below is skipped, but removed watchdog
            // unit files still require daemon-reload so systemd forgets them.
            if removed_watchdogs > 0 && active_tx.is_some() && !paths.dry_run_mode {
                paths
                    .ops
                    .run_systemctl(&["daemon-reload"])
                    .await
                    .context("systemd daemon-reload failed during repair --fix-safe")?;
            }

            if active_tx.is_none() {
                if paths.dry_run_mode {
                    let has_dirty = ["units-dirty.json", "resolved-dirty.flag"]
                        .iter()
                        .any(|m| cfg.state_dir.join(m).exists());
                    if has_dirty {
                        actions_taken.push(
                            "Dry-run: skipped removing stale /run drop-ins and dirty markers"
                                .to_string(),
                        );
                    }
                } else {
                    let removed_pending =
                        cleanup_stale_pending_dropins(&cfg.run_root, cfg.dry_run_root_opt())?;
                    if removed_pending > 0 || removed_watchdogs > 0 {
                        paths
                            .ops
                            .run_systemctl(&["daemon-reload"])
                            .await
                            .context("systemd daemon-reload failed during repair --fix-safe")?;
                    }
                    if removed_pending > 0 {
                        actions_taken.push(format!(
                            "Removed {} stale /run pending drop-in(s)",
                            removed_pending
                        ));
                    }

                    let present_markers: Vec<&str> = ["units-dirty.json", "resolved-dirty.flag"]
                        .into_iter()
                        .filter(|m| cfg.state_dir.join(m).exists())
                        .collect();
                    if !present_markers.is_empty() {
                        let clean_audit_reason = match st.active_profile.as_deref() {
                            None => Err("no active profile recorded in state.json".to_string()),
                            Some(active_name) => match loader.load_resolved(active_name) {
                                Err(e) => Err(format!(
                                    "failed loading active profile '{}': {}",
                                    active_name, e
                                )),
                                Ok((profile, _, _)) => match tx_mgr.audit(&profile).await {
                                    Err(e) => Err(format!(
                                        "live audit failed for '{}': {}",
                                        active_name, e
                                    )),
                                    Ok(items) => {
                                        let (drifted, unsupported) =
                                            partition_unverified_audit_items(&items);
                                        if drifted.is_empty() && unsupported.is_empty() {
                                            Ok(())
                                        } else {
                                            let mut parts = Vec::new();
                                            if !drifted.is_empty() {
                                                parts.push(format!(
                                                    "drift in {}",
                                                    drifted.join(", ")
                                                ));
                                            }
                                            if !unsupported.is_empty() {
                                                parts.push(format!(
                                                    "unverified/unsupported {}",
                                                    unsupported.join(", ")
                                                ));
                                            }
                                            Err(format!(
                                                "live system is not fully verified ({})",
                                                parts.join("; ")
                                            ))
                                        }
                                    }
                                },
                            },
                        };

                        match clean_audit_reason {
                            Ok(()) => {
                                for marker in present_markers {
                                    let mp = cfg.state_dir.join(marker);
                                    crate::dry_run::remove_file_with_root(
                                        paths.dry_run_root_opt(),
                                        &mp,
                                    )
                                    .with_context(|| {
                                        format!(
                                            "Failed removing orphaned dirty marker {}",
                                            mp.display()
                                        )
                                    })?;
                                    actions_taken
                                        .push(format!("Removed orphaned dirty marker {}", marker));
                                }
                            }
                            Err(why) => {
                                actions_taken.push(format!(
                                    "Kept dirty marker(s) {} because live compliance could not be confirmed ({})",
                                    present_markers.join(", "),
                                    why
                                ));
                            }
                        }
                    }
                }
            }
        }

        if !actions_taken.is_empty() {
            tx_mgr.audit_logger().append(
                &actor,
                "repair_fix_safe",
                "<system>",
                None,
                "success",
                Some(actions_taken.join("; ")),
            );
        }
    }

    // 2. `--rebuild-state`: reconstruct state.json from /etc managed drop-ins and verify signatures
    if opts.rebuild_state {
        let state_path = cfg.state_dir.join("state.json");
        if matches!(state_status, StateFileStatus::Regular)
            && initial_state_res.is_ok()
            && !opts.force
        {
            bail!(
                "Refusing to overwrite valid existing {} without --force",
                state_path.display()
            );
        }
        let detected_name = detect_profile_from_etc(&cfg.etc_root)?.ok_or_else(|| {
            anyhow::anyhow!(
                "Cannot rebuild state.json: no '# Managed by secure-profiled (profile: ...)' drop-in found under {}",
                cfg.etc_root.display()
            )
        })?;
        let existing = initial_state_res.as_ref().ok();
        let effective_sig_policy = match existing.and_then(|s| s.signature_policy) {
            Some(prev_pol) => stricter_signature_policy(prev_pol, cfg.signature_policy),
            None => cfg.signature_policy,
        };
        // SEC-07: load and verify with the stricter of stored state.signature_policy and CLI cfg
        let rebuild_loader = crate::build_loader_with_policy(cfg, effective_sig_policy);
        let (profile, _canonical, sha256) = rebuild_loader
            .load_resolved(&detected_name)
            .with_context(|| {
                format!(
                    "Cannot rebuild state.json: profile '{}' failed loading or signature verification",
                    detected_name
                )
            })?;

        let audit_items = tx_mgr.audit(&profile).await?;
        let (drifted, unsupported) = partition_unverified_audit_items(&audit_items);

        let (recovery_required, recovery_reason) = if !drifted.is_empty() || !unsupported.is_empty()
        {
            let mut parts = Vec::new();
            if !drifted.is_empty() {
                parts.push(format!("drift in: {}", drifted.join(", ")));
            }
            if !unsupported.is_empty() {
                parts.push(format!(
                    "unverified/unsupported: {}",
                    unsupported.join(", ")
                ));
            }
            (
                true,
                Some(format!(
                    "Reconstructed state.json for '{}', {}",
                    detected_name,
                    parts.join("; ")
                )),
            )
        } else {
            (false, None)
        };

        let rebuilt = ActiveState {
            active_profile: Some(detected_name.clone()),
            profile_sha256: Some(sha256),
            pending_transaction: None,
            last_transaction: existing.and_then(|s| s.last_transaction.clone()),
            recovery_required,
            recovery_reason,
            pending_reboot: existing.map(|s| s.pending_reboot).unwrap_or(false),
            pending_reboot_reasons: existing
                .map(|s| s.pending_reboot_reasons.clone())
                .unwrap_or_default(),
            pending_reboot_boot_id: existing.and_then(|s| s.pending_reboot_boot_id.clone()),
            signature_policy: Some(effective_sig_policy),
        };

        crate::dry_run::create_dir_all_with_root(
            paths.dry_run_root_opt(),
            cfg.state_dir.join("snapshots"),
        )?;
        atomic_write_synced_and_root(
            &state_path,
            &serde_json::to_string_pretty(&rebuilt)?,
            paths.dry_run_root_opt(),
        )?;
        let sig_note = if effective_sig_policy != SignaturePolicy::Enforce {
            format!(
                "; warning: signature_policy={} did not enforce signatures during rebuild",
                effective_sig_policy
            )
        } else {
            String::new()
        };
        let msg = format!(
            "Rebuilt state.json for profile '{}' (recovery_required={}, signature_policy={}{})",
            detected_name, recovery_required, effective_sig_policy, sig_note
        );
        tx_mgr.audit_logger().append(
            &actor,
            "repair_rebuild_state",
            &detected_name,
            None,
            "success",
            Some(msg.clone()),
        );
        actions_taken.push(msg);
    }

    // 3. `--rebuild-firewalld-manifest`: reconstruct firewalld-owned.json conservatively
    if opts.rebuild_firewalld_manifest {
        let state = tx_mgr.load_state().with_context(|| {
            "Cannot rebuild firewalld manifest: state.json is missing or invalid (run --rebuild-state first)"
        })?;
        let Some(active_name) = state.active_profile.as_deref() else {
            bail!("Cannot rebuild firewalld manifest: no active profile is set");
        };
        let effective_fw_sig_policy = match state.signature_policy {
            Some(prev_pol) => stricter_signature_policy(prev_pol, cfg.signature_policy),
            None => cfg.signature_policy,
        };
        let fw_loader = crate::build_loader_with_policy(cfg, effective_fw_sig_policy);
        let (profile, _, _) = fw_loader.load_resolved(active_name)?;
        let zone = if let Some(ref z) = profile.network.firewall.default_zone {
            z.clone()
        } else if !paths.dry_run_mode {
            paths.ops.firewalld_default_zone().await.with_context(|| {
                "Cannot rebuild firewalld manifest: failed querying active firewalld default zone"
            })?
        } else {
            "public".to_string()
        };

        let mut required_svcs: BTreeSet<String> = profile
            .network
            .firewall
            .open_services
            .iter()
            .cloned()
            .collect();
        if profile.network.firewall.preserve_ssh {
            required_svcs.insert("ssh".to_string());
        }
        if profile.network.firewall.preserve_cockpit {
            required_svcs.insert("cockpit".to_string());
        }

        let live_svcs: Vec<String> = if paths.dry_run_mode {
            required_svcs.iter().cloned().collect()
        } else {
            paths
                .ops
                .firewalld_runtime_services(&zone)
                .await
                .with_context(|| {
                    format!(
                        "Cannot rebuild firewalld manifest: failed querying runtime services in zone '{}'",
                        zone
                    )
                })?
        };

        let managed_services: Vec<String> = required_svcs
            .into_iter()
            .filter(|s| live_svcs.contains(s))
            .collect();

        // Reconstructing from live firewalld cannot prove who originally enabled a service.
        // Leave both `owned_runtime_services` and `owned_permanent_services` empty and mark
        // `ownership_verified = false` so preexisting admin rules are never deleted on switch.
        let manifest = ReconstructedFirewallManifest {
            managed_zone: zone.clone(),
            owned_runtime_services: Vec::new(),
            owned_permanent_services: Vec::new(),
            managed_services,
            reconstructed: true,
            ownership_verified: false,
            reconstructed_at: now_epoch_secs(),
        };

        let manifest_path = FirewalldBackend::manifest_path(paths);
        atomic_write_synced_and_root(
            &manifest_path,
            &serde_json::to_string_pretty(&manifest)?,
            paths.dry_run_root_opt(),
        )?;
        relabel_if_selinux(paths, &manifest_path).await;
        tx_mgr.audit_logger().append(
            &actor,
            "repair_rebuild_firewalld_manifest",
            active_name,
            None,
            "success",
            Some(format!(
                "Reconstructed firewalld-owned.json for zone '{}'",
                zone
            )),
        );
        actions_taken.push(format!(
            "Reconstructed firewalld-owned.json for zone '{}' (reconstructed=true, ownership_verified=false)",
            zone
        ));
    }

    // 4. `--exit-recovery`: clear recovery state ONLY when profile, signatures, and live audit pass
    if opts.exit_recovery {
        let mut state = tx_mgr
            .load_state()
            .with_context(|| "Cannot exit recovery: state.json is unreadable or corrupted")?;
        if !state.recovery_required {
            actions_taken.push("recovery_required was already false".to_string());
        } else {
            let pending_tx_id = state
                .pending_transaction
                .as_ref()
                .map(|pending| pending.transaction_id.clone());
            if state
                .pending_transaction
                .as_ref()
                .is_some_and(|pending| pending.phase != TransactionPhase::RecoveryRequired)
            {
                bail!("Refusing to exit recovery with a transaction that is not RecoveryRequired");
            }
            let Some(active_name) = state.active_profile.clone() else {
                if let Some(tx_id) = pending_tx_id.as_deref() {
                    bail!(
                        "Cannot exit recovery for transaction '{tx_id}' because no previously active profile exists; run 'secureprofilectl rollback --transaction {tx_id}' and resolve any rollback errors manually"
                    );
                }
                bail!("Cannot exit recovery: no active profile configured");
            };
            // SEC-07: never weaken stored state.signature_policy when exiting recovery offline
            let effective_sig_policy = match state.signature_policy {
                Some(prev_pol) => stricter_signature_policy(prev_pol, cfg.signature_policy),
                None => cfg.signature_policy,
            };
            let exit_loader = crate::build_loader_with_policy(cfg, effective_sig_policy);
            let (profile, _, _) = exit_loader.load_resolved(&active_name).with_context(|| {
                format!(
                    "Cannot exit recovery: active profile '{}' failed validation or signature check",
                    active_name
                )
            })?;
            let audit_items = tx_mgr.audit(&profile).await?;
            let (drifted, unsupported) = partition_unverified_audit_items(&audit_items);
            if !drifted.is_empty() {
                bail!(
                    "Refusing to exit recovery: live system still has {} drifted control(s): {}",
                    drifted.len(),
                    drifted.join(", ")
                );
            }

            let unsupported_note = if unsupported.is_empty() {
                String::new()
            } else {
                format!(
                    " (allowed with {} unsupported control(s): {})",
                    unsupported.len(),
                    unsupported.join(", ")
                )
            };

            if let Some(tx_id) = pending_tx_id.as_deref() {
                tx_mgr
                    .cleanup_recovery_watchdog(tx_id)
                    .await
                    .with_context(|| {
                        format!("Cannot exit recovery: watchdog cleanup failed for '{tx_id}'")
                    })?;
            }
            state.pending_transaction = None;
            state.recovery_required = false;
            state.recovery_reason = None;
            state.signature_policy = Some(effective_sig_policy);
            atomic_write_synced_and_root(
                &cfg.state_dir.join("state.json"),
                &serde_json::to_string_pretty(&state)?,
                paths.dry_run_root_opt(),
            )?;
            let pending_note = pending_tx_id
                .as_deref()
                .map(|tx_id| format!(" and pending transaction '{tx_id}'"))
                .unwrap_or_default();
            tx_mgr.audit_logger().append(
                &actor,
                "repair_exit_recovery",
                &active_name,
                pending_tx_id.as_deref(),
                "success",
                Some(format!(
                    "Cleared recovery_required{} after passing profile signature and live audit checks{}",
                    pending_note, unsupported_note
                )),
            );
            actions_taken.push(format!(
                "Cleared recovery_required{} for verified profile '{}'{}",
                pending_note, active_name, unsupported_note
            ));
        }
    }

    // Final non-destructive diagnostic scan (always runs to produce the report)
    scan_repair_state(cfg, tx_mgr, paths, actions_taken).await
}

async fn scan_repair_state(
    cfg: &AppConfig,
    tx_mgr: &TransactionManager,
    paths: &SystemPaths,
    actions_taken: Vec<String>,
) -> Result<RepairReport> {
    let mut findings = Vec::new();
    let mut suggested_actions: Vec<String> = Vec::new();
    let mut add_suggestion = |cmd: &str| {
        if !suggested_actions.iter().any(|s| s == cmd) {
            suggested_actions.push(cmd.to_string());
        }
    };

    // 1. state.json check
    let state_path = cfg.state_dir.join("state.json");
    let (_state_status, state_res) = load_state_checked(&state_path, tx_mgr);
    let (state_health, state_opt) = match state_res {
        Ok(st) => {
            if st.recovery_required {
                findings.push(RepairFinding {
                    component: "state".to_string(),
                    status: CheckHealth::Warn,
                    message: format!(
                        "state.json valid, but recovery_required=true ({})",
                        st.recovery_reason.as_deref().unwrap_or("unspecified")
                    ),
                    suggested_action: Some(
                        "sudo secureprofilectl --offline repair --exit-recovery".to_string(),
                    ),
                });
                add_suggestion("sudo secureprofilectl --offline repair --exit-recovery");
            } else {
                findings.push(RepairFinding {
                    component: "state".to_string(),
                    status: CheckHealth::Ok,
                    message: "state.json valid".to_string(),
                    suggested_action: None,
                });
            }
            (CheckHealth::Ok, Some(st))
        }
        Err(e) => {
            let msg = e.to_string();
            let is_perm = msg.to_ascii_lowercase().contains("permission denied")
                || msg.contains("os error 13");
            if is_perm {
                findings.push(RepairFinding {
                    component: "state".to_string(),
                    status: CheckHealth::Error,
                    message: format!("state.json unreadable due to permissions: {}", msg),
                    suggested_action: Some("sudo secureprofilectl repair".to_string()),
                });
                add_suggestion("sudo secureprofilectl repair");
            } else {
                findings.push(RepairFinding {
                    component: "state".to_string(),
                    status: CheckHealth::Error,
                    message: format!("state.json invalid or unreadable: {}", msg),
                    suggested_action: Some(
                        "sudo secureprofilectl --offline repair --rebuild-state".to_string(),
                    ),
                });
                add_suggestion("sudo secureprofilectl --offline repair --rebuild-state");
            }
            (CheckHealth::Error, None)
        }
    };

    // 2. audit.jsonl check
    let (audit_health, audit_msg, audit_sug) = check_audit_journal(&tx_mgr.audit_logger());
    if let Some(ref s) = audit_sug {
        add_suggestion(s);
    }
    findings.push(RepairFinding {
        component: "audit_log".to_string(),
        status: audit_health,
        message: audit_msg,
        suggested_action: audit_sug,
    });

    // 3. Active profile & signature chain check
    let effective_scan_sig_policy = match state_opt.as_ref().and_then(|s| s.signature_policy) {
        Some(prev_pol) => stricter_signature_policy(prev_pol, cfg.signature_policy),
        None => cfg.signature_policy,
    };
    let loader = crate::build_loader_with_policy(cfg, effective_scan_sig_policy);
    let active_name = state_opt
        .as_ref()
        .and_then(|s| s.active_profile.clone())
        .or_else(|| detect_profile_from_etc(&cfg.etc_root).ok().flatten());

    let (sig_health, loaded_profile) = if let Some(ref name) = active_name {
        match loader.load_resolved(name) {
            Ok((prof, _, _)) => {
                let mut health = CheckHealth::Ok;
                if effective_scan_sig_policy != SignaturePolicy::Off {
                    match loader.verify_profile_signatures(name) {
                        Ok(rep) => {
                            if !rep.legacy_v1_files.is_empty() || !rep.warnings.is_empty() {
                                health = CheckHealth::Warn;
                                let suggest = format!("sudo secureprofilectl sign {}", name);
                                findings.push(RepairFinding {
                                    component: "signatures".to_string(),
                                    status: CheckHealth::Warn,
                                    message: format!(
                                        "signatures valid for '{}' ({} file(s)), with legacy v1 warning(s): {}",
                                        name,
                                        rep.checked_files.len(),
                                        rep.warnings.join("; ")
                                    ),
                                    suggested_action: Some(suggest.clone()),
                                });
                                add_suggestion(&suggest);
                            } else {
                                findings.push(RepairFinding {
                                    component: "signatures".to_string(),
                                    status: CheckHealth::Ok,
                                    message: format!(
                                        "signatures valid for '{}' ({} file(s))",
                                        name,
                                        rep.checked_files.len()
                                    ),
                                    suggested_action: None,
                                });
                            }
                        }
                        Err(e) => {
                            health = CheckHealth::Warn;
                            findings.push(RepairFinding {
                                component: "signatures".to_string(),
                                status: CheckHealth::Warn,
                                message: format!("signature check warning for '{}': {}", name, e),
                                suggested_action: Some(format!("sign {}", name)),
                            });
                        }
                    }
                } else {
                    findings.push(RepairFinding {
                        component: "signatures".to_string(),
                        status: CheckHealth::Ok,
                        message: format!("profile '{}' resolved (signature_policy=off)", name),
                        suggested_action: None,
                    });
                }
                (health, Some(prof))
            }
            Err(e) => {
                findings.push(RepairFinding {
                    component: "signatures".to_string(),
                    status: CheckHealth::Error,
                    message: format!("Failed loading/verifying profile '{}': {}", name, e),
                    suggested_action: None,
                });
                (CheckHealth::Error, None)
            }
        }
    } else {
        findings.push(RepairFinding {
            component: "signatures".to_string(),
            status: CheckHealth::Ok,
            message: "no active profile configured".to_string(),
            suggested_action: None,
        });
        (CheckHealth::Ok, None)
    };

    // 4. firewalld-owned.json check
    let (fw_health, fw_msg, fw_sug) = check_firewalld_manifest(paths, loaded_profile.as_ref());
    if let Some(ref s) = fw_sug {
        add_suggestion(s);
    }
    findings.push(RepairFinding {
        component: "firewalld_manifest".to_string(),
        status: fw_health,
        message: fw_msg,
        suggested_action: fw_sug,
    });

    // 5. Snapshots check (missing snapshot for pending tx, or orphaned directories)
    let pending_tx_id = state_opt
        .as_ref()
        .and_then(|s| s.pending_transaction.as_ref())
        .map(|p| p.transaction_id.clone());
    let mut snapshot_states = Vec::new();
    let snaps_dir = cfg.state_dir.join("snapshots");
    if let Some(ref ptx) = pending_tx_id {
        if !snaps_dir.join(ptx).is_dir() {
            snapshot_states.push(format!("missing:{}", ptx));
            findings.push(RepairFinding {
                component: "snapshots".to_string(),
                status: CheckHealth::Warn,
                message: format!("snapshot directory {} missing", ptx),
                suggested_action: None,
            });
        }
    }
    if let Ok(entries) = fs::read_dir(&snaps_dir) {
        let mut orphaned_snaps = 0usize;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    if pending_tx_id.as_deref() != Some(name) {
                        orphaned_snaps += 1;
                    }
                }
            }
        }
        if orphaned_snaps > 0 {
            snapshot_states.push("orphaned".to_string());
        }
    }

    // 6. Stale temporary files
    let orphaned_tmp_files: Vec<String> = find_stale_tmp_files(&cfg.state_dir)
        .into_iter()
        .filter_map(|p| p.file_name().and_then(|s| s.to_str()).map(str::to_string))
        .collect();
    if !orphaned_tmp_files.is_empty() {
        findings.push(RepairFinding {
            component: "tmp_files".to_string(),
            status: CheckHealth::Warn,
            message: format!(
                "{} stale temporary file(s) in state directory: {}",
                orphaned_tmp_files.len(),
                orphaned_tmp_files.join(", ")
            ),
            suggested_action: Some("sudo secureprofilectl --offline repair --fix-safe".to_string()),
        });
        add_suggestion("sudo secureprofilectl --offline repair --fix-safe");
    }

    // 7. Orphaned dirty markers
    let mut orphaned_dirty_markers = Vec::new();
    if pending_tx_id.is_none() {
        for marker in ["units-dirty.json", "resolved-dirty.flag"] {
            if cfg.state_dir.join(marker).exists() {
                orphaned_dirty_markers.push(marker.to_string());
            }
        }
        if !orphaned_dirty_markers.is_empty() {
            findings.push(RepairFinding {
                component: "dirty_markers".to_string(),
                status: CheckHealth::Warn,
                message: format!(
                    "orphaned dirty marker(s) without active transaction: {}",
                    orphaned_dirty_markers.join(", ")
                ),
                suggested_action: Some(
                    "sudo secureprofilectl --offline repair --fix-safe".to_string(),
                ),
            });
            add_suggestion("sudo secureprofilectl --offline repair --fix-safe");
        }
    }

    // 8. Orphaned watchdog timers/services
    let orphaned_watchdogs = match find_orphaned_watchdogs(&cfg.run_root, pending_tx_id.as_deref())
    {
        Ok(units) => {
            if !units.is_empty() {
                findings.push(RepairFinding {
                    component: "watchdogs".to_string(),
                    status: CheckHealth::Warn,
                    message: format!("orphaned watchdog unit(s): {}", units.join(", ")),
                    suggested_action: Some(
                        "sudo secureprofilectl --offline repair --fix-safe".to_string(),
                    ),
                });
                add_suggestion("sudo secureprofilectl --offline repair --fix-safe");
            }
            units
        }
        Err(e) => {
            findings.push(RepairFinding {
                component: "watchdogs".to_string(),
                status: CheckHealth::Error,
                message: format!("failed inspecting watchdog unit directories: {}", e),
                suggested_action: Some("sudo secureprofilectl repair".to_string()),
            });
            add_suggestion("sudo secureprofilectl repair");
            Vec::new()
        }
    };

    let repairable = !suggested_actions.is_empty();

    Ok(RepairReport {
        state: state_health,
        audit_log: audit_health,
        firewalld_manifest: fw_health,
        snapshots: snapshot_states,
        orphaned_tmp_files,
        orphaned_dirty_markers,
        orphaned_watchdogs,
        signatures: sig_health,
        active_profile: active_name,
        recovery_required: state_opt.as_ref().map(|s| s.recovery_required),
        pending_transaction_id: pending_tx_id,
        repairable,
        suggested_actions,
        findings,
        actions_taken,
    })
}
