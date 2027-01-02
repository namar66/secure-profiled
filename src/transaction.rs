use crate::audit_log::{AuditActor, AuditLogEntry, AuditLogger};
use crate::backends::{
    atomic_write_synced_and_root, AuditItem, AuditStatus, DiffItem, SubsystemBackend, SystemPaths,
};
use crate::profile::Profile;
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use tracing::{error, info, warn};

const WATCHDOG_CONFIRM_SUFFIX: &str = "-confirm";
use uuid::Uuid;
use zbus::{proxy, Connection, OwnedObjectPath, Variant};

#[proxy(
    interface = "org.freedesktop.systemd1.Manager",
    default_service = "org.freedesktop.systemd1",
    default_path = "/org/freedesktop/systemd1"
)]
trait SystemdWatchdogManager {
    fn start_transient_unit(
        &self,
        name: &str,
        mode: &str,
        properties: Vec<(&str, Variant<'_>)>,
        aux: Vec<(&str, Vec<(&str, Variant<'_>)>)>,
    ) -> zbus::Result<OwnedObjectPath>;

    fn stop_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransactionPhase {
    Snapshotted,
    RuntimeApplied,
    Confirming,
    RecoveryRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionOutcome {
    Confirmed,
    RolledBack,
    RollbackFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastTransactionRecord {
    pub transaction_id: String,
    pub target_profile: String,
    pub outcome: TransactionOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub timestamp_epoch_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ActiveState {
    pub active_profile: Option<String>,
    pub profile_sha256: Option<String>,
    pub pending_transaction: Option<PendingTransaction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_transaction: Option<LastTransactionRecord>,
    #[serde(default)]
    pub recovery_required: bool,
    #[serde(default)]
    pub recovery_reason: Option<String>,
    #[serde(default)]
    pub pending_reboot: bool,
    #[serde(default)]
    pub pending_reboot_reasons: Vec<String>,
    #[serde(default)]
    pub pending_reboot_boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_policy: Option<crate::signing::SignaturePolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingTransaction {
    pub transaction_id: String,
    pub target_profile: String,
    pub target_sha256: String,
    pub timeout_secs: u64,
    pub phase: TransactionPhase,
    #[serde(default)]
    pub started_epoch_secs: u64,
}

pub struct TransactionManager {
    state_dir: PathBuf,
    paths: SystemPaths,
    backends: Vec<Box<dyn SubsystemBackend>>,
    enable_watchdog: bool,
    signature_policy: Option<crate::signing::SignaturePolicy>,
}

impl TransactionManager {
    pub fn new(
        state_dir: PathBuf,
        paths: SystemPaths,
        backends: Vec<Box<dyn SubsystemBackend>>,
        enable_watchdog: bool,
    ) -> Self {
        Self {
            state_dir,
            paths,
            backends,
            enable_watchdog,
            signature_policy: None,
        }
    }

    pub fn with_signature_policy(mut self, policy: crate::signing::SignaturePolicy) -> Self {
        self.signature_policy = Some(policy);
        self
    }

    fn effective_signature_policy_for_state(
        &self,
        stored: Option<crate::signing::SignaturePolicy>,
    ) -> Option<crate::signing::SignaturePolicy> {
        match (stored, self.signature_policy) {
            (Some(prev), Some(curr)) => Some(crate::repair::stricter_signature_policy(prev, curr)),
            (Some(prev), None) => Some(prev),
            (None, Some(curr)) => Some(curr),
            (None, None) => None,
        }
    }

    fn ensure_state_dirs(&self) -> Result<()> {
        crate::dry_run::create_dir_all_with_root(
            self.paths.dry_run_root_opt(),
            self.state_dir.join("snapshots"),
        )
        .with_context(|| {
            format!(
                "Failed creating state directory {}",
                self.state_dir.display()
            )
        })?;
        Ok(())
    }

    async fn acquire_lock(&self) -> Result<File> {
        self.ensure_state_dirs()?;
        let lock_path = self.state_dir.join("state.lock");
        let dry_run_root = self.paths.dry_run_root_opt().map(Path::to_path_buf);
        tokio::task::spawn_blocking(move || -> Result<File> {
            let file =
                crate::dry_run::create_lock_with_root(dry_run_root.as_deref(), &lock_path, 0o600)
                    .with_context(|| format!("Failed opening lock file {}", lock_path.display()))?;
            file.lock_exclusive()
                .with_context(|| "Failed acquiring exclusive state lock")?;
            Ok(file)
        })
        .await
        .with_context(|| "Join error while acquiring state lock")?
    }

    fn state_file(&self) -> PathBuf {
        self.state_dir.join("state.json")
    }

    fn current_boot_id() -> Option<String> {
        fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn record_pending_reboot(state: &mut ActiveState, reasons: Vec<String>) {
        if reasons.is_empty() {
            return;
        }
        state.pending_reboot = true;
        state.pending_reboot_boot_id = Self::current_boot_id();
        for reason in reasons {
            if !state.pending_reboot_reasons.contains(&reason) {
                state.pending_reboot_reasons.push(reason);
            }
        }
    }

    fn reconcile_boot_id_in_memory(state: &mut ActiveState) -> bool {
        if state.pending_reboot {
            if let (Some(saved_boot), Some(now_boot)) =
                (&state.pending_reboot_boot_id, Self::current_boot_id())
            {
                if saved_boot != &now_boot {
                    state.pending_reboot = false;
                    state.pending_reboot_reasons.clear();
                    state.pending_reboot_boot_id = None;
                    return true;
                }
            }
        }
        false
    }

    /// Read-only state loader (never writes to `state.json` without `state.lock`).
    pub fn load_state(&self) -> Result<ActiveState> {
        let path = self.state_file();
        match fs::read_to_string(&path) {
            Ok(content) => {
                let mut state: ActiveState = serde_json::from_str(&content)?;
                let _ = Self::reconcile_boot_id_in_memory(&mut state);
                Ok(state)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(ActiveState::default()),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => bail!(
                "Permission denied reading {} (run via D-Bus daemon or with sudo)",
                path.display()
            ),
            Err(e) => Err(e).with_context(|| format!("Failed reading {}", path.display())),
        }
    }

    /// Loads state under an already-held `state.lock` and persists `boot_id` reconciliation if needed.
    fn load_and_reconcile_locked(&self) -> Result<ActiveState> {
        let path = self.state_file();
        match fs::read_to_string(&path) {
            Ok(content) => {
                let mut state: ActiveState = serde_json::from_str(&content)?;
                if Self::reconcile_boot_id_in_memory(&mut state) {
                    self.save_state(&state).ok();
                }
                Ok(state)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(ActiveState::default()),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => bail!(
                "Permission denied reading {} (run via D-Bus daemon or with sudo)",
                path.display()
            ),
            Err(e) => Err(e).with_context(|| format!("Failed reading {}", path.display())),
        }
    }

    fn now_epoch_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn save_state(&self, state: &ActiveState) -> Result<()> {
        self.ensure_state_dirs()?;
        let content = serde_json::to_string_pretty(state)?;
        atomic_write_synced_and_root(&self.state_file(), &content, self.paths.dry_run_root_opt())
    }

    fn prune_old_snapshots(&self, preserve_tx_id: Option<&str>) {
        let snaps_dir = self.state_dir.join("snapshots");
        let Ok(entries) = fs::read_dir(&snaps_dir) else {
            return;
        };
        let mut dirs: Vec<_> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if !p.is_dir() {
                    return None;
                }
                if let Some(keep_id) = preserve_tx_id {
                    if p.file_name().and_then(|s| s.to_str()) == Some(keep_id) {
                        return None;
                    }
                }
                let modified = e.metadata().and_then(|m| m.modified()).ok()?;
                Some((modified, p))
            })
            .collect();
        dirs.sort_by_key(|(m, _)| *m);
        if dirs.len() > 10 {
            for (_, old_dir) in &dirs[..dirs.len() - 10] {
                crate::dry_run::remove_dir_all_with_root(self.paths.dry_run_root_opt(), old_dir)
                    .ok();
            }
        }
    }

    pub fn is_root_trusted_ctl_binary(path: &Path) -> bool {
        let Ok(sym_meta) = fs::symlink_metadata(path) else {
            return false;
        };
        if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
            return false;
        }
        if sym_meta.uid() != 0 || (sym_meta.mode() & 0o022) != 0 || (sym_meta.mode() & 0o111) == 0 {
            return false;
        }
        let Some(parent) = path.parent() else {
            return false;
        };
        let Ok(parent_meta) = fs::metadata(parent) else {
            return false;
        };
        parent_meta.is_dir() && parent_meta.uid() == 0 && (parent_meta.mode() & 0o022) == 0
    }

    fn resolve_ctl_binary() -> Result<String> {
        if let Some(sibling) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|dir| dir.join("secureprofilectl")))
            .filter(|p| Self::is_root_trusted_ctl_binary(p))
        {
            return Ok(sibling.to_string_lossy().to_string());
        }
        for sys_path in [
            "/usr/bin/secureprofilectl",
            "/usr/local/bin/secureprofilectl",
        ] {
            if Self::is_root_trusted_ctl_binary(Path::new(sys_path)) {
                return Ok(sys_path.to_string());
            }
        }
        bail!("No root-owned, non-writable secureprofilectl binary found for rollback watchdog")
    }

    fn watchdog_unit_names(tx_id: &str, suffix: &str) -> (String, String) {
        (
            format!("secure-profile-rollback-{}{}.timer", tx_id, suffix),
            format!("secure-profile-rollback-{}{}.service", tx_id, suffix),
        )
    }

    async fn arm_external_watchdog(&self, tx_id: &str, timeout_secs: u64) -> Result<()> {
        self.start_watchdog_unit(tx_id, timeout_secs, "").await
    }

    /// Gives the operator a full confirmation window counted from the end of `apply`.
    ///
    /// systemd refuses to create a transient unit whose name already exists, so the original
    /// timer cannot simply be re-armed under the same name. The replacement timer is therefore
    /// started under a different name FIRST and the original one is stopped only afterwards: at
    /// no point is the transaction left without a dead-man timer. If starting the replacement
    /// fails, the original (shorter) timer stays armed, which is the fail-safe direction.
    async fn rearm_external_watchdog(&self, tx_id: &str, timeout_secs: u64) -> Result<()> {
        self.start_watchdog_unit(tx_id, timeout_secs, WATCHDOG_CONFIRM_SUFFIX)
            .await?;
        self.stop_watchdog_unit(tx_id, "").await;
        Ok(())
    }

    async fn start_watchdog_unit(
        &self,
        tx_id: &str,
        timeout_secs: u64,
        suffix: &str,
    ) -> Result<()> {
        if !self.enable_watchdog || self.paths.dry_run_mode {
            return Ok(());
        }
        let conn = Connection::system().await?;
        let proxy = SystemdWatchdogManagerProxy::new(&conn).await?;
        let (unit_name, service_name) = Self::watchdog_unit_names(tx_id, suffix);

        let usec = timeout_secs
            .checked_mul(1_000_000)
            .ok_or_else(|| anyhow::anyhow!("Timeout overflow"))?;

        let timer_props = vec![
            (
                "Description",
                Variant::from("Dead-man switch rollback timer for secure-profiled"),
            ),
            ("OnActiveSec", Variant::from(usec)),
            ("AccuracySec", Variant::from(100_000u64)),
            ("RemainAfterElapse", Variant::from(false)),
        ];

        let ctl_path = Self::resolve_ctl_binary()?;
        let state_arg = self.state_dir.to_string_lossy().to_string();
        let run_arg = self.paths.run_root.to_string_lossy().to_string();
        let etc_arg = self.paths.etc_root.to_string_lossy().to_string();

        let exec_start: Vec<(String, Vec<String>, bool)> = vec![(
            ctl_path.clone(),
            vec![
                ctl_path,
                "--offline".to_string(),
                "--no-watchdog".to_string(),
                "--state-dir".to_string(),
                state_arg,
                "--run-root".to_string(),
                run_arg,
                "--etc-root".to_string(),
                etc_arg,
                "rollback".to_string(),
                "--transaction".to_string(),
                tx_id.to_string(),
            ],
            false,
        )];

        let service_props = vec![
            (
                "Description",
                Variant::from("Offline rollback of unconfirmed security profile"),
            ),
            ("Type", Variant::from("oneshot")),
            ("ExecStart", Variant::from(exec_start)),
        ];

        proxy
            .start_transient_unit(
                &unit_name,
                "replace",
                timer_props,
                vec![(&service_name, service_props)],
            )
            .await?;

        Ok(())
    }

    async fn stop_watchdog_unit(&self, tx_id: &str, suffix: &str) {
        if !self.enable_watchdog || self.paths.dry_run_mode {
            return;
        }
        if let Ok(conn) = Connection::system().await {
            if let Ok(proxy) = SystemdWatchdogManagerProxy::new(&conn).await {
                let (unit_name, _) = Self::watchdog_unit_names(tx_id, suffix);
                proxy.stop_unit(&unit_name, "replace").await.ok();
            }
        }
    }

    async fn disarm_external_watchdog(&self, tx_id: &str) {
        self.stop_watchdog_unit(tx_id, "").await;
        self.stop_watchdog_unit(tx_id, WATCHDOG_CONFIRM_SUFFIX)
            .await;
    }

    pub async fn cleanup_recovery_watchdog(&self, tx_id: &str) -> Result<()> {
        if self.paths.dry_run_mode {
            return Ok(());
        }
        let (timer, service) = Self::watchdog_unit_names(tx_id, "");
        let (confirm_timer, confirm_service) =
            Self::watchdog_unit_names(tx_id, WATCHDOG_CONFIRM_SUFFIX);
        for unit in [timer, confirm_timer, service, confirm_service] {
            let props = self
                .paths
                .ops
                .query_unit_properties(&unit, &["LoadState"])
                .await
                .with_context(|| format!("Failed querying recovery watchdog unit '{unit}'"))?;
            if props.get("LoadState").map(String::as_str) != Some("not-found") {
                self.paths
                    .ops
                    .run_systemctl(&["stop", &unit])
                    .await
                    .with_context(|| format!("Failed stopping recovery watchdog unit '{unit}'"))?;
            }
            for sub in ["systemd/system", "systemd/transient"] {
                let path = self.paths.run_root.join(sub).join(&unit);
                if path.exists() {
                    match crate::dry_run::remove_file_with_root(
                        self.paths.dry_run_root_opt(),
                        &path,
                    ) {
                        Ok(()) => {}
                        Err(e)
                            if e.downcast_ref::<std::io::Error>()
                                .is_some_and(|io| io.kind() == ErrorKind::NotFound) => {}
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("Failed removing recovery watchdog unit {}", path.display())
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn audit_logger(&self) -> AuditLogger {
        AuditLogger::with_dry_run_root(
            self.state_dir.clone(),
            self.paths.dry_run_root_opt().map(Path::to_path_buf),
        )
    }

    pub fn read_audit_history(&self, since_secs: Option<u64>) -> Result<Vec<AuditLogEntry>> {
        self.audit_logger().read_entries(since_secs)
    }

    pub async fn diff(&self, profile: &Profile) -> Result<Vec<DiffItem>> {
        let mut all = Vec::new();
        for backend in &self.backends {
            all.extend(backend.diff(profile, &self.paths).await?);
        }
        Ok(all)
    }

    pub async fn audit(&self, profile: &Profile) -> Result<Vec<AuditItem>> {
        let mut all = Vec::new();
        for backend in &self.backends {
            all.extend(backend.audit(profile, &self.paths).await?);
        }
        if profile.meta.check_selinux_enforcing {
            match self.paths.ops.selinux_enforce() {
                Ok(Some(actual)) => {
                    let ok = actual == "1";
                    all.push(AuditItem {
                        subsystem: "selinux-passive".to_string(),
                        key: "enforce".to_string(),
                        status: if ok {
                            AuditStatus::Pass
                        } else {
                            AuditStatus::Drift
                        },
                        compliant: ok,
                        expected: "1".to_string(),
                        actual,
                        note: Some("Read-only check requested by profile".to_string()),
                    });
                }
                Ok(None) => {}
                Err(e) => {
                    all.push(AuditItem {
                        subsystem: "selinux-passive".to_string(),
                        key: "enforce".to_string(),
                        status: AuditStatus::Unsupported,
                        compliant: false,
                        expected: "1".to_string(),
                        actual: "<unreadable>".to_string(),
                        note: Some(format!("Failed reading /sys/fs/selinux/enforce: {}", e)),
                    });
                }
            }
        }
        if profile.meta.check_secure_boot {
            let (ok, actual) = match self.paths.ops.secure_boot_enabled() {
                Some(true) => (true, "enabled".to_string()),
                Some(false) => (false, "disabled".to_string()),
                None => (
                    false,
                    "unavailable (non-UEFI or efivars missing)".to_string(),
                ),
            };
            all.push(AuditItem {
                subsystem: "firmware-passive".to_string(),
                key: "secure_boot".to_string(),
                status: if ok {
                    AuditStatus::Pass
                } else {
                    AuditStatus::Drift
                },
                compliant: ok,
                expected: "enabled".to_string(),
                actual,
                note: Some("Read-only UEFI Secure Boot check requested by profile".to_string()),
            });
        }
        Ok(all)
    }

    pub async fn begin_apply(
        &self,
        profile: &Profile,
        canonical_toml: &str,
        sha256: String,
        timeout_override: Option<u64>,
    ) -> Result<PendingTransaction> {
        let actor = AuditActor::current_process_async("local").await;
        self.begin_apply_with_actor(profile, canonical_toml, sha256, timeout_override, &actor)
            .await
    }

    pub async fn begin_apply_with_actor(
        &self,
        profile: &Profile,
        canonical_toml: &str,
        sha256: String,
        timeout_override: Option<u64>,
        actor: &AuditActor,
    ) -> Result<PendingTransaction> {
        self.paths.validate_dry_run_roots()?;
        let tx_id = Uuid::new_v4().to_string();
        let timeout = timeout_override.unwrap_or(profile.meta.rollback_timeout);
        if !(5..=3600).contains(&timeout) {
            bail!("Timeout ({}s) must be between 5 and 3600 seconds", timeout);
        }

        let mut pending = PendingTransaction {
            transaction_id: tx_id.clone(),
            target_profile: profile.meta.name.clone(),
            target_sha256: sha256,
            timeout_secs: timeout,
            phase: TransactionPhase::Snapshotted,
            started_epoch_secs: Self::now_epoch_secs(),
        };

        let snap_dir = self.state_dir.join("snapshots").join(&tx_id);
        let prev_signature_policy = {
            let _lock = self.acquire_lock().await?;
            let mut state = self.load_and_reconcile_locked()?;

            if state.recovery_required {
                bail!(
                    "System is in RECOVERY_REQUIRED state ({}). Resolve and run rollback before applying new profiles.",
                    state.recovery_reason.as_deref().unwrap_or("unknown error")
                );
            }

            if let Some(existing) = &state.pending_transaction {
                bail!(
                    "Transaction '{}' for profile '{}' is already pending confirmation",
                    existing.transaction_id,
                    existing.target_profile
                );
            }

            crate::dry_run::create_dir_all_with_root(self.paths.dry_run_root_opt(), &snap_dir)?;
            crate::dry_run::write_with_root(
                self.paths.dry_run_root_opt(),
                snap_dir.join("resolved-profile.toml"),
                canonical_toml,
            )?;

            for backend in &self.backends {
                if let Err(e) = backend
                    .capture_snapshot(profile, &self.paths, &snap_dir)
                    .await
                {
                    crate::dry_run::remove_dir_all_with_root(
                        self.paths.dry_run_root_opt(),
                        &snap_dir,
                    )
                    .ok();
                    return Err(e);
                }
            }

            let prev_policy = state.signature_policy;
            state.pending_transaction = Some(pending.clone());
            // SEC-07: never downgrade a stricter stored signature_policy with a weaker CLI cfg.
            state.signature_policy = self.effective_signature_policy_for_state(prev_policy);
            self.save_state(&state)?;
            prev_policy
        };

        if let Err(e) = self.arm_external_watchdog(&tx_id, timeout).await {
            let _lock = self.acquire_lock().await?;
            let mut state = self.load_and_reconcile_locked()?;
            let mut state_cleared = true;
            if state
                .pending_transaction
                .as_ref()
                .map(|p| p.transaction_id.as_str())
                == Some(tx_id.as_str())
            {
                state.pending_transaction = None;
                state.signature_policy = prev_signature_policy;
                if let Err(save_err) = self.save_state(&state) {
                    state_cleared = false;
                    warn!(
                        tx_id = %tx_id,
                        error = %save_err,
                        "Failed clearing pending_transaction after watchdog arm failure; preserving snapshot"
                    );
                }
            }
            if state_cleared {
                crate::dry_run::remove_dir_all_with_root(
                    self.paths.dry_run_root_opt(),
                    self.state_dir.join("snapshots").join(&tx_id),
                )
                .ok();
            }
            bail!(
                "Refusing to apply profile because rollback watchdog failed to arm: {}",
                e
            );
        }

        let mut reboot_reasons = Vec::new();
        for backend in &self.backends {
            if !self.tx_is_pending(&tx_id).await? {
                let _lock = self.acquire_lock().await?;
                return Err(self
                    .revert_after_concurrent_rollback_unlocked(&pending, actor)
                    .await);
            }
            match backend
                .apply_runtime_with_snapshot(profile, &self.paths, &snap_dir, timeout)
                .await
            {
                Ok(outcome) => {
                    reboot_reasons.extend(outcome.pending_reboot_reasons);
                }
                Err(e) => {
                    error!(
                        "Backend '{}' failed during apply ({}), rolling back transaction {}",
                        backend.name(),
                        e,
                        tx_id
                    );
                    let _lock = self.acquire_lock().await?;
                    let still_pending = self
                        .load_and_reconcile_locked()
                        .ok()
                        .and_then(|s| s.pending_transaction)
                        .map(|p| {
                            p.transaction_id == tx_id
                                && p.phase != TransactionPhase::RecoveryRequired
                        })
                        .unwrap_or(false);
                    if !still_pending {
                        let reverted = self
                            .revert_after_concurrent_rollback_unlocked(&pending, actor)
                            .await;
                        return Err(reverted.context(format!(
                            "Backend '{}' failed during apply: {}",
                            backend.name(),
                            e
                        )));
                    }
                    let apply_reason =
                        format!("Backend '{}' failed during apply: {}", backend.name(), e);
                    self.audit_logger().append(
                        actor,
                        "apply",
                        &profile.meta.name,
                        Some(&tx_id),
                        "failed",
                        Some(apply_reason.clone()),
                    );
                    if let Err(rb_err) = self
                        .rollback_unlocked_with_reason(Some(&tx_id), Some(apply_reason), actor)
                        .await
                    {
                        return Err(anyhow::anyhow!(
                            "Apply failed ({}) AND rollback failed ({}) -> RECOVERY_REQUIRED",
                            e,
                            rb_err
                        ));
                    }
                    return Err(e);
                }
            }
        }

        if !self.paths.dry_run_mode {
            if let Err(hc_err) = self.run_health_checks(profile).await {
                error!(
                    "Post-apply health check failed ({}), rolling back transaction {}",
                    hc_err, tx_id
                );
                let _lock = self.acquire_lock().await?;
                let still_pending = self
                    .load_and_reconcile_locked()
                    .ok()
                    .and_then(|s| s.pending_transaction)
                    .map(|p| {
                        p.transaction_id == tx_id && p.phase != TransactionPhase::RecoveryRequired
                    })
                    .unwrap_or(false);
                if !still_pending {
                    let reverted = self
                        .revert_after_concurrent_rollback_unlocked(&pending, actor)
                        .await;
                    return Err(reverted.context(format!("Health check failed: {}", hc_err)));
                }
                let hc_reason = format!("Post-apply health check failed: {}", hc_err);
                self.audit_logger().append(
                    actor,
                    "apply",
                    &profile.meta.name,
                    Some(&tx_id),
                    "failed",
                    Some(hc_reason.clone()),
                );
                if let Err(rb_err) = self
                    .rollback_unlocked_with_reason(Some(&tx_id), Some(hc_reason), actor)
                    .await
                {
                    return Err(anyhow::anyhow!(
                        "Health check failed ({}) AND rollback failed ({}) -> RECOVERY_REQUIRED",
                        hc_err,
                        rb_err
                    ));
                }
                return Err(hc_err);
            }
        }

        {
            let _lock = self.acquire_lock().await?;
            let mut state = self.load_and_reconcile_locked()?;
            if state.recovery_required
                || state.pending_transaction.as_ref().map(|p| {
                    p.transaction_id == tx_id && p.phase != TransactionPhase::RecoveryRequired
                }) != Some(true)
            {
                return Err(self
                    .revert_after_concurrent_rollback_unlocked(&pending, actor)
                    .await);
            }
            pending.phase = TransactionPhase::RuntimeApplied;
            pending.started_epoch_secs = Self::now_epoch_secs();
            state.pending_transaction = Some(pending.clone());
            Self::record_pending_reboot(&mut state, reboot_reasons);
            self.save_state(&state)?;
        }

        // Re-arm watchdog with full confirmation window starting after runtime apply & health checks
        if let Err(e) = self.rearm_external_watchdog(&tx_id, timeout).await {
            // Fail-safe: the original timer is still armed, the window is merely shorter.
            warn!(
                "Failed to re-arm rollback watchdog for transaction {} (original timer stays armed): {}",
                tx_id, e
            );
        } else if !self.tx_is_pending(&tx_id).await.unwrap_or(false) {
            // Offline confirm/rollback raced with re-arming; immediately disarm the new timer.
            self.disarm_external_watchdog(&tx_id).await;
        }

        self.audit_logger().append(
            actor,
            "apply",
            &profile.meta.name,
            Some(&tx_id),
            "success",
            Some(format!("Runtime applied (timeout={}s)", timeout)),
        );
        info!(
            "Runtime profile '{}' applied (tx: {}, awaiting confirmation within {}s)",
            profile.meta.name, tx_id, timeout
        );
        Ok(pending)
    }

    pub async fn confirm(&self, expected_tx_id: Option<&str>) -> Result<String> {
        let actor = AuditActor::current_process_async("local").await;
        self.confirm_with_actor(expected_tx_id, &actor).await
    }

    pub async fn confirm_with_actor(
        &self,
        expected_tx_id: Option<&str>,
        actor: &AuditActor,
    ) -> Result<String> {
        self.paths.validate_dry_run_roots()?;
        let (pending, frozen_profile, snap_dir) = {
            let _lock = self.acquire_lock().await?;
            let mut state = self.load_and_reconcile_locked()?;

            if state.recovery_required {
                bail!("System is in RECOVERY_REQUIRED state; cannot confirm transaction");
            }

            let Some(mut pending) = state.pending_transaction.clone() else {
                bail!("No pending transaction to confirm");
            };

            if pending.phase != TransactionPhase::RuntimeApplied {
                bail!(
                    "Cannot confirm transaction '{}' while in phase {:?} (wait for apply or another confirm to finish)",
                    pending.transaction_id,
                    pending.phase
                );
            }

            if let Some(expected) = expected_tx_id {
                if pending.transaction_id != expected {
                    bail!(
                        "Transaction mismatch: expected '{}', active is '{}'",
                        expected,
                        pending.transaction_id
                    );
                }
            }

            let snap_dir = self
                .state_dir
                .join("snapshots")
                .join(&pending.transaction_id);
            let frozen_raw = fs::read_to_string(snap_dir.join("resolved-profile.toml"))
                .with_context(|| "Missing frozen profile snapshot for pending transaction")?;
            let frozen_profile: Profile = toml::from_str(&frozen_raw)?;

            pending.phase = TransactionPhase::Confirming;
            state.pending_transaction = Some(pending.clone());
            self.save_state(&state)?;
            (pending, frozen_profile, snap_dir)
        };

        for backend in &self.backends {
            if !self.tx_is_pending(&pending.transaction_id).await? {
                let _lock = self.acquire_lock().await?;
                return Err(self
                    .revert_after_concurrent_rollback_unlocked(&pending, actor)
                    .await);
            }
            if let Err(e) = backend
                .persist_confirmed(&frozen_profile, &self.paths, &snap_dir)
                .await
            {
                error!(
                    "Backend '{}' failed during confirm ({}), rolling back transaction {}",
                    backend.name(),
                    e,
                    pending.transaction_id
                );
                let _lock = self.acquire_lock().await?;
                let still_pending = self
                    .load_and_reconcile_locked()
                    .ok()
                    .and_then(|s| s.pending_transaction)
                    .is_some_and(|p| {
                        p.transaction_id == pending.transaction_id
                            && p.phase == TransactionPhase::Confirming
                    });
                if !still_pending {
                    let reverted = self
                        .revert_after_concurrent_rollback_unlocked(&pending, actor)
                        .await;
                    return Err(reverted.context(format!(
                        "Backend '{}' failed during confirm: {}",
                        backend.name(),
                        e
                    )));
                }
                let confirm_reason =
                    format!("Backend '{}' failed during confirm: {}", backend.name(), e);
                self.audit_logger().append(
                    actor,
                    "confirm",
                    &pending.target_profile,
                    Some(&pending.transaction_id),
                    "failed",
                    Some(confirm_reason.clone()),
                );
                if let Err(rb_err) = self
                    .rollback_unlocked_with_reason(
                        Some(&pending.transaction_id),
                        Some(confirm_reason),
                        actor,
                    )
                    .await
                {
                    return Err(anyhow::anyhow!(
                        "Confirm failed ({}) AND rollback failed ({}) -> RECOVERY_REQUIRED",
                        e,
                        rb_err
                    ));
                }
                return Err(e);
            }
        }

        {
            let _lock = self.acquire_lock().await?;
            let mut state = self.load_and_reconcile_locked()?;
            if state.recovery_required
                || state.pending_transaction.as_ref().map(|p| {
                    p.transaction_id == pending.transaction_id
                        && p.phase == TransactionPhase::Confirming
                }) != Some(true)
            {
                return Err(self
                    .revert_after_concurrent_rollback_unlocked(&pending, actor)
                    .await);
            }

            state.pending_transaction = None;
            state.active_profile = Some(pending.target_profile.clone());
            state.profile_sha256 = Some(pending.target_sha256);
            // SEC-07: persist only the stricter of stored and current policy once confirmed.
            state.signature_policy =
                self.effective_signature_policy_for_state(state.signature_policy);
            state.last_transaction = Some(LastTransactionRecord {
                transaction_id: pending.transaction_id.clone(),
                target_profile: pending.target_profile.clone(),
                outcome: TransactionOutcome::Confirmed,
                reason: None,
                timestamp_epoch_secs: Self::now_epoch_secs(),
            });
            self.save_state(&state)?;
        }

        self.disarm_external_watchdog(&pending.transaction_id).await;
        self.prune_old_snapshots(None);

        self.audit_logger().append(
            actor,
            "confirm",
            &pending.target_profile,
            Some(&pending.transaction_id),
            "success",
            Some("Persisted profile permanently to /etc".to_string()),
        );
        info!(
            "Confirmed transaction '{}' -> active profile '{}' persisted to /etc",
            pending.transaction_id, pending.target_profile
        );
        Ok(pending.target_profile)
    }

    pub async fn rollback(&self, expected_tx_id: Option<&str>) -> Result<String> {
        let actor = AuditActor::current_process_async("local").await;
        self.rollback_with_actor(expected_tx_id, &actor).await
    }

    pub async fn rollback_with_actor(
        &self,
        expected_tx_id: Option<&str>,
        actor: &AuditActor,
    ) -> Result<String> {
        self.paths.validate_dry_run_roots()?;
        let _lock = self.acquire_lock().await?;
        self.rollback_unlocked_with_reason(
            expected_tx_id,
            Some(format!(
                "Rolled back via {} (user: {})",
                actor.source, actor.user
            )),
            actor,
        )
        .await
    }

    async fn run_health_checks(&self, profile: &Profile) -> Result<()> {
        if profile.checks.verify_default_route {
            let has_route = self
                .paths
                .ops
                .has_default_route()
                .await
                .with_context(|| "Health check failed while inspecting default route")?;
            if !has_route {
                bail!(
                    "Health check failed: no active IPv4/IPv6 default route after applying profile"
                );
            }
        }
        if let Some(host) = &profile.checks.verify_dns_host {
            self.paths
                .ops
                .resolve_dns_host(host)
                .await
                .with_context(|| format!("Health check failed resolving DNS host '{}'", host))?;
        }
        Ok(())
    }

    async fn tx_is_pending(&self, tx_id: &str) -> Result<bool> {
        let _lock = self.acquire_lock().await?;
        let state = self.load_and_reconcile_locked()?;
        Ok(!state.recovery_required
            && state.pending_transaction.as_ref().is_some_and(|p| {
                p.transaction_id == tx_id && p.phase != TransactionPhase::RecoveryRequired
            }))
    }

    async fn revert_after_concurrent_rollback_unlocked(
        &self,
        pending: &PendingTransaction,
        actor: &AuditActor,
    ) -> anyhow::Error {
        let tx_id = pending.transaction_id.as_str();
        let target_profile = pending.target_profile.as_str();
        let mut state = match self.load_and_reconcile_locked() {
            Ok(st)
                if st
                    .pending_transaction
                    .as_ref()
                    .is_some_and(|p| p.transaction_id != tx_id) =>
            {
                return anyhow::anyhow!(
                    "Transaction '{}' was rolled back while apply was in progress and another transaction is now pending; not reverting",
                    tx_id
                );
            }
            Ok(st)
                if st.pending_transaction.is_none()
                    && st.last_transaction.as_ref().is_some_and(|last| {
                        last.transaction_id == tx_id
                            && last.outcome == TransactionOutcome::Confirmed
                    }) =>
            {
                return anyhow::anyhow!(
                    "Transaction '{}' was already confirmed concurrently; not reverting",
                    tx_id
                );
            }
            Ok(st)
                if st.pending_transaction.is_none()
                    && !st.last_transaction.as_ref().is_some_and(|last| {
                        last.transaction_id == tx_id
                            && last.outcome != TransactionOutcome::Confirmed
                    }) =>
            {
                return anyhow::anyhow!(
                    "Transaction '{}' is no longer current; not reverting over newer transaction state",
                    tx_id
                );
            }
            Err(e) => return e,
            Ok(st) => st,
        };

        let snap_dir = self.state_dir.join("snapshots").join(tx_id);
        let mut failures = Vec::new();
        let mut reboot_reasons = Vec::new();
        for backend in self.backends.iter().rev() {
            match backend.rollback(&self.paths, &snap_dir).await {
                Ok(outcome) => reboot_reasons.extend(outcome.pending_reboot_reasons),
                Err(e) => failures.push(format!("{}: {}", backend.name(), e)),
            }
        }
        if !reboot_reasons.is_empty() {
            Self::record_pending_reboot(&mut state, reboot_reasons);
        }
        if failures.is_empty() {
            if let Err(save_err) = self.save_state(&state) {
                self.prune_old_snapshots(Some(tx_id));
                return anyhow::anyhow!(
                    "Transaction '{}' was rolled back while apply was in progress and late changes were reverted, but saving updated state failed ({}); snapshots preserved",
                    tx_id,
                    save_err
                );
            }
            self.prune_old_snapshots(None);
            anyhow::anyhow!(
                "Transaction '{}' was rolled back while apply was in progress; late changes were reverted",
                tx_id
            )
        } else {
            let reason = failures.join("; ");
            state.recovery_required = true;
            state.recovery_reason = Some(reason.clone());
            if state.pending_transaction.is_none() {
                let mut recovery_pending = pending.clone();
                recovery_pending.phase = TransactionPhase::RecoveryRequired;
                state.pending_transaction = Some(recovery_pending);
            } else if let Some(ref mut p) = state.pending_transaction {
                if p.transaction_id == tx_id {
                    p.phase = TransactionPhase::RecoveryRequired;
                }
            }
            state.last_transaction = Some(LastTransactionRecord {
                transaction_id: tx_id.to_string(),
                target_profile: target_profile.to_string(),
                outcome: TransactionOutcome::RollbackFailed,
                reason: Some(reason.clone()),
                timestamp_epoch_secs: Self::now_epoch_secs(),
            });
            if let Err(save_err) = self.save_state(&state) {
                self.audit_logger().append(
                    actor,
                    "rollback",
                    target_profile,
                    Some(tx_id),
                    "failed",
                    Some(format!(
                        "Rollback failed: {}; recovery state persistence failed: {}",
                        reason, save_err
                    )),
                );
                self.prune_old_snapshots(Some(tx_id));
                return anyhow::anyhow!(
                    "CRITICAL: rollback of '{}' failed ({}) and RECOVERY_REQUIRED could not be persisted ({})",
                    tx_id,
                    reason,
                    save_err
                );
            }
            self.audit_logger().append(
                actor,
                "rollback",
                target_profile,
                Some(tx_id),
                "failed",
                Some(reason.clone()),
            );
            self.prune_old_snapshots(Some(tx_id));
            anyhow::anyhow!(
                "Transaction '{}' was rolled back while apply was in progress and reverting late changes failed ({}) -> RECOVERY_REQUIRED",
                tx_id,
                reason
            )
        }
    }

    async fn rollback_unlocked_with_reason(
        &self,
        expected_tx_id: Option<&str>,
        rollback_reason: Option<String>,
        actor: &AuditActor,
    ) -> Result<String> {
        let mut state = self.load_and_reconcile_locked()?;
        let Some(mut pending) = state.pending_transaction.clone() else {
            bail!("No pending transaction to roll back");
        };

        if let Some(expected) = expected_tx_id {
            if pending.transaction_id != expected {
                bail!(
                    "Transaction mismatch: expected '{}', active is '{}'",
                    expected,
                    pending.transaction_id
                );
            }
        }

        warn!(
            "Rolling back transaction '{}' (profile '{}')",
            pending.transaction_id, pending.target_profile
        );

        let snap_dir = self
            .state_dir
            .join("snapshots")
            .join(&pending.transaction_id);
        let mut errors = Vec::new();
        let mut reboot_reasons = Vec::new();

        for backend in self.backends.iter().rev() {
            match backend.rollback(&self.paths, &snap_dir).await {
                Ok(outcome) => reboot_reasons.extend(outcome.pending_reboot_reasons),
                Err(e) => {
                    error!("Rollback error in backend '{}': {}", backend.name(), e);
                    errors.push(format!("{}: {}", backend.name(), e));
                }
            }
        }

        if !errors.is_empty() {
            let reason = errors.join("; ");
            let keep_id = pending.transaction_id.clone();
            let target_prof = pending.target_profile.clone();
            pending.phase = TransactionPhase::RecoveryRequired;
            state.pending_transaction = Some(pending);
            state.recovery_required = true;
            state.recovery_reason = Some(reason.clone());
            state.last_transaction = Some(LastTransactionRecord {
                transaction_id: keep_id.clone(),
                target_profile: target_prof,
                outcome: TransactionOutcome::RollbackFailed,
                reason: Some(reason.clone()),
                timestamp_epoch_secs: Self::now_epoch_secs(),
            });
            self.save_state(&state)?;
            self.audit_logger().append(
                actor,
                "rollback",
                &state
                    .last_transaction
                    .as_ref()
                    .map(|l| l.target_profile.clone())
                    .unwrap_or_default(),
                Some(&keep_id),
                "failed",
                Some(reason.clone()),
            );
            self.prune_old_snapshots(Some(&keep_id));
            bail!(
                "Rollback encountered errors (entered RECOVERY_REQUIRED state): {}",
                reason
            );
        }

        state.pending_transaction = None;
        state.recovery_required = false;
        state.recovery_reason = None;
        let target_prof = pending.target_profile.clone();
        state.last_transaction = Some(LastTransactionRecord {
            transaction_id: pending.transaction_id.clone(),
            target_profile: target_prof.clone(),
            outcome: TransactionOutcome::RolledBack,
            reason: rollback_reason.clone(),
            timestamp_epoch_secs: Self::now_epoch_secs(),
        });
        Self::record_pending_reboot(&mut state, reboot_reasons);
        self.save_state(&state)?;
        self.audit_logger().append(
            actor,
            "rollback",
            &target_prof,
            Some(&pending.transaction_id),
            "success",
            rollback_reason,
        );

        self.disarm_external_watchdog(&pending.transaction_id).await;
        self.prune_old_snapshots(None);
        Ok(pending.transaction_id)
    }
}

#[cfg(test)]
mod watchdog_name_tests {
    use super::*;

    #[test]
    fn rearmed_timer_uses_a_distinct_unit_name() {
        let (t0, s0) = TransactionManager::watchdog_unit_names("abc", "");
        let (t1, s1) = TransactionManager::watchdog_unit_names("abc", WATCHDOG_CONFIRM_SUFFIX);
        assert_ne!(
            t0, t1,
            "systemd rejects a second transient unit with the same name"
        );
        assert_ne!(s0, s1);
        assert_eq!(t0, "secure-profile-rollback-abc.timer");
        assert_eq!(t1, "secure-profile-rollback-abc-confirm.timer");
    }
}
