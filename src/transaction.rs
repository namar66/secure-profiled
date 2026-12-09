use crate::backends::{AuditItem, AuditStatus, DiffItem, SubsystemBackend, SystemPaths};
use crate::profile::Profile;
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use tracing::{error, info, warn};
use uuid::Uuid;
use zbus::zvariant::{OwnedObjectPath, Value};
use zbus::{proxy, Connection};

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
        properties: Vec<(&str, Value<'_>)>,
        aux: Vec<(&str, Vec<(&str, Value<'_>)>)>,
    ) -> zbus::Result<OwnedObjectPath>;

    fn stop_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransactionPhase {
    Snapshotted,
    RuntimeApplied,
    RecoveryRequired,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ActiveState {
    pub active_profile: Option<String>,
    pub profile_sha256: Option<String>,
    pub pending_transaction: Option<PendingTransaction>,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingTransaction {
    pub transaction_id: String,
    pub target_profile: String,
    pub target_sha256: String,
    pub timeout_secs: u64,
    pub phase: TransactionPhase,
}

pub struct TransactionManager {
    state_dir: PathBuf,
    paths: SystemPaths,
    backends: Vec<Box<dyn SubsystemBackend>>,
    enable_watchdog: bool,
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
        }
    }

    fn ensure_state_dirs(&self) -> Result<()> {
        fs::create_dir_all(self.state_dir.join("snapshots"))
            .with_context(|| format!("Failed creating state directory {}", self.state_dir.display()))?;
        Ok(())
    }

    fn acquire_lock(&self) -> Result<File> {
        self.ensure_state_dirs()?;
        let lock_path = self.state_dir.join("state.lock");
        let file = File::create(&lock_path)
            .with_context(|| format!("Failed opening lock file {}", lock_path.display()))?;
        file.lock_exclusive()
            .with_context(|| "Failed acquiring exclusive state lock")?;
        Ok(file)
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

    pub fn load_state(&self) -> Result<ActiveState> {
        let path = self.state_file();
        match fs::read_to_string(&path) {
            Ok(content) => {
                let mut state: ActiveState = serde_json::from_str(&content)?;
                if state.pending_reboot {
                    if let (Some(saved_boot), Some(now_boot)) =
                        (&state.pending_reboot_boot_id, Self::current_boot_id())
                    {
                        if saved_boot != &now_boot {
                            state.pending_reboot = false;
                            state.pending_reboot_reasons.clear();
                            state.pending_reboot_boot_id = None;
                            self.save_state(&state).ok();
                        }
                    }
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

    fn save_state(&self, state: &ActiveState) -> Result<()> {
        self.ensure_state_dirs()?;
        let tmp = self.state_dir.join("state.json.tmp");
        let content = serde_json::to_string_pretty(state)?;
        {
            let mut f = File::create(&tmp)?;
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, self.state_file())?;
        if let Ok(dir_f) = File::open(&self.state_dir) {
            dir_f.sync_all().ok();
        }
        Ok(())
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
                fs::remove_dir_all(old_dir).ok();
            }
        }
    }

    fn resolve_ctl_binary() -> String {
        for sys_path in ["/usr/local/bin/secureprofilectl", "/usr/bin/secureprofilectl"] {
            if Path::new(sys_path).exists() {
                return sys_path.to_string();
            }
        }
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|dir| dir.join("secureprofilectl")))
            .filter(|p| p.exists())
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "/usr/bin/secureprofilectl".to_string())
    }

    async fn arm_external_watchdog(&self, tx_id: &str, timeout_secs: u64) -> Result<()> {
        if !self.enable_watchdog || self.paths.dry_run_mode {
            return Ok(());
        }
        let conn = Connection::system().await?;
        let proxy = SystemdWatchdogManagerProxy::new(&conn).await?;
        let unit_name = format!("secure-profile-rollback-{}.timer", tx_id);
        let service_name = format!("secure-profile-rollback-{}.service", tx_id);

        let usec = timeout_secs
            .checked_mul(1_000_000)
            .ok_or_else(|| anyhow::anyhow!("Timeout overflow"))?;

        let timer_props = vec![
            (
                "Description",
                Value::from("Dead-man switch rollback timer for secure-profiled"),
            ),
            ("OnActiveSec", Value::from(usec)),
            ("AccuracySec", Value::from(100_000u64)),
        ];

        let ctl_path = Self::resolve_ctl_binary();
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
                Value::from("Offline rollback of unconfirmed security profile"),
            ),
            ("Type", Value::from("oneshot")),
            ("ExecStart", Value::from(exec_start)),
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

    async fn disarm_external_watchdog(&self, tx_id: &str) {
        if !self.enable_watchdog || self.paths.dry_run_mode {
            return;
        }
        if let Ok(conn) = Connection::system().await {
            if let Ok(proxy) = SystemdWatchdogManagerProxy::new(&conn).await {
                let unit_name = format!("secure-profile-rollback-{}.timer", tx_id);
                proxy.stop_unit(&unit_name, "replace").await.ok();
            }
        }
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
            let enforce_path = Path::new("/sys/fs/selinux/enforce");
            if enforce_path.exists() {
                if let Ok(val) = fs::read_to_string(enforce_path) {
                    let actual = val.trim().to_string();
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
            }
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
        };

        {
            let _lock = self.acquire_lock()?;
            let mut state = self.load_state()?;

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

            let snap_dir = self.state_dir.join("snapshots").join(&tx_id);
            fs::create_dir_all(&snap_dir)?;
            fs::write(snap_dir.join("resolved-profile.toml"), canonical_toml)?;

            for backend in &self.backends {
                backend
                    .capture_snapshot(profile, &self.paths, &snap_dir)
                    .await?;
            }

            state.pending_transaction = Some(pending.clone());
            self.save_state(&state)?;
        }

        if let Err(e) = self.arm_external_watchdog(&tx_id, timeout).await {
            let _lock = self.acquire_lock()?;
            let mut state = self.load_state()?;
            if state
                .pending_transaction
                .as_ref()
                .map(|p| p.transaction_id.as_str())
                == Some(tx_id.as_str())
            {
                state.pending_transaction = None;
                self.save_state(&state).ok();
            }
            bail!(
                "Refusing to apply profile because rollback watchdog failed to arm: {}",
                e
            );
        }

        let mut reboot_reasons = Vec::new();
        for backend in &self.backends {
            if !self.tx_is_pending(&tx_id)? {
                let _lock = self.acquire_lock()?;
                return Err(self.revert_after_concurrent_rollback_unlocked(&tx_id).await);
            }
            match backend.apply_runtime(profile, &self.paths, timeout).await {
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
                    let _lock = self.acquire_lock()?;
                    let still_pending = self
                        .load_state()
                        .ok()
                        .and_then(|s| s.pending_transaction)
                        .map(|p| p.transaction_id == tx_id)
                        .unwrap_or(false);
                    if !still_pending {
                        let reverted = self.revert_after_concurrent_rollback_unlocked(&tx_id).await;
                        return Err(reverted.context(format!(
                            "Backend '{}' failed during apply: {}",
                            backend.name(),
                            e
                        )));
                    }
                    if let Err(rb_err) = self.rollback_unlocked(Some(&tx_id)).await {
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
                let _lock = self.acquire_lock()?;
                let still_pending = self
                    .load_state()
                    .ok()
                    .and_then(|s| s.pending_transaction)
                    .map(|p| p.transaction_id == tx_id)
                    .unwrap_or(false);
                if !still_pending {
                    let reverted = self.revert_after_concurrent_rollback_unlocked(&tx_id).await;
                    return Err(reverted.context(format!("Health check failed: {}", hc_err)));
                }
                if let Err(rb_err) = self.rollback_unlocked(Some(&tx_id)).await {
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
            let _lock = self.acquire_lock()?;
            let mut state = self.load_state()?;
            if state
                .pending_transaction
                .as_ref()
                .map(|p| p.transaction_id.as_str())
                != Some(tx_id.as_str())
            {
                return Err(self.revert_after_concurrent_rollback_unlocked(&tx_id).await);
            }
            pending.phase = TransactionPhase::RuntimeApplied;
            state.pending_transaction = Some(pending.clone());
            Self::record_pending_reboot(&mut state, reboot_reasons);
            self.save_state(&state)?;
        }

        info!(
            "Runtime profile '{}' applied (tx: {}, awaiting confirmation within {}s)",
            profile.meta.name, tx_id, timeout
        );
        Ok(pending)
    }

    pub async fn confirm(&self, expected_tx_id: Option<&str>) -> Result<String> {
        let _lock = self.acquire_lock()?;
        let mut state = self.load_state()?;

        if state.recovery_required {
            bail!("System is in RECOVERY_REQUIRED state; cannot confirm transaction");
        }

        let Some(pending) = state.pending_transaction.clone() else {
            bail!("No pending transaction to confirm");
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

        let snap_dir = self.state_dir.join("snapshots").join(&pending.transaction_id);
        let frozen_raw = fs::read_to_string(snap_dir.join("resolved-profile.toml"))
            .with_context(|| "Missing frozen profile snapshot for pending transaction")?;
        let frozen_profile: Profile = toml::from_str(&frozen_raw)?;

        for backend in &self.backends {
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
                if let Err(rb_err) = self.rollback_unlocked(Some(&pending.transaction_id)).await {
                    return Err(anyhow::anyhow!(
                        "Confirm failed ({}) AND rollback failed ({}) -> RECOVERY_REQUIRED",
                        e,
                        rb_err
                    ));
                }
                return Err(e);
            }
        }

        state.pending_transaction = None;
        state.active_profile = Some(pending.target_profile.clone());
        state.profile_sha256 = Some(pending.target_sha256);
        self.save_state(&state)?;

        self.disarm_external_watchdog(&pending.transaction_id).await;
        self.prune_old_snapshots(None);

        info!(
            "Confirmed transaction '{}' -> active profile '{}' persisted to /etc",
            pending.transaction_id, pending.target_profile
        );
        Ok(pending.target_profile)
    }

    pub async fn rollback(&self, expected_tx_id: Option<&str>) -> Result<String> {
        let _lock = self.acquire_lock()?;
        self.rollback_unlocked(expected_tx_id).await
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
                bail!("Health check failed: no active IPv4/IPv6 default route after applying profile");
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

    fn tx_is_pending(&self, tx_id: &str) -> Result<bool> {
        let _lock = self.acquire_lock()?;
        Ok(self
            .load_state()?
            .pending_transaction
            .as_ref()
            .map(|p| p.transaction_id.as_str())
            == Some(tx_id))
    }

    async fn revert_after_concurrent_rollback_unlocked(&self, tx_id: &str) -> anyhow::Error {
        let mut state = match self.load_state() {
            Ok(st) if st.pending_transaction.is_some() => {
                return anyhow::anyhow!(
                    "Transaction '{}' was rolled back while apply was in progress and another                      transaction is now pending; not reverting",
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
            self.save_state(&state).ok();
        }
        if failures.is_empty() {
            anyhow::anyhow!(
                "Transaction '{}' was rolled back while apply was in progress; changes applied                  in the meantime were reverted",
                tx_id
            )
        } else {
            anyhow::anyhow!(
                "Transaction '{}' was rolled back while apply was in progress and reverting the                  late changes failed ({}); inspect the host and re-run rollback",
                tx_id,
                failures.join("; ")
            )
        }
    }

    async fn rollback_unlocked(&self, expected_tx_id: Option<&str>) -> Result<String> {
        let mut state = self.load_state()?;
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

        let snap_dir = self.state_dir.join("snapshots").join(&pending.transaction_id);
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
            pending.phase = TransactionPhase::RecoveryRequired;
            state.pending_transaction = Some(pending);
            state.recovery_required = true;
            state.recovery_reason = Some(reason.clone());
            self.save_state(&state)?;
            self.prune_old_snapshots(Some(&keep_id));
            bail!(
                "Rollback encountered errors (entered RECOVERY_REQUIRED state): {}",
                reason
            );
        }

        state.pending_transaction = None;
        state.recovery_required = false;
        state.recovery_reason = None;
        Self::record_pending_reboot(&mut state, reboot_reasons);
        self.save_state(&state)?;

        self.disarm_external_watchdog(&pending.transaction_id).await;
        self.prune_old_snapshots(None);
        Ok(pending.transaction_id)
    }
}
