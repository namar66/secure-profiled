pub mod firewalld;
pub mod resolved;
pub mod sysctl;
pub mod units;

use crate::profile::Profile;
use crate::sys_ops::{LiveSystemOps, SystemOps};
use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditStatus {
    Pass,
    Drift,
    Unsupported,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditItem {
    pub subsystem: String,
    pub key: String,
    pub expected: String,
    pub actual: String,
    pub status: AuditStatus,
    pub compliant: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffItem {
    pub subsystem: String,
    pub key: String,
    pub current: String,
    pub target: String,
    pub shadowed_by: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct BackendOutcome {
    pub pending_reboot_reasons: Vec<String>,
}

#[derive(Clone)]
pub struct SystemPaths {
    pub state_dir: PathBuf,
    pub run_root: PathBuf,
    pub etc_root: PathBuf,
    pub dry_run_root: PathBuf,
    pub dry_run_mode: bool,
    pub ops: Arc<dyn SystemOps>,
}

impl SystemPaths {
    pub fn live(
        state_dir: PathBuf,
        run_root: PathBuf,
        etc_root: PathBuf,
        dry_run_root: PathBuf,
        dry_run_mode: bool,
    ) -> Self {
        Self {
            state_dir,
            run_root,
            etc_root,
            dry_run_root,
            dry_run_mode,
            ops: Arc::new(LiveSystemOps::default()),
        }
    }

    pub fn dry_run_root_opt(&self) -> Option<&Path> {
        self.dry_run_mode.then_some(self.dry_run_root.as_path())
    }

    pub fn validate_dry_run_roots(&self) -> Result<()> {
        if !self.dry_run_mode {
            return Ok(());
        }
        crate::ensure_dry_run_paths_allowed(
            &self.dry_run_root,
            [
                ("state_dir", self.state_dir.as_path()),
                ("run_root", self.run_root.as_path()),
                ("etc_root", self.etc_root.as_path()),
            ],
        )
    }
}

#[async_trait]
pub trait SubsystemBackend: Send + Sync {
    fn name(&self) -> &'static str;

    async fn diff(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<DiffItem>>;
    async fn audit(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<AuditItem>>;

    async fn capture_snapshot(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<()>;
    async fn apply_runtime(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        timeout_secs: u64,
    ) -> Result<BackendOutcome>;
    async fn persist_confirmed(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<BackendOutcome>;
    async fn rollback(&self, paths: &SystemPaths, snap_dir: &Path) -> Result<BackendOutcome>;
}

pub fn atomic_write_synced(target: &Path, content: &str) -> Result<()> {
    atomic_write_synced_with_mode(target, content, None, None)
}

pub fn atomic_write_synced_and_root(
    target: &Path,
    content: &str,
    dry_run_root: Option<&Path>,
) -> Result<()> {
    atomic_write_synced_with_mode_and_root(target, content, None, None, dry_run_root)
}

pub fn atomic_write_synced_with_mode_and_root(
    target: &Path,
    content: &str,
    mode: Option<u32>,
    group: Option<&str>,
    dry_run_root: Option<&Path>,
) -> Result<()> {
    if let Some(root) = dry_run_root {
        return crate::dry_run::DryRunRoot::open(root)?.atomic_write(
            target,
            content.as_bytes(),
            mode,
            group,
        );
    }
    atomic_write_synced_with_mode(target, content, mode, group)
}

/// Atomically writes `content` to `target` via a `create_new` (`O_CREAT|O_EXCL`) temp file,
/// applying optional `group` ownership and exact octal `mode` *before* renaming into place so
/// restrictive permissions (e.g. `0600` or `0640`) never experience a world-readable race window.
pub fn atomic_write_synced_with_mode(
    target: &Path,
    content: &str,
    mode: Option<u32>,
    group: Option<&str>,
) -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let raw_parent = target.parent().ok_or_else(|| {
        anyhow::anyhow!("Target path {} has no parent directory", target.display())
    })?;
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    fs::create_dir_all(parent)?;

    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{}.tmp.{}.{}", fname, std::process::id(), seq));
    let init_mode = mode.unwrap_or(0o644);

    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(init_mode)
            .open(&tmp)
            .with_context(|| format!("Failed creating temp file {}", tmp.display()))?;
        file.write_all(content.as_bytes())?;
        if let Some(grp) = group {
            if let Some(chgrp_bin) = ["/usr/bin/chgrp", "/bin/chgrp"]
                .into_iter()
                .find(|p| Path::new(p).exists())
            {
                let out = std::process::Command::new(chgrp_bin)
                    .arg("--")
                    .arg(grp)
                    .arg(&tmp)
                    .output()
                    .with_context(|| {
                        format!(
                            "Failed invoking {} for group '{}' on {}",
                            chgrp_bin,
                            grp,
                            target.display()
                        )
                    })?;
                if !out.status.success() {
                    anyhow::bail!(
                        "Failed setting group '{}' on {} via {}: {}",
                        grp,
                        target.display(),
                        chgrp_bin,
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
            } else {
                anyhow::bail!(
                    "Cannot set group '{}' on {}: neither /usr/bin/chgrp nor /bin/chgrp was found",
                    grp,
                    target.display()
                );
            }
        }
        if let Some(exact_mode) = mode {
            file.set_permissions(fs::Permissions::from_mode(exact_mode))
                .with_context(|| {
                    format!(
                        "Failed setting permissions {:04o} on {}",
                        exact_mode,
                        tmp.display()
                    )
                })?;
        }
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        fs::remove_file(&tmp).ok();
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp, target)
        .with_context(|| format!("Failed renaming {} to {}", tmp.display(), target.display()))
    {
        fs::remove_file(&tmp).ok();
        return Err(e);
    }

    let dir_file = File::open(parent)
        .with_context(|| format!("Failed opening parent directory {}", parent.display()))?;
    dir_file
        .sync_all()
        .with_context(|| format!("Failed syncing parent directory {}", parent.display()))?;
    Ok(())
}

pub async fn relabel_if_selinux(paths: &SystemPaths, target: &Path) {
    if paths.dry_run_mode {
        return;
    }
    paths.ops.restorecon(target).await;
}
