pub mod firewalld;
pub mod resolved;
pub mod sysctl;
pub mod units;

use crate::profile::Profile;
use crate::sys_ops::{LiveSystemOps, SystemOps};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use rustix::fs as rx;
use rustix::io::Errno;
use rustix::process::{geteuid, Gid, Uid};
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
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

    /// Snapshot-aware apply path. Backends that do not need transaction
    /// snapshot data keep their existing behavior through this default.
    async fn apply_runtime_with_snapshot(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        _snap_dir: &Path,
        timeout_secs: u64,
    ) -> Result<BackendOutcome> {
        self.apply_runtime(profile, paths, timeout_secs).await
    }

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

fn process_umask() -> u32 {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(val) = line.strip_prefix("Umask:") {
                if let Ok(mask) = u32::from_str_radix(val.trim(), 8) {
                    return mask & 0o777;
                }
            }
        }
    }
    0o077
}

/// Atomically writes `content` to `target` via a `create_new` (`O_CREAT|O_EXCL`) temp file,
/// applying optional `group` ownership and exact octal `mode` *before* renaming into place so
/// restrictive permissions (e.g. `0600` or `0640`) never experience a world-readable race window.
/// When `mode` is `None`, the final permissions preserve `0644 & !umask` (matching `O_CREAT`
/// semantics and dry-run parity) while still keeping the temp file `0600` until written and
/// group-adjusted.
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
    let final_mode = match mode {
        Some(m) => m & 0o7777,
        None => 0o644 & !process_umask(),
    };

    // SEC-08: always create temp file restrictively (0600, O_NOFOLLOW) so neither world-read
    // nor setgid-group-read races can occur before fchown/fchmod on the open file descriptor.
    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("Failed creating temp file {}", tmp.display()))?;
        file.write_all(content.as_bytes())?;
        if let Some(grp) = group {
            let gid = crate::dry_run::resolve_group(grp).with_context(|| {
                format!("Failed resolving group '{}' for {}", grp, target.display())
            })?;
            rx::fchown(&file, None, Some(gid)).with_context(|| {
                format!(
                    "Failed setting group '{}' (gid {}) on {}",
                    grp,
                    gid.as_raw(),
                    target.display()
                )
            })?;
        }
        file.set_permissions(fs::Permissions::from_mode(final_mode))
            .with_context(|| {
                format!(
                    "Failed setting permissions {:04o} on {}",
                    final_mode,
                    tmp.display()
                )
            })?;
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

const SAFE_DIR_FLAGS: rx::OFlags = rx::OFlags::RDONLY
    .union(rx::OFlags::DIRECTORY)
    .union(rx::OFlags::CLOEXEC)
    .union(rx::OFlags::NOFOLLOW);

const MAX_SAFE_BACKUP_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviousFileSnapshot {
    pub content: Vec<u8>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub dev: u64,
    pub ino: u64,
}

/// Typed error marker attached to an `anyhow::Error` chain when a post-rename write error occurred
/// AND the automatic rollback of that target ALSO failed (F-03). Callers check for this marker
/// via `err.chain().any(|c| c.downcast_ref::<PostRenameRollbackFailed>().is_some())` so joint
/// profile+signature transactions NEVER report an unqualified clean `"reverted"` when signature
/// rollback failed.
#[derive(Debug)]
pub struct PostRenameRollbackFailed {
    pub target: PathBuf,
    pub rollback_error: String,
    pub sync_error: anyhow::Error,
}

impl std::fmt::Display for PostRenameRollbackFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Parent sync failed after rename and rollback of '{}' also failed: {}",
            self.target.display(),
            self.rollback_error
        )
    }
}

impl std::error::Error for PostRenameRollbackFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.sync_error.as_ref())
    }
}

/// Typed error marker returned when a pre-rename leaf identity check (`ExpectedLeaf::Absent` or
/// `ExpectedLeaf::Matches(dev, ino)`) detects concurrent modification, creation, or removal of
/// the target file between snapshot and `renameat` (F-03). Callers in joint profile+signature
/// transactions check for this marker so a pre-rename signature conflict is NEVER misreported as
/// a clean revert of both profile and signature.
#[derive(Debug)]
pub struct PreRenameLeafConflict {
    pub target: PathBuf,
    pub detail: String,
}

impl std::fmt::Display for PreRenameLeafConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Refusing to overwrite '{}': {}",
            self.target.display(),
            self.detail
        )
    }
}

impl std::error::Error for PreRenameLeafConflict {}

enum SafeTargetInner {
    DryRun {
        root: crate::dry_run::DryRunRoot,
        parent_dir: File,
        file_name: OsString,
        target_path: PathBuf,
    },
    Live {
        parent_dir: File,
        file_name: OsString,
        target_path: PathBuf,
    },
}

/// Descriptor-pinned file target that refuses symlinked parent components and target symlinks
/// across backup read, restrictive (`0600`) temp-file atomic write, and rollback.
pub struct SafeDirectFileTarget {
    inner: SafeTargetInner,
}

pub(crate) fn open_existing_parent_dir_nofollow(parent: &Path, full_target: &Path) -> Result<File> {
    open_live_parent_dir_nofollow(parent, full_target, false)
}

fn open_live_parent_dir_nofollow(
    parent: &Path,
    full_target: &Path,
    create_parents: bool,
) -> Result<File> {
    let abs_parent = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()
            .context("Failed resolving current working directory for output path")?
            .join(parent)
    };

    let mut components: Vec<OsString> = Vec::new();
    for comp in abs_parent.components() {
        match comp {
            Component::RootDir => {}
            Component::CurDir => {}
            Component::Normal(part) => components.push(part.to_os_string()),
            Component::ParentDir => {
                bail!(
                    "Refusing output path '{}' containing parent directory traversal ('..')",
                    full_target.display()
                );
            }
            Component::Prefix(_) => {
                bail!("Unsupported path prefix in '{}'", full_target.display());
            }
        }
    }

    let root_fd = rx::openat(
        rx::CWD,
        "/",
        rx::OFlags::RDONLY | rx::OFlags::DIRECTORY | rx::OFlags::CLOEXEC,
        rx::Mode::empty(),
    )
    .context("Failed opening root directory '/'")?;
    let mut current = File::from(root_fd);
    let resolve = rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS;

    for component in &components {
        let fd = match rx::openat2(
            &current,
            component,
            SAFE_DIR_FLAGS,
            rx::Mode::empty(),
            resolve,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if create_parents => {
                match rx::mkdirat(&current, component, rx::Mode::from_raw_mode(0o755)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!(
                                "Failed creating directory component '{}' for '{}'",
                                Path::new(component).display(),
                                full_target.display()
                            )
                        });
                    }
                }
                rx::openat2(
                    &current,
                    component,
                    SAFE_DIR_FLAGS,
                    rx::Mode::empty(),
                    resolve,
                )
                .map_err(|err| map_dir_open_error(err, component, full_target))?
            }
            Err(err) => return Err(map_dir_open_error(err, component, full_target)),
        };
        current = File::from(fd);
    }

    Ok(current)
}

fn map_dir_open_error(err: Errno, component: &OsStr, full_target: &Path) -> anyhow::Error {
    if matches!(err, Errno::LOOP | Errno::XDEV) {
        anyhow::anyhow!(
            "Refusing to traverse symlinked parent directory component '{}' for '{}'",
            Path::new(component).display(),
            full_target.display()
        )
    } else if err == Errno::NOSYS {
        anyhow::anyhow!("openat2() is unavailable (ENOSYS); refusing weaker path resolution")
    } else {
        anyhow::Error::from(err).context(format!(
            "Failed opening parent directory component '{}' for '{}'",
            Path::new(component).display(),
            full_target.display()
        ))
    }
}

fn ensure_target_not_symlink_or_special(
    parent_dir: &File,
    file_name: &OsStr,
    target_path: &Path,
) -> Result<()> {
    match rx::statat(parent_dir, file_name, rx::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => match rx::FileType::from_raw_mode(st.st_mode) {
            rx::FileType::RegularFile => Ok(()),
            rx::FileType::Symlink => Err(anyhow::Error::new(PreRenameLeafConflict {
                target: target_path.to_path_buf(),
                detail: "target entry is now a symlink".to_string(),
            })
            .context(format!(
                "Refusing to read or overwrite symlink '{}'",
                target_path.display()
            ))),
            _ => Err(anyhow::Error::new(PreRenameLeafConflict {
                target: target_path.to_path_buf(),
                detail: "target entry is now a non-regular file".to_string(),
            })
            .context(format!(
                "Refusing to overwrite non-regular file '{}'",
                target_path.display()
            ))),
        },
        Err(Errno::NOENT) => Ok(()),
        Err(err) => Err(err).with_context(|| {
            format!(
                "Failed inspecting target file '{}' safely",
                target_path.display()
            )
        }),
    }
}

impl SafeDirectFileTarget {
    pub fn open(target_path: &Path, dry_run_root: Option<&Path>) -> Result<Self> {
        Self::open_internal(target_path, dry_run_root, true)
    }

    /// Opens a descriptor-pinned target whose parent directory MUST already exist (C2: never
    /// creates missing parent directories via `mkdirat` in either live or dry-run mode).
    pub fn open_existing_parent(target_path: &Path, dry_run_root: Option<&Path>) -> Result<Self> {
        Self::open_internal(target_path, dry_run_root, false)
    }

    pub(crate) fn from_open_parent_dir(
        parent_dir: File,
        file_name: OsString,
        target_path: PathBuf,
    ) -> Self {
        Self {
            inner: SafeTargetInner::Live {
                parent_dir,
                file_name,
                target_path,
            },
        }
    }

    /// Read-only filesystem preflight for an output path before running expensive or side-effecting
    /// steps such as `build_wizard_profile()` / `--probe-units` (N3 / R8-A):
    /// - Rejects `..` traversal components and invalid file names.
    /// - Walks all existing ancestor/parent components with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`
    ///   (without calling `mkdirat`, so missing ancestors are permitted).
    /// - If the parent directory already exists, inspects the final entry with `SYMLINK_NOFOLLOW`
    ///   and rejects any existing symlink (valid or dangling) or non-regular file.
    /// - Returns `Ok(Some(Self))` pinned to the existing parent directory when the parent already
    ///   exists (so direct callers can reuse the exact pinned `SafeDirectFileTarget`), or
    ///   `Ok(None)` when an ancestor directory does not yet exist.
    pub fn preflight_readonly_or_open_existing(
        target_path: &Path,
        dry_run_root: Option<&Path>,
    ) -> Result<Option<Self>> {
        Self::preflight_readonly_or_open_existing_opts(target_path, dry_run_root, false)
    }

    /// Like `preflight_readonly_or_open_existing`, with `allow_eacces = true` for unprivileged
    /// online D-Bus clients (F-04): when the client lacks permission to traverse a root-owned
    /// ancestor (`EACCES`/`EPERM`), defers filesystem validation to the privileged daemon rather
    /// than aborting before Polkit/D-Bus authorization, while still failing fast on any
    /// observable symlink or non-regular target.
    pub fn preflight_readonly_or_open_existing_opts(
        target_path: &Path,
        dry_run_root: Option<&Path>,
        allow_eacces: bool,
    ) -> Result<Option<Self>> {
        if target_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            bail!(
                "Refusing target path '{}' containing '..'",
                target_path.display()
            );
        }
        let file_name = target_path
            .file_name()
            .filter(|n| !n.is_empty() && *n != OsStr::new(".") && *n != OsStr::new(".."))
            .map(OsStr::to_os_string)
            .with_context(|| {
                format!(
                    "Target path '{}' has no valid file name",
                    target_path.display()
                )
            })?;

        let raw_parent = target_path.parent().unwrap_or_else(|| Path::new(""));
        let parent = if raw_parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            raw_parent
        };

        if let Some(root) = dry_run_root {
            let dry_root = crate::dry_run::DryRunRoot::open(root)?;
            if let Err(err) = dry_root.validate_path(target_path) {
                let is_eacces = allow_eacces
                    && err.chain().any(|cause| {
                        cause
                            .downcast_ref::<Errno>()
                            .is_some_and(|e| matches!(*e, Errno::ACCESS | Errno::PERM))
                            || cause
                                .downcast_ref::<std::io::Error>()
                                .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
                    });
                if is_eacces {
                    return Ok(None);
                }
                return Err(err);
            }
            return match dry_root.open_directory(parent) {
                Ok(parent_dir) => {
                    if let Err(err) =
                        ensure_target_not_symlink_or_special(&parent_dir, &file_name, target_path)
                    {
                        let is_eacces = allow_eacces
                            && err.chain().any(|cause| {
                                cause
                                    .downcast_ref::<Errno>()
                                    .is_some_and(|e| matches!(*e, Errno::ACCESS | Errno::PERM))
                            });
                        if is_eacces {
                            return Ok(None);
                        }
                        return Err(err);
                    }
                    Ok(Some(Self {
                        inner: SafeTargetInner::DryRun {
                            root: dry_root,
                            parent_dir,
                            file_name,
                            target_path: target_path.to_path_buf(),
                        },
                    }))
                }
                Err(err) => {
                    let is_not_found = err.chain().any(|cause| {
                        cause
                            .downcast_ref::<Errno>()
                            .is_some_and(|e| *e == Errno::NOENT)
                            || cause
                                .downcast_ref::<std::io::Error>()
                                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                    });
                    let is_eacces = allow_eacces
                        && err.chain().any(|cause| {
                            cause
                                .downcast_ref::<Errno>()
                                .is_some_and(|e| matches!(*e, Errno::ACCESS | Errno::PERM))
                                || cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
                                    io.kind() == std::io::ErrorKind::PermissionDenied
                                })
                        });
                    if is_not_found || is_eacces {
                        Ok(None)
                    } else {
                        Err(err)
                    }
                }
            };
        }

        let abs_parent = if parent.is_absolute() {
            parent.to_path_buf()
        } else {
            std::env::current_dir()
                .context("Failed resolving current working directory for output path")?
                .join(parent)
        };
        let mut components: Vec<OsString> = Vec::new();
        for comp in abs_parent.components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(part) => components.push(part.to_os_string()),
                Component::ParentDir => {
                    bail!(
                        "Refusing output path '{}' containing parent directory traversal ('..')",
                        target_path.display()
                    );
                }
                Component::Prefix(_) => {
                    bail!("Unsupported path prefix in '{}'", target_path.display());
                }
            }
        }

        let root_fd = rx::openat(
            rx::CWD,
            "/",
            rx::OFlags::RDONLY | rx::OFlags::DIRECTORY | rx::OFlags::CLOEXEC,
            rx::Mode::empty(),
        )
        .context("Failed opening root directory '/'")?;
        let mut current = File::from(root_fd);
        let resolve = rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS;

        for component in &components {
            match rx::openat2(
                &current,
                component,
                SAFE_DIR_FLAGS,
                rx::Mode::empty(),
                resolve,
            ) {
                Ok(fd) => current = File::from(fd),
                Err(Errno::NOENT) => return Ok(None),
                Err(Errno::ACCESS | Errno::PERM) if allow_eacces => return Ok(None),
                Err(err) => return Err(map_dir_open_error(err, component, target_path)),
            }
        }

        if let Err(err) = ensure_target_not_symlink_or_special(&current, &file_name, target_path) {
            if allow_eacces
                && err.chain().any(|cause| {
                    cause
                        .downcast_ref::<Errno>()
                        .is_some_and(|e| matches!(*e, Errno::ACCESS | Errno::PERM))
                })
            {
                return Ok(None);
            }
            return Err(err);
        }
        Ok(Some(Self {
            inner: SafeTargetInner::Live {
                parent_dir: current,
                file_name,
                target_path: target_path.to_path_buf(),
            },
        }))
    }

    /// Derives a sibling target (such as `<profile>.toml.sig`) anchored strictly on the EXACT SAME
    /// pinned parent directory FD as `self`, preventing parent-generation drift between profile
    /// writes and sidecar signature writes (F-01).
    pub fn sibling_target(&self, sibling_path: PathBuf) -> Result<Self> {
        let file_name = sibling_path
            .file_name()
            .filter(|n| !n.is_empty() && *n != OsStr::new(".") && *n != OsStr::new(".."))
            .map(OsStr::to_os_string)
            .with_context(|| {
                format!(
                    "Sibling target path '{}' has no valid file name",
                    sibling_path.display()
                )
            })?;
        match &self.inner {
            SafeTargetInner::Live { parent_dir, .. } => Ok(Self {
                inner: SafeTargetInner::Live {
                    parent_dir: parent_dir.try_clone().with_context(|| {
                        format!(
                            "Failed cloning pinned parent descriptor for '{}'",
                            sibling_path.display()
                        )
                    })?,
                    file_name,
                    target_path: sibling_path,
                },
            }),
            SafeTargetInner::DryRun {
                root, parent_dir, ..
            } => Ok(Self {
                inner: SafeTargetInner::DryRun {
                    root: crate::dry_run::DryRunRoot::open(root.path())?,
                    parent_dir: parent_dir.try_clone().with_context(|| {
                        format!(
                            "Failed cloning pinned dry-run parent descriptor for '{}'",
                            sibling_path.display()
                        )
                    })?,
                    file_name,
                    target_path: sibling_path,
                },
            }),
        }
    }

    /// Verifies that the target's parent pathname still resolves to the exact same `(dev, ino)`
    /// directory as the pinned parent FD (F-01: detects parent-directory replacement between
    /// preflight and write/sign in both live and dry-run modes).
    pub fn verify_parent_unchanged(&self) -> Result<()> {
        let (parent_dir, target_path) = match &self.inner {
            SafeTargetInner::Live {
                parent_dir,
                target_path,
                ..
            }
            | SafeTargetInner::DryRun {
                parent_dir,
                target_path,
                ..
            } => (parent_dir, target_path),
        };
        let raw_parent = target_path.parent().unwrap_or_else(|| Path::new(""));
        let parent_path = if raw_parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            raw_parent
        };
        let pinned_meta = parent_dir.metadata().with_context(|| {
            format!(
                "Failed stating pinned parent directory for '{}'",
                target_path.display()
            )
        })?;
        let live_meta = fs::symlink_metadata(parent_path).with_context(|| {
            format!(
                "Parent directory '{}' for '{}' moved or vanished before write",
                parent_path.display(),
                target_path.display()
            )
        })?;
        if !live_meta.is_dir()
            || live_meta.dev() != pinned_meta.dev()
            || live_meta.ino() != pinned_meta.ino()
        {
            bail!(
                "Parent directory '{}' for '{}' changed identity (dev/ino) before write",
                parent_path.display(),
                target_path.display()
            );
        }
        Ok(())
    }

    fn open_internal(
        target_path: &Path,
        dry_run_root: Option<&Path>,
        create_parents: bool,
    ) -> Result<Self> {
        if target_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            bail!(
                "Refusing target path '{}' containing '..'",
                target_path.display()
            );
        }
        let file_name = target_path
            .file_name()
            .filter(|n| !n.is_empty() && *n != OsStr::new(".") && *n != OsStr::new(".."))
            .map(OsStr::to_os_string)
            .with_context(|| {
                format!(
                    "Target path '{}' has no valid file name",
                    target_path.display()
                )
            })?;

        let raw_parent = target_path.parent().unwrap_or_else(|| Path::new(""));
        let parent = if raw_parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            raw_parent
        };

        if let Some(root) = dry_run_root {
            let dry_root = crate::dry_run::DryRunRoot::open(root)?;
            // F-01: always pin the dry-run parent directory FD up front (creating parents if
            // requested) so profile read, write, verify read, sibling sidecar, and rollback all
            // operate on the exact same parent directory generation.
            let parent_dir = dry_root
                .open_or_create_directory(parent, create_parents)
                .with_context(|| {
                    if create_parents {
                        format!(
                            "Failed opening/creating dry-run parent directory '{}' for '{}'",
                            parent.display(),
                            target_path.display()
                        )
                    } else {
                        format!(
                            "Refusing to create missing parent directory '{}' for '{}'",
                            parent.display(),
                            target_path.display()
                        )
                    }
                })?;
            return Ok(Self {
                inner: SafeTargetInner::DryRun {
                    root: dry_root,
                    parent_dir,
                    file_name,
                    target_path: target_path.to_path_buf(),
                },
            });
        }

        let parent_dir = open_live_parent_dir_nofollow(parent, target_path, create_parents)?;
        Ok(Self {
            inner: SafeTargetInner::Live {
                parent_dir,
                file_name,
                target_path: target_path.to_path_buf(),
            },
        })
    }

    pub fn atomic_write_default_mode(&self, content: &[u8]) -> Result<()> {
        let mode = 0o644 & !process_umask();
        self.atomic_write(content, mode, None)
    }

    pub fn atomic_write_default_mode_with_rollback(
        &self,
        content: &[u8],
        previous: Option<&PreviousFileSnapshot>,
    ) -> Result<(u64, u64)> {
        let mode = 0o644 & !process_umask();
        self.atomic_write_with_rollback_tracked(content, mode, None, previous)
    }

    pub(crate) fn atomic_write_default_mode_with_hooks<F1, F2>(
        &self,
        content: &[u8],
        previous: Option<&PreviousFileSnapshot>,
        sync_parent: F1,
        rollback_sync_parent: F2,
    ) -> Result<(u64, u64)>
    where
        F1: FnOnce(&File) -> Result<()>,
        F2: FnOnce(&File) -> Result<()>,
    {
        let mode = 0o644 & !process_umask();
        self.atomic_write_with_sync_and_rollback_hooks(
            content,
            mode,
            None,
            previous,
            sync_parent,
            rollback_sync_parent,
        )
    }

    pub fn read_existing(&self) -> Result<Option<PreviousFileSnapshot>> {
        match &self.inner {
            SafeTargetInner::DryRun {
                root,
                parent_dir,
                file_name,
                target_path,
            } => {
                let read_res = root.read_file_snapshot_in_dir(
                    parent_dir,
                    file_name,
                    target_path,
                    Some(MAX_SAFE_BACKUP_BYTES),
                );
                match read_res {
                    Ok(snap) => Ok(Some(PreviousFileSnapshot {
                        content: snap.content,
                        mode: snap.mode,
                        uid: snap.uid,
                        gid: snap.gid,
                        dev: snap.dev,
                        ino: snap.ino,
                    })),
                    Err(error) => {
                        let not_found = error.chain().any(|cause| {
                            cause
                                .downcast_ref::<std::io::Error>()
                                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                                || cause
                                    .downcast_ref::<Errno>()
                                    .is_some_and(|io| *io == Errno::NOENT)
                        });
                        if not_found {
                            Ok(None)
                        } else {
                            Err(error)
                        }
                    }
                }
            }
            SafeTargetInner::Live {
                parent_dir,
                file_name,
                target_path,
            } => {
                let fd = match rx::openat2(
                    parent_dir,
                    file_name,
                    rx::OFlags::RDONLY
                        | rx::OFlags::CLOEXEC
                        | rx::OFlags::NOFOLLOW
                        | rx::OFlags::NONBLOCK,
                    rx::Mode::empty(),
                    rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS,
                ) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT) => return Ok(None),
                    Err(Errno::LOOP | Errno::XDEV) => {
                        bail!(
                            "Refusing to read or overwrite symlink '{}'",
                            target_path.display()
                        );
                    }
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!(
                                "Failed opening existing file '{}' safely",
                                target_path.display()
                            )
                        });
                    }
                };
                let file = File::from(fd);
                let meta = file.metadata().with_context(|| {
                    format!("Failed inspecting metadata of '{}'", target_path.display())
                })?;
                if !meta.is_file() {
                    bail!(
                        "Refusing to read or overwrite non-regular file '{}'",
                        target_path.display()
                    );
                }
                if meta.len() > MAX_SAFE_BACKUP_BYTES {
                    bail!(
                        "Refusing to back up oversized existing file '{}' ({} bytes > {} bytes)",
                        target_path.display(),
                        meta.len(),
                        MAX_SAFE_BACKUP_BYTES
                    );
                }
                let mut content = Vec::new();
                file.take(MAX_SAFE_BACKUP_BYTES + 1)
                    .read_to_end(&mut content)
                    .with_context(|| {
                        format!("Failed reading existing file '{}'", target_path.display())
                    })?;
                if content.len() as u64 > MAX_SAFE_BACKUP_BYTES {
                    bail!(
                        "Refusing to back up oversized existing file '{}'",
                        target_path.display()
                    );
                }
                Ok(Some(PreviousFileSnapshot {
                    content,
                    mode: meta.permissions().mode() & 0o7777,
                    uid: meta.uid(),
                    gid: meta.gid(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                }))
            }
        }
    }

    pub fn atomic_write_with_group(
        &self,
        content: &[u8],
        mode: u32,
        group: Option<&str>,
    ) -> Result<()> {
        let restore_owner = match group {
            Some(grp) => {
                let gid = crate::dry_run::resolve_group(grp)?;
                Some((geteuid().as_raw(), gid.as_raw()))
            }
            None => None,
        };
        self.atomic_write(content, mode, restore_owner)
    }

    pub fn atomic_write(
        &self,
        content: &[u8],
        mode: u32,
        restore_owner: Option<(u32, u32)>,
    ) -> Result<()> {
        match &self.inner {
            SafeTargetInner::DryRun {
                root,
                parent_dir,
                file_name,
                target_path,
            } => root.atomic_write_in_dir(
                parent_dir,
                file_name,
                target_path,
                content,
                Some(mode & 0o7777),
                restore_owner,
            ),
            SafeTargetInner::Live {
                parent_dir,
                file_name,
                target_path,
            } => {
                use std::sync::atomic::{AtomicU64, Ordering};
                static SAFE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

                ensure_target_not_symlink_or_special(parent_dir, file_name, target_path)?;

                let seq = SAFE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let mut temp_name = OsString::from(".");
                temp_name.push(file_name);
                temp_name.push(format!(".tmp.{}.{}", std::process::id(), seq));

                // Create temp file restrictively (0600) inside the pinned parent directory FD.
                let fd = rx::openat2(
                    parent_dir,
                    &temp_name,
                    rx::OFlags::WRONLY
                        | rx::OFlags::CREATE
                        | rx::OFlags::EXCL
                        | rx::OFlags::CLOEXEC
                        | rx::OFlags::NOFOLLOW,
                    rx::Mode::from_raw_mode(0o600),
                    rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS,
                )
                .with_context(|| {
                    format!(
                        "Failed creating restrictive temp file for '{}'",
                        target_path.display()
                    )
                })?;

                let mut file = File::from(fd);
                let write_res = (|| -> Result<()> {
                    file.write_all(content)?;
                    if let Some((uid, gid)) = restore_owner {
                        // SEC-08 (R4): compare against the temp FD's actual st_uid/st_gid (not
                        // process EUID/EGID) so a setgid parent directory cannot cause fchown
                        // to be skipped when the requested group matches the process EGID.
                        let st = rx::fstat(&file).with_context(|| {
                            format!(
                                "Failed inspecting temp file for '{}'",
                                target_path.display()
                            )
                        })?;
                        let target_uid = (st.st_uid != uid).then(|| Uid::from_raw(uid));
                        let target_gid = (st.st_gid != gid).then(|| Gid::from_raw(gid));
                        if target_uid.is_some() || target_gid.is_some() {
                            rx::fchown(&file, target_uid, target_gid).with_context(|| {
                                format!(
                                    "Failed restoring ownership {}:{} on '{}'",
                                    uid,
                                    gid,
                                    target_path.display()
                                )
                            })?;
                        }
                    }
                    file.set_permissions(fs::Permissions::from_mode(mode & 0o7777))
                        .with_context(|| {
                            format!(
                                "Failed setting permissions {:04o} on '{}'",
                                mode & 0o7777,
                                target_path.display()
                            )
                        })?;
                    file.sync_all()?;
                    Ok(())
                })();

                if let Err(err) = write_res {
                    rx::unlinkat(parent_dir, &temp_name, rx::AtFlags::empty()).ok();
                    return Err(err);
                }

                if let Err(err) =
                    ensure_target_not_symlink_or_special(parent_dir, file_name, target_path)
                {
                    rx::unlinkat(parent_dir, &temp_name, rx::AtFlags::empty()).ok();
                    return Err(err);
                }

                if let Err(err) = rx::renameat(parent_dir, &temp_name, parent_dir, file_name) {
                    rx::unlinkat(parent_dir, &temp_name, rx::AtFlags::empty()).ok();
                    return Err(err).with_context(|| {
                        format!("Failed renaming temp file into '{}'", target_path.display())
                    });
                }

                parent_dir.sync_all().with_context(|| {
                    format!(
                        "Failed syncing parent directory of '{}'",
                        target_path.display()
                    )
                })?;
                Ok(())
            }
        }
    }

    /// Atomically writes `content` and, if any post-rename error occurs (such as `parent_dir.sync_all()`
    /// failing after `renameat` already exposed the new file), immediately rolls back to `previous`
    /// (bound to the written leaf `(dev, ino)` identity) before returning the error (F-03 / N1).
    /// Pre-rename errors return immediately without triggering rollback in both live and dry-run modes.
    pub fn atomic_write_with_rollback(
        &self,
        content: &[u8],
        mode: u32,
        restore_owner: Option<(u32, u32)>,
        previous: Option<&PreviousFileSnapshot>,
    ) -> Result<()> {
        self.atomic_write_with_rollback_tracked(content, mode, restore_owner, previous)
            .map(|_| ())
    }

    /// Like `atomic_write_with_rollback`, returning the newly installed leaf `(dev, ino)` identity
    /// so outer multi-file transactions (profile + signature) can bind subsequent rollback checks
    /// strictly to the leaf generation written by this operation (F-03).
    pub fn atomic_write_with_rollback_tracked(
        &self,
        content: &[u8],
        mode: u32,
        restore_owner: Option<(u32, u32)>,
        previous: Option<&PreviousFileSnapshot>,
    ) -> Result<(u64, u64)> {
        self.atomic_write_with_sync_hook(content, mode, restore_owner, previous, |dir| {
            dir.sync_all().map_err(anyhow::Error::from)
        })
    }

    pub(crate) fn atomic_write_with_sync_hook<F>(
        &self,
        content: &[u8],
        mode: u32,
        restore_owner: Option<(u32, u32)>,
        previous: Option<&PreviousFileSnapshot>,
        sync_parent: F,
    ) -> Result<(u64, u64)>
    where
        F: FnOnce(&File) -> Result<()>,
    {
        self.atomic_write_with_sync_and_rollback_hooks(
            content,
            mode,
            restore_owner,
            previous,
            sync_parent,
            |dir| dir.sync_all().map_err(anyhow::Error::from),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn atomic_write_with_sync_and_rollback_hooks<F1, F2>(
        &self,
        content: &[u8],
        mode: u32,
        restore_owner: Option<(u32, u32)>,
        previous: Option<&PreviousFileSnapshot>,
        sync_parent: F1,
        rollback_sync_parent: F2,
    ) -> Result<(u64, u64)>
    where
        F1: FnOnce(&File) -> Result<()>,
        F2: FnOnce(&File) -> Result<()>,
    {
        let expected_leaf = previous.map_or(crate::dry_run::ExpectedLeaf::Absent, |p| {
            crate::dry_run::ExpectedLeaf::Matches(p.dev, p.ino)
        });
        match &self.inner {
            SafeTargetInner::DryRun {
                root,
                parent_dir,
                file_name,
                target_path,
            } => {
                match root.atomic_write_in_dir_with_sync_hook(
                    parent_dir,
                    file_name,
                    target_path,
                    content,
                    Some(mode & 0o7777),
                    restore_owner,
                    expected_leaf,
                    sync_parent,
                ) {
                    Ok(written_id) => Ok(written_id),
                    Err(crate::dry_run::DryRunAtomicWriteError::PreRename(err)) => {
                        // F-03: pre-rename error never mutated the target leaf; never roll back.
                        Err(err)
                    }
                    Err(crate::dry_run::DryRunAtomicWriteError::PostRenameSync {
                        error,
                        written_dev,
                        written_ino,
                    }) => {
                        let err = error.context(format!(
                            "Failed syncing dry-run parent directory of '{}'",
                            target_path.display()
                        ));
                        if let Err(rb_err) = self.rollback_with_sync_hook(
                            previous,
                            Some((written_dev, written_ino)),
                            rollback_sync_parent,
                        ) {
                            return Err(anyhow::Error::new(PostRenameRollbackFailed {
                                target: target_path.clone(),
                                rollback_error: format!("{rb_err:#}"),
                                sync_error: err,
                            }));
                        }
                        Err(err).with_context(|| {
                            format!(
                                "Parent sync failed after rename; reverted '{}'",
                                target_path.display()
                            )
                        })
                    }
                }
            }
            SafeTargetInner::Live {
                parent_dir,
                file_name,
                target_path,
            } => {
                use std::sync::atomic::{AtomicU64, Ordering};
                static SAFE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

                ensure_target_not_symlink_or_special(parent_dir, file_name, target_path)?;

                let seq = SAFE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let mut temp_name = OsString::from(".");
                temp_name.push(file_name);
                temp_name.push(format!(".tmp.{}.{}", std::process::id(), seq));

                let fd = rx::openat2(
                    parent_dir,
                    &temp_name,
                    rx::OFlags::WRONLY
                        | rx::OFlags::CREATE
                        | rx::OFlags::EXCL
                        | rx::OFlags::CLOEXEC
                        | rx::OFlags::NOFOLLOW,
                    rx::Mode::from_raw_mode(0o600),
                    rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS,
                )
                .with_context(|| {
                    format!(
                        "Failed creating restrictive temp file for '{}'",
                        target_path.display()
                    )
                })?;

                let mut file = File::from(fd);
                let write_res = (|| -> Result<(u64, u64)> {
                    file.write_all(content)?;
                    let st = rx::fstat(&file).with_context(|| {
                        format!(
                            "Failed inspecting temp file for '{}'",
                            target_path.display()
                        )
                    })?;
                    if let Some((uid, gid)) = restore_owner {
                        let target_uid = (st.st_uid != uid).then(|| Uid::from_raw(uid));
                        let target_gid = (st.st_gid != gid).then(|| Gid::from_raw(gid));
                        if target_uid.is_some() || target_gid.is_some() {
                            rx::fchown(&file, target_uid, target_gid).with_context(|| {
                                format!(
                                    "Failed restoring ownership {}:{} on '{}'",
                                    uid,
                                    gid,
                                    target_path.display()
                                )
                            })?;
                        }
                    }
                    file.set_permissions(fs::Permissions::from_mode(mode & 0o7777))
                        .with_context(|| {
                            format!(
                                "Failed setting permissions {:04o} on '{}'",
                                mode & 0o7777,
                                target_path.display()
                            )
                        })?;
                    file.sync_all()?;
                    Ok((st.st_dev, st.st_ino))
                })();

                let (written_dev, written_ino) = match write_res {
                    Ok(id) => id,
                    Err(err) => {
                        rx::unlinkat(parent_dir, &temp_name, rx::AtFlags::empty()).ok();
                        return Err(err);
                    }
                };

                if let Err(err) =
                    ensure_target_not_symlink_or_special(parent_dir, file_name, target_path)
                {
                    rx::unlinkat(parent_dir, &temp_name, rx::AtFlags::empty()).ok();
                    return Err(err);
                }

                // F-03: verify right before `renameat` that the leaf still matches the captured
                // expectation (`Absent` for brand-new target, or exact `(dev, ino)` for an
                // existing snapshotted file). Under the best-effort POSIX threat model, this guards
                // against clobbering concurrent generations while acknowledging POSIX lacks an
                // atomic conditional `renameat` syscall against out-of-band root writers.
                let match_err = match expected_leaf {
                    crate::dry_run::ExpectedLeaf::Any => None,
                    crate::dry_run::ExpectedLeaf::Absent => {
                        match rx::statat(parent_dir, file_name, rx::AtFlags::SYMLINK_NOFOLLOW) {
                            Err(Errno::NOENT) => None,
                            Ok(_) => Some(anyhow::Error::new(PreRenameLeafConflict {
                                target: target_path.clone(),
                                detail: "target file was created concurrently after expected-absent snapshot"
                                    .to_string(),
                            })),
                            Err(err) => Some(anyhow::Error::from(err)),
                        }
                    }
                    crate::dry_run::ExpectedLeaf::Matches(prev_dev, prev_ino) => {
                        match rx::statat(parent_dir, file_name, rx::AtFlags::SYMLINK_NOFOLLOW) {
                            Ok(st) if st.st_dev == prev_dev && st.st_ino == prev_ino => None,
                            Ok(_) => Some(anyhow::Error::new(PreRenameLeafConflict {
                                target: target_path.clone(),
                                detail: "leaf file generation changed concurrently since snapshot"
                                    .to_string(),
                            })),
                            Err(Errno::NOENT) => Some(anyhow::Error::new(PreRenameLeafConflict {
                                target: target_path.clone(),
                                detail: "snapshotted file vanished concurrently before rename"
                                    .to_string(),
                            })),
                            Err(err) => Some(anyhow::Error::from(err)),
                        }
                    }
                };
                if let Some(err) = match_err {
                    rx::unlinkat(parent_dir, &temp_name, rx::AtFlags::empty()).ok();
                    return Err(err);
                }

                if let Err(err) = rx::renameat(parent_dir, &temp_name, parent_dir, file_name) {
                    rx::unlinkat(parent_dir, &temp_name, rx::AtFlags::empty()).ok();
                    return Err(err).with_context(|| {
                        format!("Failed renaming temp file into '{}'", target_path.display())
                    });
                }

                // Post-rename: target is now mutated on disk; if syncing parent_dir fails, roll
                // back to `previous` (checking our written leaf identity) before surfacing the error.
                if let Err(err) = sync_parent(parent_dir).with_context(|| {
                    format!(
                        "Failed syncing parent directory of '{}'",
                        target_path.display()
                    )
                }) {
                    if let Err(rb_err) = self.rollback_with_sync_hook(
                        previous,
                        Some((written_dev, written_ino)),
                        rollback_sync_parent,
                    ) {
                        return Err(anyhow::Error::new(PostRenameRollbackFailed {
                            target: target_path.clone(),
                            rollback_error: format!("{rb_err:#}"),
                            sync_error: err,
                        }));
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "Parent sync failed after rename; reverted '{}'",
                            target_path.display()
                        )
                    });
                }
                Ok((written_dev, written_ino))
            }
        }
    }

    /// Rolls back the target to `previous`, verifying that the current leaf file still matches
    /// `expected_current = Some((dev, ino))` (both upfront AND right before `renameat` on restore)
    /// so a concurrent writer's newer file generation is not overwritten or deleted (F-03).
    /// Propagates parent directory sync errors for both restored and unlinked targets.
    ///
    /// Threat-model scope (confirmed best-effort POSIX model): POSIX/Linux does not provide an
    /// atomic `renameat_if_inode_matches` or `unlinkat_if_inode_matches` syscall, so leaf
    /// `(dev, ino)` checking is serialized within the daemon mutation lock and provides
    /// best-effort detection against concurrent writers outside the daemon lock.
    pub fn rollback_if_unchanged(
        &self,
        previous: Option<&PreviousFileSnapshot>,
        expected_current: Option<(u64, u64)>,
    ) -> Result<()> {
        self.rollback_with_sync_hook(previous, expected_current, |dir| {
            dir.sync_all().map_err(anyhow::Error::from)
        })
    }

    pub(crate) fn rollback_with_sync_hook<F>(
        &self,
        previous: Option<&PreviousFileSnapshot>,
        expected_current: Option<(u64, u64)>,
        sync_parent: F,
    ) -> Result<()>
    where
        F: FnOnce(&File) -> Result<()>,
    {
        if let Some((exp_dev, exp_ino)) = expected_current {
            let (parent_dir, file_name, target_path) = match &self.inner {
                SafeTargetInner::Live {
                    parent_dir,
                    file_name,
                    target_path,
                }
                | SafeTargetInner::DryRun {
                    parent_dir,
                    file_name,
                    target_path,
                    ..
                } => (parent_dir, file_name, target_path),
            };
            match rx::statat(parent_dir, file_name, rx::AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    if rx::FileType::from_raw_mode(st.st_mode) != rx::FileType::RegularFile {
                        bail!(
                            "Refusing rollback of '{}': leaf entry is no longer a regular file",
                            target_path.display()
                        );
                    }
                    if st.st_dev != exp_dev || st.st_ino != exp_ino {
                        bail!(
                            "Refusing rollback of '{}': leaf file generation changed concurrently",
                            target_path.display()
                        );
                    }
                }
                Err(Errno::NOENT) => {
                    if previous.is_some() {
                        bail!(
                            "Refusing rollback of '{}': written leaf disappeared concurrently",
                            target_path.display()
                        );
                    }
                    // For a brand-new file that is already gone, sync parent directory and return.
                    sync_parent(parent_dir).with_context(|| {
                        format!(
                            "Failed syncing parent directory during rollback of '{}'",
                            target_path.display()
                        )
                    })?;
                    return Ok(());
                }
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "Failed verifying leaf identity before rollback of '{}'",
                            target_path.display()
                        )
                    });
                }
            }
        }

        match previous {
            Some(prev) => {
                let restore_expected = expected_current
                    .map_or(crate::dry_run::ExpectedLeaf::Any, |(d, i)| {
                        crate::dry_run::ExpectedLeaf::Matches(d, i)
                    });
                // Restore previous bytes/mode/owner with custom sync hook and pre-rename leaf
                // identity recheck so rollback sync failures and concurrent generations are never
                // silently swallowed.
                match &self.inner {
                    SafeTargetInner::DryRun {
                        root,
                        parent_dir,
                        file_name,
                        target_path,
                    } => root
                        .atomic_write_in_dir_with_sync_hook(
                            parent_dir,
                            file_name,
                            target_path,
                            &prev.content,
                            Some(prev.mode & 0o7777),
                            Some((prev.uid, prev.gid)),
                            restore_expected,
                            sync_parent,
                        )
                        .map(|_| ())
                        .map_err(|err| match err {
                            crate::dry_run::DryRunAtomicWriteError::PreRename(e) => e,
                            crate::dry_run::DryRunAtomicWriteError::PostRenameSync {
                                error,
                                ..
                            } => error,
                        }),
                    SafeTargetInner::Live {
                        parent_dir,
                        file_name,
                        target_path,
                    } => {
                        Self::live_atomic_write_in_dir(
                            parent_dir,
                            file_name,
                            target_path,
                            &prev.content,
                            prev.mode,
                            Some((prev.uid, prev.gid)),
                            restore_expected,
                            sync_parent,
                        )
                        .with_context(|| {
                            format!(
                                "Failed restoring previous state of '{}' during rollback",
                                target_path.display()
                            )
                        })?;
                        Ok(())
                    }
                }
            }
            None => match &self.inner {
                SafeTargetInner::DryRun {
                    root,
                    parent_dir,
                    file_name,
                    target_path,
                } => root.remove_regular_file_in_dir_with_sync_hook(
                    parent_dir,
                    file_name,
                    target_path,
                    sync_parent,
                ),
                SafeTargetInner::Live {
                    parent_dir,
                    file_name,
                    target_path,
                } => {
                    ensure_target_not_symlink_or_special(parent_dir, file_name, target_path)?;
                    match rx::unlinkat(parent_dir, file_name, rx::AtFlags::empty()) {
                        Ok(()) | Err(Errno::NOENT) => {}
                        Err(err) => {
                            return Err(err).with_context(|| {
                                format!(
                                    "Failed removing '{}' during rollback",
                                    target_path.display()
                                )
                            });
                        }
                    }
                    sync_parent(parent_dir).with_context(|| {
                        format!(
                            "Failed syncing parent directory after removing '{}' during rollback",
                            target_path.display()
                        )
                    })?;
                    Ok(())
                }
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn live_atomic_write_in_dir<F>(
        parent_dir: &File,
        file_name: &OsStr,
        target_path: &Path,
        content: &[u8],
        mode: u32,
        restore_owner: Option<(u32, u32)>,
        expected_leaf: crate::dry_run::ExpectedLeaf,
        sync_parent: F,
    ) -> Result<(u64, u64)>
    where
        F: FnOnce(&File) -> Result<()>,
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        static ROLLBACK_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

        ensure_target_not_symlink_or_special(parent_dir, file_name, target_path)?;

        let seq = ROLLBACK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut temp_name = OsString::from(".");
        temp_name.push(file_name);
        temp_name.push(format!(".rb.tmp.{}.{}", std::process::id(), seq));

        let fd = rx::openat2(
            parent_dir,
            &temp_name,
            rx::OFlags::WRONLY
                | rx::OFlags::CREATE
                | rx::OFlags::EXCL
                | rx::OFlags::CLOEXEC
                | rx::OFlags::NOFOLLOW,
            rx::Mode::from_raw_mode(0o600),
            rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS,
        )
        .with_context(|| {
            format!(
                "Failed creating restrictive temp file for '{}'",
                target_path.display()
            )
        })?;

        let mut file = File::from(fd);
        let write_res = (|| -> Result<(u64, u64)> {
            file.write_all(content)?;
            let st = rx::fstat(&file).with_context(|| {
                format!(
                    "Failed inspecting temp file for '{}'",
                    target_path.display()
                )
            })?;
            if let Some((uid, gid)) = restore_owner {
                let target_uid = (st.st_uid != uid).then(|| Uid::from_raw(uid));
                let target_gid = (st.st_gid != gid).then(|| Gid::from_raw(gid));
                if target_uid.is_some() || target_gid.is_some() {
                    rx::fchown(&file, target_uid, target_gid).with_context(|| {
                        format!(
                            "Failed restoring ownership {}:{} on '{}'",
                            uid,
                            gid,
                            target_path.display()
                        )
                    })?;
                }
            }
            file.set_permissions(fs::Permissions::from_mode(mode & 0o7777))
                .with_context(|| {
                    format!(
                        "Failed setting permissions {:04o} on '{}'",
                        mode & 0o7777,
                        target_path.display()
                    )
                })?;
            file.sync_all()?;
            Ok((st.st_dev, st.st_ino))
        })();

        let (written_dev, written_ino) = match write_res {
            Ok(id) => id,
            Err(err) => {
                rx::unlinkat(parent_dir, &temp_name, rx::AtFlags::empty()).ok();
                return Err(err);
            }
        };

        if let Err(err) = ensure_target_not_symlink_or_special(parent_dir, file_name, target_path) {
            rx::unlinkat(parent_dir, &temp_name, rx::AtFlags::empty()).ok();
            return Err(err);
        }

        let match_err = match expected_leaf {
            crate::dry_run::ExpectedLeaf::Any => None,
            crate::dry_run::ExpectedLeaf::Absent => {
                match rx::statat(parent_dir, file_name, rx::AtFlags::SYMLINK_NOFOLLOW) {
                    Err(Errno::NOENT) => None,
                    Ok(_) => Some(anyhow::Error::new(PreRenameLeafConflict {
                        target: target_path.to_path_buf(),
                        detail:
                            "target file was created concurrently after expected-absent snapshot"
                                .to_string(),
                    })),
                    Err(err) => Some(anyhow::Error::from(err)),
                }
            }
            crate::dry_run::ExpectedLeaf::Matches(exp_dev, exp_ino) => {
                match rx::statat(parent_dir, file_name, rx::AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) if st.st_dev == exp_dev && st.st_ino == exp_ino => None,
                    Ok(_) => Some(anyhow::Error::new(PreRenameLeafConflict {
                        target: target_path.to_path_buf(),
                        detail: "leaf file generation changed concurrently before restore rename"
                            .to_string(),
                    })),
                    Err(Errno::NOENT) => Some(anyhow::Error::new(PreRenameLeafConflict {
                        target: target_path.to_path_buf(),
                        detail: "written leaf vanished concurrently before restore rename"
                            .to_string(),
                    })),
                    Err(err) => Some(anyhow::Error::from(err)),
                }
            }
        };
        if let Some(err) = match_err {
            rx::unlinkat(parent_dir, &temp_name, rx::AtFlags::empty()).ok();
            return Err(err);
        }

        if let Err(err) = rx::renameat(parent_dir, &temp_name, parent_dir, file_name) {
            rx::unlinkat(parent_dir, &temp_name, rx::AtFlags::empty()).ok();
            return Err(err).with_context(|| {
                format!("Failed renaming temp file into '{}'", target_path.display())
            });
        }

        sync_parent(parent_dir).with_context(|| {
            format!(
                "Failed syncing parent directory of '{}'",
                target_path.display()
            )
        })?;
        Ok((written_dev, written_ino))
    }
}

#[cfg(test)]
mod f03_sync_rollback_tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn post_rename_parent_sync_failure_rolls_back_existing_and_new_files() {
        let tmp = TempDir::new().unwrap();

        // 1. Live pre-existing file (0640): injected post-rename sync_all failure MUST restore
        //    original bytes and mode 0640.
        let existing = tmp.path().join("exist.toml");
        fs::write(&existing, b"original-bytes").unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o640)).unwrap();
        let target_exist = SafeDirectFileTarget::open(&existing, None).unwrap();
        let prev = target_exist.read_existing().unwrap();
        assert!(prev.as_ref().unwrap().ino > 0);
        let err = target_exist
            .atomic_write_with_sync_hook(b"new-bytes", 0o640, None, prev.as_ref(), |_| {
                bail!("injected post-rename parent sync error")
            })
            .expect_err("F-03: injected post-rename sync error must fail");
        assert!(
            format!("{err:#}").contains("Parent sync failed after rename; reverted"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&existing).unwrap(), b"original-bytes");
        assert_eq!(
            fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
            0o640
        );

        // 2. Live brand-new file: injected post-rename sync_all failure MUST remove the renamed file.
        let fresh = tmp.path().join("fresh.toml");
        let target_fresh = SafeDirectFileTarget::open(&fresh, None).unwrap();
        let err_fresh = target_fresh
            .atomic_write_with_sync_hook(b"brand-new", 0o644, None, None, |_| {
                bail!("injected post-rename parent sync error")
            })
            .expect_err("F-03: injected post-rename sync error must fail");
        assert!(
            format!("{err_fresh:#}").contains("Parent sync failed after rename; reverted"),
            "unexpected error: {err_fresh:#}"
        );
        assert!(
            !fresh.exists(),
            "F-03: brand-new file must be unlinked when post-rename parent sync fails"
        );
    }

    #[test]
    fn dry_run_distinguishes_pre_rename_no_rollback_from_post_rename_rollback() {
        let tmp = TempDir::new().unwrap();
        let outside_tmp = TempDir::new().unwrap();
        let dry_root = tmp.path();
        fs::set_permissions(dry_root, fs::Permissions::from_mode(0o700)).unwrap();
        let _dr = crate::dry_run::DryRunRoot::create(dry_root).unwrap();
        let etc_dir = dry_root.join("etc/secure-profiled/profiles");
        fs::create_dir_all(&etc_dir).unwrap();
        fs::set_permissions(dry_root.join("etc"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(
            dry_root.join("etc/secure-profiled"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::set_permissions(&etc_dir, fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Pre-rename error in dry-run MUST NOT trigger rollback:
        //    Snapshot an existing file, then replace the leaf with a symlink (or another writer's
        //    file after failing pre-rename type check). Here we test both:
        //    a) existing symlink -> pre-rename type-check fails, symlink MUST NOT be overwritten/touched.
        let sym_target_path = etc_dir.join("pre-rename-sym.toml");
        let outside = outside_tmp.path().join("outside-file");
        fs::write(&outside, b"outside-original").unwrap();
        fs::write(&sym_target_path, b"old-snap").unwrap();
        let target = SafeDirectFileTarget::open(&sym_target_path, Some(dry_root)).unwrap();
        let prev = target.read_existing().unwrap();
        fs::remove_file(&sym_target_path).unwrap();
        symlink(&outside, &sym_target_path).unwrap();
        let pre_err = target
            .atomic_write_with_rollback(b"new-bytes", 0o644, None, prev.as_ref())
            .expect_err("F-03: pre-rename symlink check must fail");
        assert!(
            !format!("{pre_err:#}").contains("rollback"),
            "F-03: pre-rename dry-run failure must never invoke rollback: {pre_err:#}"
        );
        assert!(fs::symlink_metadata(&sym_target_path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(&outside).unwrap(), b"outside-original");

        //    b) pre-rename failure when leaf was concurrently updated (e.g. non-regular dir / read-only):
        //       Make parent dir read-only (0500) so temp creation fails pre-rename while a concurrent
        //       writer had already updated the leaf to newer bytes; rollback MUST NOT clobber newer bytes!
        let concurrent_path = etc_dir.join("concurrent.toml");
        fs::write(&concurrent_path, b"stale-snapshot").unwrap();
        let concurrent_target =
            SafeDirectFileTarget::open(&concurrent_path, Some(dry_root)).unwrap();
        let stale_prev = concurrent_target.read_existing().unwrap();
        fs::write(&concurrent_path, b"newer-concurrent-writer").unwrap();
        // Force pre-rename temp-file creation EACCES (skip only if running as root).
        if rustix::process::geteuid().as_raw() != 0 {
            fs::set_permissions(&etc_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let err = concurrent_target
                .atomic_write_with_rollback(b"my-bytes", 0o644, None, stale_prev.as_ref())
                .expect_err("F-03: read-only dir must fail pre-rename");
            fs::set_permissions(&etc_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                !format!("{err:#}").contains("rollback"),
                "F-03: pre-rename EACCES in dry-run must not run rollback: {err:#}"
            );
            assert_eq!(
                fs::read(&concurrent_path).unwrap(),
                b"newer-concurrent-writer",
                "F-03: pre-rename dry-run failure must NOT overwrite concurrent writer with stale snapshot"
            );
        }

        // 2. Dry-run post-rename sync failure MUST roll back both existing and brand-new files.
        let dr_exist = etc_dir.join("dr-exist.toml");
        fs::write(&dr_exist, b"dr-orig").unwrap();
        fs::set_permissions(&dr_exist, fs::Permissions::from_mode(0o640)).unwrap();
        let t_exist = SafeDirectFileTarget::open(&dr_exist, Some(dry_root)).unwrap();
        let p_exist = t_exist.read_existing().unwrap();
        let err_exist = t_exist
            .atomic_write_with_sync_hook(b"dr-new", 0o640, None, p_exist.as_ref(), |_| {
                bail!("injected dry-run post-rename sync failure")
            })
            .expect_err("F-03: dry-run post-rename sync failure must fail");
        assert!(format!("{err_exist:#}").contains("Parent sync failed after rename; reverted"));
        assert_eq!(fs::read(&dr_exist).unwrap(), b"dr-orig");

        let dr_fresh = etc_dir.join("dr-fresh.toml");
        let t_fresh = SafeDirectFileTarget::open(&dr_fresh, Some(dry_root)).unwrap();
        let err_fresh = t_fresh
            .atomic_write_with_sync_hook(b"dr-fresh-bytes", 0o644, None, None, |_| {
                bail!("injected dry-run post-rename sync failure")
            })
            .expect_err("F-03: dry-run post-rename sync failure on new file must fail");
        assert!(format!("{err_fresh:#}").contains("Parent sync failed after rename; reverted"));
        assert!(!dr_fresh.exists());
    }

    #[test]
    fn rollback_verifies_leaf_identity_and_propagates_sync_errors() {
        let tmp = TempDir::new().unwrap();

        // 1. Leaf identity guard: if another writer replaced the file with a new inode after
        //    our write, rollback_if_unchanged MUST refuse to overwrite or delete it.
        let p = tmp.path().join("leaf-guard.toml");
        fs::write(&p, b"v1-original").unwrap();
        let target = SafeDirectFileTarget::open(&p, None).unwrap();
        let prev = target.read_existing().unwrap();
        let written_id = target
            .atomic_write_with_rollback_tracked(b"v2-ours", 0o644, None, prev.as_ref())
            .unwrap();
        // Concurrent writer atomically replaces `p` with a brand-new inode (`v3-concurrent`).
        let other_tmp = tmp.path().join(".v3.tmp");
        fs::write(&other_tmp, b"v3-concurrent").unwrap();
        fs::rename(&other_tmp, &p).unwrap();

        let guard_err = target
            .rollback_if_unchanged(prev.as_ref(), Some(written_id))
            .expect_err("F-03: rollback must refuse when leaf (dev, ino) changed concurrently");
        assert!(
            format!("{guard_err:#}").contains("leaf file generation changed concurrently"),
            "unexpected error: {guard_err:#}"
        );
        assert_eq!(
            fs::read(&p).unwrap(),
            b"v3-concurrent",
            "concurrent writer's leaf must remain intact"
        );

        // 2. Rollback sync error propagation for brand-new file unlink (no `.ok()` swallowing!).
        let p_new = tmp.path().join("rollback-sync-fail.toml");
        let target_new = SafeDirectFileTarget::open(&p_new, None).unwrap();
        let written_new_id = target_new
            .atomic_write_with_rollback_tracked(b"v1-new", 0o644, None, None)
            .unwrap();
        let sync_err = target_new
            .rollback_with_sync_hook(None, Some(written_new_id), |_| {
                bail!("injected rollback parent sync failure")
            })
            .expect_err("F-03: rollback unlink parent sync failure must be propagated");
        assert!(
            format!("{sync_err:#}").contains("injected rollback parent sync failure"),
            "unexpected error: {sync_err:#}"
        );
    }

    #[test]
    fn snapshot_to_rename_leaf_replacement_refuses_overwrite() {
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("snap-guard.toml");
        fs::write(&p, b"v1-snap").unwrap();
        let target = SafeDirectFileTarget::open(&p, None).unwrap();
        let prev = target.read_existing().unwrap();

        // Concurrent writer replaces `p` with a brand-new inode (`v2-concurrent`) AFTER snapshot
        // and BEFORE initial `renameat`.
        let other = tmp.path().join(".v2.tmp");
        fs::write(&other, b"v2-concurrent").unwrap();
        fs::rename(&other, &p).unwrap();

        let err = target
            .atomic_write_with_rollback_tracked(b"v3-stale", 0o644, None, prev.as_ref())
            .expect_err("F-03: snapshot-to-rename leaf replacement must refuse overwrite");
        assert!(
            err.chain()
                .any(|c| c.downcast_ref::<PreRenameLeafConflict>().is_some()),
            "F-03: pre-rename conflict must attach typed PreRenameLeafConflict: {err:#}"
        );
        assert!(
            format!("{err:#}").contains("leaf file generation changed concurrently since snapshot"),
            "unexpected snapshot-to-rename error: {err:#}"
        );
        assert_eq!(
            fs::read(&p).unwrap(),
            b"v2-concurrent",
            "concurrent writer's file must remain untouched"
        );
    }

    #[test]
    fn expected_absent_concurrent_creation_refuses_overwrite_live_and_dry_run() {
        // Live mode: target did not exist at snapshot time (`previous = None`), then another
        // writer creates a regular file before `renameat` -> must refuse with typed
        // `PreRenameLeafConflict` and preserve concurrent writer's file + mode.
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("brand-new.toml");
        let target = SafeDirectFileTarget::open(&p, None).unwrap();
        assert!(target.read_existing().unwrap().is_none());

        fs::write(&p, b"created-by-other").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();

        let err = target
            .atomic_write_with_rollback_tracked(b"stale-create", 0o644, None, None)
            .expect_err("F-03: expected-absent write must refuse overwriting newly created file");
        assert!(
            err.chain()
                .any(|c| c.downcast_ref::<PreRenameLeafConflict>().is_some()),
            "expected typed PreRenameLeafConflict, got: {err:#}"
        );
        assert_eq!(fs::read(&p).unwrap(), b"created-by-other");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o640
        );

        // Dry-run mode parity: same expected-absent guard must fire before `renameat`.
        let dry_root = TempDir::new().unwrap();
        fs::set_permissions(dry_root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let dry_p = dry_root
            .path()
            .join("etc/secure-profiled/profiles/new.toml");
        let dry_target = SafeDirectFileTarget::open(&dry_p, Some(dry_root.path())).unwrap();
        assert!(dry_target.read_existing().unwrap().is_none());

        fs::write(&dry_p, b"dry-created-by-other").unwrap();
        fs::set_permissions(&dry_p, fs::Permissions::from_mode(0o600)).unwrap();

        let dry_err = dry_target
            .atomic_write_with_rollback_tracked(b"dry-stale-create", 0o644, None, None)
            .expect_err("F-03: dry-run expected-absent write must refuse clobbering");
        assert!(
            dry_err
                .chain()
                .any(|c| c.downcast_ref::<PreRenameLeafConflict>().is_some()),
            "expected typed PreRenameLeafConflict in dry-run, got: {dry_err:#}"
        );
        assert_eq!(fs::read(&dry_p).unwrap(), b"dry-created-by-other");
        assert_eq!(
            fs::metadata(&dry_p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
