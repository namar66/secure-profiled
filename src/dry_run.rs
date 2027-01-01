use anyhow::{bail, Context, Result};
use rustix::fs as rx;
use rustix::process::{geteuid, Gid, Uid};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const TEMP_PARENTS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm"];
const DIR_FLAGS: rx::OFlags = rx::OFlags::RDONLY
    .union(rx::OFlags::DIRECTORY)
    .union(rx::OFlags::CLOEXEC)
    .union(rx::OFlags::NOFOLLOW);

#[derive(Clone, Debug)]
pub struct DryRunRoot {
    path: PathBuf,
    uid: Uid,
    file: Arc<File>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DryRunFileSnapshot {
    pub content: Vec<u8>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub dev: u64,
    pub ino: u64,
}

/// Pre-rename leaf expectation for descriptor-pinned atomic writes (F-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpectedLeaf {
    /// Unconditional overwrite (used only for explicit non-transactional writes or unguarded tests).
    Any,
    /// Target leaf was absent at snapshot time and must still be absent right before `renameat`.
    Absent,
    /// Target leaf existed at snapshot time and must still match `(dev, ino)` right before `renameat`.
    Matches(u64, u64),
}

pub(crate) enum DryRunAtomicWriteError {
    PreRename(anyhow::Error),
    PostRenameSync {
        error: anyhow::Error,
        written_dev: u64,
        written_ino: u64,
    },
}

pub fn default_dry_run_root() -> PathBuf {
    default_dry_run_root_from(std::env::var_os("XDG_RUNTIME_DIR").as_deref(), geteuid())
}

fn default_dry_run_root_from(runtime_dir: Option<&OsStr>, uid: Uid) -> PathBuf {
    if let Some(runtime_dir) = runtime_dir {
        let runtime_dir = PathBuf::from(runtime_dir);
        if is_private_runtime_dir(&runtime_dir, uid) {
            return runtime_dir.join("secure-profiled");
        }
    }
    PathBuf::from("/tmp").join(format!("secure-profiled-{}", uid.as_raw()))
}

fn is_private_runtime_dir(runtime_dir: &Path, uid: Uid) -> bool {
    if !valid_absolute_path(runtime_dir) || validate_no_symlink_ancestors(runtime_dir).is_err() {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(runtime_dir) else {
        return false;
    };
    meta.file_type().is_dir()
        && meta.uid() == uid.as_raw()
        && meta.permissions().mode() & 0o7777 == 0o700
}

fn resolve_flags() -> rx::ResolveFlags {
    rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS
}

fn openat2<Fd: AsFd, P: rustix::path::Arg>(
    dirfd: Fd,
    path: P,
    oflags: rx::OFlags,
    mode: rx::Mode,
    resolve: rx::ResolveFlags,
) -> Result<OwnedFd> {
    rx::openat2(dirfd, path, oflags, mode, resolve).map_err(openat2_error)
}

fn openat2_error(error: rustix::io::Errno) -> anyhow::Error {
    if error == rustix::io::Errno::NOSYS {
        anyhow::anyhow!(
            "openat2() returned ENOSYS; descriptor-relative dry-run operations require Linux 5.6 or newer and refuse weaker path resolution"
        )
    } else {
        error.into()
    }
}

fn is_not_found_error(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<rustix::io::Errno>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        || error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

fn valid_absolute_path(path: &Path) -> bool {
    path.is_absolute()
        && path.components().all(|component| {
            matches!(
                component,
                Component::RootDir | Component::CurDir | Component::Normal(_)
            )
        })
}

fn path_components(path: &Path) -> Result<Vec<OsString>> {
    path.components()
        .map(|component| match component {
            Component::Normal(value) => Ok(value.to_os_string()),
            Component::CurDir => Ok(OsString::new()),
            _ => bail!("Invalid path component in '{}'", path.display()),
        })
        .filter(|component| !matches!(component, Ok(value) if value.is_empty()))
        .collect()
}

fn root_parent(path: &Path) -> Result<(PathBuf, OsString)> {
    if !valid_absolute_path(path) {
        bail!(
            "Dry-run root '{}' must be absolute and contain no '..' components",
            path.display()
        );
    }
    let name = path
        .file_name()
        .map(OsStr::to_os_string)
        .with_context(|| format!("Dry-run root '{}' has no final component", path.display()))?;
    let parent = path
        .parent()
        .map(Path::to_path_buf)
        .with_context(|| format!("Dry-run root '{}' has no parent", path.display()))?;
    Ok((parent, name))
}

fn validate_no_symlink_ancestors(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor)
            .with_context(|| format!("Failed inspecting '{}'", ancestor.display()))?;
        if meta.file_type().is_symlink() {
            bail!("Refusing symlink in dry-run path '{}'", ancestor.display());
        }
    }
    Ok(())
}

fn validate_parent(parent: &Path, uid: Uid, runtime_dir: Option<&OsStr>) -> Result<()> {
    validate_no_symlink_ancestors(parent)?;
    let meta = fs::symlink_metadata(parent)
        .with_context(|| format!("Failed inspecting dry-run parent '{}'", parent.display()))?;
    if !meta.file_type().is_dir() {
        bail!("Dry-run parent '{}' is not a directory", parent.display());
    }
    let mode = meta.permissions().mode();
    if TEMP_PARENTS.iter().any(|root| parent == Path::new(root)) {
        if mode & 0o1000 == 0 {
            bail!(
                "Dry-run parent '{}' must have the sticky bit set",
                parent.display()
            );
        }
        return Ok(());
    }
    if runtime_dir.map(Path::new) == Some(parent) {
        if meta.uid() != uid.as_raw() || mode & 0o7777 != 0o700 {
            bail!(
                "XDG_RUNTIME_DIR '{}' must be owned by UID {} with mode 0700",
                parent.display(),
                uid.as_raw()
            );
        }
        return Ok(());
    }
    bail!(
        "Dry-run root parent '{}' is not an approved temporary or XDG runtime directory",
        parent.display()
    )
}

fn validate_root_file(file: &File, path: &Path, uid: Uid) -> Result<()> {
    let meta = file
        .metadata()
        .with_context(|| format!("Failed inspecting dry-run root '{}'", path.display()))?;
    let mode = meta.permissions().mode();
    if !meta.file_type().is_dir() || meta.uid() != uid.as_raw() || mode & 0o7777 != 0o700 {
        bail!(
            "Dry-run root '{}' must be a directory owned by UID {} with mode 0700 (actual UID {}, mode {:04o}, directory {})",
            path.display(),
            uid.as_raw(),
            meta.uid(),
            mode & 0o7777,
            meta.file_type().is_dir()
        );
    }
    Ok(())
}

fn validate_nested_dir(file: &File, path: &Path, uid: Uid) -> Result<()> {
    let meta = file
        .metadata()
        .with_context(|| format!("Failed inspecting dry-run directory '{}'", path.display()))?;
    if !meta.file_type().is_dir()
        || meta.uid() != uid.as_raw()
        || meta.permissions().mode() & 0o022 != 0
    {
        bail!(
            "Dry-run directory '{}' must be owned by UID {} and not group/world-writable",
            path.display(),
            uid.as_raw()
        );
    }
    Ok(())
}

fn open_absolute_dir(path: &Path) -> Result<File> {
    if !valid_absolute_path(path) {
        bail!(
            "Dry-run directory '{}' must be absolute and contain no '..'",
            path.display()
        );
    }
    let mut current = File::from(rx::openat(rx::CWD, "/", DIR_FLAGS, rx::Mode::empty())?);
    let relative = path.strip_prefix("/")?;
    for component in path_components(relative)? {
        let fd = openat2(
            &current,
            component,
            DIR_FLAGS,
            rx::Mode::empty(),
            resolve_flags(),
        )
        .with_context(|| format!("Failed opening dry-run directory '{}'", path.display()))?;
        current = File::from(fd);
    }
    Ok(current)
}

impl DryRunRoot {
    pub fn create(path: &Path) -> Result<Self> {
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR");
        Self::create_with_runtime_dir(path, runtime_dir.as_deref())
    }

    fn create_with_runtime_dir(path: &Path, runtime_dir: Option<&OsStr>) -> Result<Self> {
        let uid = geteuid();
        let (parent, name) = root_parent(path)?;
        validate_parent(&parent, uid, runtime_dir)?;
        let parent_file = open_absolute_dir(&parent)?;
        let created = match rx::mkdirat(&parent_file, &name, rx::Mode::from_raw_mode(0o700)) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("Failed creating dry-run root '{}'", path.display()))
            }
        };
        let fd = openat2(
            &parent_file,
            &name,
            DIR_FLAGS,
            rx::Mode::empty(),
            resolve_flags(),
        )
        .with_context(|| format!("Failed opening dry-run root '{}'", path.display()))?;
        let file = File::from(fd);
        if created {
            rx::fchmod(&file, rx::Mode::from_raw_mode(0o700))
                .with_context(|| format!("Failed setting mode 0700 on '{}'", path.display()))?;
        }
        Self::from_file(path, uid, file)
    }

    pub fn open(path: &Path) -> Result<Self> {
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR");
        Self::open_with_runtime_dir(path, runtime_dir.as_deref())
    }

    fn open_with_runtime_dir(path: &Path, runtime_dir: Option<&OsStr>) -> Result<Self> {
        let uid = geteuid();
        let (parent, name) = root_parent(path)?;
        validate_parent(&parent, uid, runtime_dir)?;
        let parent_file = open_absolute_dir(&parent)?;
        let fd = openat2(
            &parent_file,
            &name,
            DIR_FLAGS,
            rx::Mode::empty(),
            resolve_flags(),
        )
        .with_context(|| format!("Failed opening dry-run root '{}'", path.display()))?;
        Self::from_file(path, uid, File::from(fd))
    }

    fn from_file(path: &Path, uid: Uid, file: File) -> Result<Self> {
        validate_root_file(&file, path, uid)?;
        Ok(Self {
            path: path.to_path_buf(),
            uid,
            file: Arc::new(file),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn open_directory(&self, path: &Path) -> Result<File> {
        self.open_or_create_directory(path, false)
    }

    pub(crate) fn open_or_create_directory(
        &self,
        path: &Path,
        create_parents: bool,
    ) -> Result<File> {
        self.validate_path(path)?;
        let relative = self.relative_path(path)?;
        let components = path_components(&relative)?;
        self.open_dir(&components, create_parents)
    }

    pub fn read_dir_names(&self, path: &Path) -> Result<Vec<OsString>> {
        let directory = self.open_directory(path)?;
        let mut names = Vec::new();
        for entry in rx::Dir::read_from(&directory)? {
            let entry = entry?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if name != OsStr::new(".") && name != OsStr::new("..") {
                names.push(name.to_os_string());
            }
        }
        Ok(names)
    }

    pub fn relative_path(&self, path: &Path) -> Result<PathBuf> {
        if !valid_absolute_path(path) {
            bail!(
                "Dry-run path '{}' must be absolute and contain no '..' components",
                path.display()
            );
        }
        let relative = path.strip_prefix(&self.path).with_context(|| {
            format!(
                "Dry-run path '{}' escapes root '{}'",
                path.display(),
                self.path.display()
            )
        })?;
        path_components(relative)?;
        Ok(relative.to_path_buf())
    }

    pub fn validate_path(&self, path: &Path) -> Result<()> {
        let relative = self.relative_path(path)?;
        let components = path_components(&relative)?;
        let mut current = self.path.clone();
        for (index, component) in components.iter().enumerate() {
            current.push(component);
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        bail!("Refusing symlink in dry-run path '{}'", current.display());
                    }
                    if meta.uid() != self.uid.as_raw() || meta.permissions().mode() & 0o022 != 0 {
                        bail!(
                            "Dry-run path '{}' must be owned by UID {} and not group/world-writable",
                            current.display(),
                            self.uid.as_raw()
                        );
                    }
                    if index + 1 < components.len() && !meta.file_type().is_dir() {
                        bail!(
                            "Dry-run path component '{}' is not a directory",
                            current.display()
                        );
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("Failed inspecting dry-run path '{}'", current.display())
                    })
                }
            }
        }
        Ok(())
    }

    fn target_parts(&self, path: &Path) -> Result<(Vec<OsString>, OsString)> {
        let relative = self.relative_path(path)?;
        let name = relative
            .file_name()
            .map(OsStr::to_os_string)
            .with_context(|| format!("Dry-run target '{}' has no file name", path.display()))?;
        let parent = relative.parent().unwrap_or_else(|| Path::new(""));
        Ok((path_components(parent)?, name))
    }

    fn open_dir(&self, components: &[OsString], create: bool) -> Result<File> {
        let mut current = self
            .file
            .try_clone()
            .context("Failed cloning dry-run root descriptor")?;
        for component in components {
            let opened = openat2(
                &current,
                component,
                DIR_FLAGS,
                rx::Mode::empty(),
                resolve_flags(),
            );
            let fd = match opened {
                Ok(fd) => fd,
                Err(error) if create && is_not_found_error(&error) => {
                    rx::mkdirat(&current, component, rx::Mode::from_raw_mode(0o755)).with_context(
                        || {
                            format!(
                                "Failed creating dry-run directory component '{}'",
                                Path::new(component).display()
                            )
                        },
                    )?;
                    openat2(
                        &current,
                        component,
                        DIR_FLAGS,
                        rx::Mode::empty(),
                        resolve_flags(),
                    )?
                }
                Err(error) => return Err(error),
            };
            let next = File::from(fd);
            validate_nested_dir(&next, &self.path.join(component), self.uid)?;
            current = next;
        }
        Ok(current)
    }

    fn open_file(
        &self,
        path: &Path,
        flags: rx::OFlags,
        mode: u32,
        create_parent: bool,
    ) -> Result<File> {
        self.validate_path(path)?;
        let (parent_components, name) = self.target_parts(path)?;
        let parent = self.open_dir(&parent_components, create_parent)?;
        let fd = openat2(
            &parent,
            &name,
            flags,
            rx::Mode::from_raw_mode(mode),
            resolve_flags(),
        )
        .with_context(|| format!("Failed opening dry-run file '{}'", path.display()))?;
        let file = File::from(fd);
        let meta = file
            .metadata()
            .with_context(|| format!("Failed inspecting dry-run file '{}'", path.display()))?;
        if !meta.file_type().is_file()
            || meta.uid() != self.uid.as_raw()
            || meta.permissions().mode() & 0o022 != 0
        {
            bail!(
                "Dry-run file '{}' must be a regular file owned by UID {} and not group/world-writable",
                path.display(),
                self.uid.as_raw()
            );
        }
        Ok(file)
    }

    pub fn create_dir_all(&self, path: &Path) -> Result<()> {
        self.validate_path(path)?;
        let relative = self.relative_path(path)?;
        let components = path_components(&relative)?;
        self.open_dir(&components, true)?;
        Ok(())
    }

    pub fn set_dir_permissions(&self, path: &Path, mode: u32) -> Result<()> {
        self.validate_path(path)?;
        let relative = self.relative_path(path)?;
        let components = path_components(&relative)?;
        let directory = self.open_dir(&components, false)?;
        directory.set_permissions(fs::Permissions::from_mode(mode))?;
        Ok(())
    }

    pub fn create_new(&self, path: &Path, mode: u32) -> Result<File> {
        self.open_file(
            path,
            rx::OFlags::WRONLY
                | rx::OFlags::CREATE
                | rx::OFlags::EXCL
                | rx::OFlags::CLOEXEC
                | rx::OFlags::NOFOLLOW,
            mode,
            true,
        )
    }

    pub fn open_lock(&self, path: &Path, mode: u32) -> Result<File> {
        self.open_file(
            path,
            rx::OFlags::RDWR | rx::OFlags::CREATE | rx::OFlags::CLOEXEC | rx::OFlags::NOFOLLOW,
            mode,
            true,
        )
    }

    pub fn open_append(&self, path: &Path, mode: u32) -> Result<File> {
        self.open_file(
            path,
            rx::OFlags::WRONLY
                | rx::OFlags::CREATE
                | rx::OFlags::APPEND
                | rx::OFlags::CLOEXEC
                | rx::OFlags::NOFOLLOW,
            mode,
            true,
        )
    }

    pub fn write_file(&self, path: &Path, content: &[u8], mode: u32) -> Result<()> {
        let mode = match self.open_file(
            path,
            rx::OFlags::WRONLY | rx::OFlags::CLOEXEC | rx::OFlags::NOFOLLOW,
            0,
            false,
        ) {
            Ok(file) => file.metadata()?.permissions().mode() & 0o777,
            Err(error) => {
                let not_found = error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                        || cause
                            .downcast_ref::<rustix::io::Errno>()
                            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                });
                if !not_found {
                    return Err(error);
                }
                mode
            }
        };
        self.atomic_write(path, content, Some(mode), None)
    }

    pub fn read_file(&self, path: &Path) -> Result<(Vec<u8>, u32)> {
        let (content, mode, _, _) = self.read_file_with_metadata(path, None)?;
        Ok((content, mode & 0o777))
    }

    pub fn read_file_with_metadata(
        &self,
        path: &Path,
        max_bytes: Option<u64>,
    ) -> Result<(Vec<u8>, u32, u32, u32)> {
        self.validate_path(path)?;
        let (parent_components, name) = self.target_parts(path)?;
        let parent = self.open_dir(&parent_components, false)?;
        self.read_file_with_metadata_in_dir(&parent, &name, path, max_bytes)
    }

    pub(crate) fn read_file_with_metadata_in_dir(
        &self,
        parent: &File,
        name: &OsStr,
        path: &Path,
        max_bytes: Option<u64>,
    ) -> Result<(Vec<u8>, u32, u32, u32)> {
        let snap = self.read_file_snapshot_in_dir(parent, name, path, max_bytes)?;
        Ok((snap.content, snap.mode, snap.uid, snap.gid))
    }

    pub(crate) fn read_file_snapshot_in_dir(
        &self,
        parent: &File,
        name: &OsStr,
        path: &Path,
        max_bytes: Option<u64>,
    ) -> Result<DryRunFileSnapshot> {
        let fd = openat2(
            parent,
            name,
            rx::OFlags::RDONLY | rx::OFlags::CLOEXEC | rx::OFlags::NOFOLLOW | rx::OFlags::NONBLOCK,
            rx::Mode::empty(),
            resolve_flags(),
        )
        .with_context(|| format!("Failed opening dry-run file '{}'", path.display()))?;
        let file = File::from(fd);
        let meta = file.metadata()?;
        if !meta.file_type().is_file()
            || meta.uid() != self.uid.as_raw()
            || meta.permissions().mode() & 0o022 != 0
        {
            bail!(
                "Dry-run file '{}' must be a regular file owned by UID {} and not group/world-writable",
                path.display(),
                self.uid.as_raw()
            );
        }
        if let Some(limit) = max_bytes {
            if meta.len() > limit {
                bail!(
                    "Refusing to back up oversized existing file '{}' ({} bytes > {} bytes)",
                    path.display(),
                    meta.len(),
                    limit
                );
            }
        }
        let mode = meta.permissions().mode() & 0o7777;
        let uid = meta.uid();
        let gid = meta.gid();
        let dev = meta.dev();
        let ino = meta.ino();
        let mut content = Vec::new();
        if let Some(limit) = max_bytes {
            file.take(limit + 1).read_to_end(&mut content)?;
            if content.len() as u64 > limit {
                bail!(
                    "Refusing to back up oversized existing file '{}'",
                    path.display()
                );
            }
        } else {
            let mut file = file;
            file.read_to_end(&mut content)?;
        }
        Ok(DryRunFileSnapshot {
            content,
            mode,
            uid,
            gid,
            dev,
            ino,
        })
    }

    fn ensure_regular_or_missing(parent: &File, name: &OsStr, path: &Path) -> Result<()> {
        match rx::statat(parent, name, rx::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => match rx::FileType::from_raw_mode(st.st_mode) {
                rx::FileType::RegularFile => Ok(()),
                rx::FileType::Symlink => {
                    Err(anyhow::Error::new(crate::backends::PreRenameLeafConflict {
                        target: path.to_path_buf(),
                        detail: "target entry is now a symlink".to_string(),
                    })
                    .context(format!(
                        "Refusing to read or overwrite symlink '{}'",
                        path.display()
                    )))
                }
                _ => Err(anyhow::Error::new(crate::backends::PreRenameLeafConflict {
                    target: path.to_path_buf(),
                    detail: "target entry is now a non-regular file".to_string(),
                })
                .context(format!(
                    "Refusing to overwrite non-regular file '{}'",
                    path.display()
                ))),
            },
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    pub fn atomic_write_with_owner(
        &self,
        path: &Path,
        content: &[u8],
        mode: Option<u32>,
        owner: Option<(u32, u32)>,
    ) -> Result<()> {
        self.atomic_write_with_owner_and_create(path, content, mode, owner, true)
    }

    pub fn atomic_write_with_owner_and_create(
        &self,
        path: &Path,
        content: &[u8],
        mode: Option<u32>,
        owner: Option<(u32, u32)>,
        create_parents: bool,
    ) -> Result<()> {
        self.validate_path(path)?;
        let (parent_components, name) = self.target_parts(path)?;
        let parent = self.open_dir(&parent_components, create_parents)?;
        self.atomic_write_in_dir(&parent, &name, path, content, mode, owner)
    }

    pub(crate) fn atomic_write_in_dir(
        &self,
        parent: &File,
        name: &OsStr,
        path: &Path,
        content: &[u8],
        mode: Option<u32>,
        owner: Option<(u32, u32)>,
    ) -> Result<()> {
        self.atomic_write_in_dir_with_sync_hook(
            parent,
            name,
            path,
            content,
            mode,
            owner,
            ExpectedLeaf::Any,
            |dir| dir.sync_all().map_err(anyhow::Error::from),
        )
        .map(|_| ())
        .map_err(|err| match err {
            DryRunAtomicWriteError::PreRename(e) => e,
            DryRunAtomicWriteError::PostRenameSync { error, .. } => error,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn atomic_write_in_dir_with_sync_hook<F>(
        &self,
        parent: &File,
        name: &OsStr,
        path: &Path,
        content: &[u8],
        mode: Option<u32>,
        owner: Option<(u32, u32)>,
        expected_previous: ExpectedLeaf,
        sync_parent: F,
    ) -> std::result::Result<(u64, u64), DryRunAtomicWriteError>
    where
        F: FnOnce(&File) -> Result<()>,
    {
        Self::ensure_regular_or_missing(parent, name, path)
            .map_err(DryRunAtomicWriteError::PreRename)?;
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut temp_name = OsString::from(".");
        temp_name.push(name);
        temp_name.push(format!(".tmp.{}.{}", std::process::id(), seq));
        let fd = openat2(
            parent,
            &temp_name,
            rx::OFlags::WRONLY
                | rx::OFlags::CREATE
                | rx::OFlags::EXCL
                | rx::OFlags::CLOEXEC
                | rx::OFlags::NOFOLLOW,
            rx::Mode::from_raw_mode(0o600),
            resolve_flags(),
        )
        .map_err(DryRunAtomicWriteError::PreRename)?;
        let mut file = File::from(fd);
        let write_result = (|| -> Result<(u64, u64)> {
            file.write_all(content)?;
            let st = rx::fstat(&file)?;
            if let Some((uid, gid)) = owner {
                let target_uid = (st.st_uid != uid).then(|| Uid::from_raw(uid));
                let target_gid = (st.st_gid != gid).then(|| Gid::from_raw(gid));
                if target_uid.is_some() || target_gid.is_some() {
                    rx::fchown(&file, target_uid, target_gid)?;
                }
            }
            let final_mode = mode.unwrap_or(0o644) & 0o7777;
            file.set_permissions(fs::Permissions::from_mode(final_mode))?;
            file.sync_all()?;
            Ok((st.st_dev, st.st_ino))
        })();
        let (written_dev, written_ino) = match write_result {
            Ok(id) => id,
            Err(error) => {
                rx::unlinkat(parent, &temp_name, rx::AtFlags::empty()).ok();
                return Err(DryRunAtomicWriteError::PreRename(error));
            }
        };
        if let Err(error) = Self::ensure_regular_or_missing(parent, name, path) {
            rx::unlinkat(parent, &temp_name, rx::AtFlags::empty()).ok();
            return Err(DryRunAtomicWriteError::PreRename(error));
        }
        let match_err = match expected_previous {
            ExpectedLeaf::Any => None,
            ExpectedLeaf::Absent => match rx::statat(parent, name, rx::AtFlags::SYMLINK_NOFOLLOW) {
                Err(rustix::io::Errno::NOENT) => None,
                Ok(_) => Some(anyhow::Error::new(crate::backends::PreRenameLeafConflict {
                    target: path.to_path_buf(),
                    detail: "target file was created concurrently after expected-absent snapshot"
                        .to_string(),
                })),
                Err(err) => Some(anyhow::Error::from(err)),
            },
            ExpectedLeaf::Matches(prev_dev, prev_ino) => {
                match rx::statat(parent, name, rx::AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) if st.st_dev == prev_dev && st.st_ino == prev_ino => None,
                    Ok(_) => Some(anyhow::Error::new(crate::backends::PreRenameLeafConflict {
                        target: path.to_path_buf(),
                        detail: "leaf file generation changed concurrently since snapshot"
                            .to_string(),
                    })),
                    Err(rustix::io::Errno::NOENT) => {
                        Some(anyhow::Error::new(crate::backends::PreRenameLeafConflict {
                            target: path.to_path_buf(),
                            detail: "snapshotted file vanished concurrently before rename"
                                .to_string(),
                        }))
                    }
                    Err(err) => Some(anyhow::Error::from(err)),
                }
            }
        };
        if let Some(error) = match_err {
            rx::unlinkat(parent, &temp_name, rx::AtFlags::empty()).ok();
            return Err(DryRunAtomicWriteError::PreRename(error));
        }
        if let Err(error) = rx::renameat(parent, &temp_name, parent, name) {
            rx::unlinkat(parent, &temp_name, rx::AtFlags::empty()).ok();
            return Err(DryRunAtomicWriteError::PreRename(error.into()));
        }
        if let Err(error) = sync_parent(parent) {
            return Err(DryRunAtomicWriteError::PostRenameSync {
                error,
                written_dev,
                written_ino,
            });
        }
        Ok((written_dev, written_ino))
    }

    pub fn remove_regular_file(&self, path: &Path) -> Result<()> {
        self.validate_path(path)?;
        let (parent_components, name) = self.target_parts(path)?;
        let parent = self.open_dir(&parent_components, false)?;
        self.remove_regular_file_in_dir(&parent, &name, path)
    }

    pub(crate) fn remove_regular_file_in_dir(
        &self,
        parent: &File,
        name: &OsStr,
        path: &Path,
    ) -> Result<()> {
        self.remove_regular_file_in_dir_with_sync_hook(parent, name, path, |dir| {
            dir.sync_all().map_err(anyhow::Error::from)
        })
    }

    pub(crate) fn remove_regular_file_in_dir_with_sync_hook<F>(
        &self,
        parent: &File,
        name: &OsStr,
        path: &Path,
        sync_parent: F,
    ) -> Result<()>
    where
        F: FnOnce(&File) -> Result<()>,
    {
        Self::ensure_regular_or_missing(parent, name, path)?;
        match rx::unlinkat(parent, name, rx::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
        }
        sync_parent(parent).with_context(|| {
            format!(
                "Failed syncing dry-run parent directory after removing '{}'",
                path.display()
            )
        })?;
        Ok(())
    }

    pub fn atomic_write(
        &self,
        path: &Path,
        content: &[u8],
        mode: Option<u32>,
        group: Option<&str>,
    ) -> Result<()> {
        self.validate_path(path)?;
        let (parent_components, name) = self.target_parts(path)?;
        let parent = self.open_dir(&parent_components, true)?;
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut temp_name = OsString::from(".");
        temp_name.push(&name);
        temp_name.push(format!(".tmp.{}.{}", std::process::id(), seq));
        let initial_mode = mode.unwrap_or(0o644);
        let fd = openat2(
            &parent,
            &temp_name,
            rx::OFlags::WRONLY
                | rx::OFlags::CREATE
                | rx::OFlags::EXCL
                | rx::OFlags::CLOEXEC
                | rx::OFlags::NOFOLLOW,
            rx::Mode::from_raw_mode(initial_mode),
            resolve_flags(),
        )?;
        let mut file = File::from(fd);
        let write_result = (|| -> Result<()> {
            file.write_all(content)?;
            if let Some(group) = group {
                let gid = resolve_group(group)?;
                rx::fchown(&file, None, Some(gid))?;
            }
            if let Some(mode) = mode {
                file.set_permissions(fs::Permissions::from_mode(mode))?;
            }
            file.sync_all()?;
            Ok(())
        })();
        if let Err(error) = write_result {
            rx::unlinkat(&parent, &temp_name, rx::AtFlags::empty()).ok();
            return Err(error);
        }
        if let Err(error) = rx::renameat(&parent, &temp_name, &parent, &name) {
            rx::unlinkat(&parent, &temp_name, rx::AtFlags::empty()).ok();
            return Err(error.into());
        }
        parent.sync_all()?;
        Ok(())
    }

    pub fn copy_file(&self, source: &Path, target: &Path) -> Result<u64> {
        let (content, mode) = self.read_file(source)?;
        let written = u64::try_from(content.len()).with_context(|| "Dry-run copy is too large")?;
        self.atomic_write(target, &content, Some(mode), None)?;
        Ok(written)
    }

    pub fn rename(&self, source: &Path, target: &Path) -> Result<()> {
        self.rename_between(source, self, target)
    }

    pub fn rename_between(&self, source: &Path, target_root: &Self, target: &Path) -> Result<()> {
        self.validate_path(source)?;
        target_root.validate_path(target)?;
        let (source_parent_components, source_name) = self.target_parts(source)?;
        let (target_parent_components, target_name) = target_root.target_parts(target)?;
        let source_parent = self.open_dir(&source_parent_components, false)?;
        let target_parent = target_root.open_dir(&target_parent_components, false)?;
        rx::renameat(&source_parent, &source_name, &target_parent, &target_name)?;
        Ok(())
    }

    pub fn remove_file(&self, path: &Path) -> Result<()> {
        self.validate_path(path)?;
        let (parent_components, name) = self.target_parts(path)?;
        let parent = self.open_dir(&parent_components, false)?;
        rx::unlinkat(&parent, &name, rx::AtFlags::empty())?;
        Ok(())
    }

    pub fn remove_dir(&self, path: &Path) -> Result<()> {
        self.validate_path(path)?;
        let (parent_components, name) = self.target_parts(path)?;
        let parent = self.open_dir(&parent_components, false)?;
        rx::unlinkat(&parent, &name, rx::AtFlags::REMOVEDIR)?;
        Ok(())
    }

    pub fn remove_dir_all(&self, path: &Path) -> Result<()> {
        self.validate_path(path)?;
        let (parent_components, name) = self.target_parts(path)?;
        let parent = self.open_dir(&parent_components, false)?;
        let fd = openat2(
            &parent,
            &name,
            DIR_FLAGS,
            rx::Mode::empty(),
            resolve_flags(),
        )?;
        let directory = File::from(fd);
        remove_dir_contents(&directory)?;
        drop(directory);
        rx::unlinkat(&parent, &name, rx::AtFlags::REMOVEDIR)?;
        Ok(())
    }
}

fn remove_dir_contents(directory: &File) -> Result<()> {
    for entry in rx::Dir::read_from(directory)? {
        let entry = entry?;
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        if name == OsStr::new(".") || name == OsStr::new("..") {
            continue;
        }
        remove_dir_entry(directory, name, entry.file_type())?;
    }
    Ok(())
}

fn remove_dir_entry(directory: &File, name: &OsStr, file_type: rx::FileType) -> Result<()> {
    if file_type.is_dir() {
        remove_directory_entry(directory, name)
    } else {
        match rx::unlinkat(directory, name, rx::AtFlags::empty()) {
            Ok(()) => Ok(()),
            Err(error) if error == rustix::io::Errno::ISDIR => {
                remove_directory_entry(directory, name)
            }
            Err(error) => Err(error.into()),
        }
    }
}

fn remove_directory_entry(directory: &File, name: &OsStr) -> Result<()> {
    let fd = openat2(
        directory,
        name,
        DIR_FLAGS,
        rx::Mode::empty(),
        resolve_flags(),
    )?;
    let child = File::from(fd);
    remove_dir_contents(&child)?;
    drop(child);
    rx::unlinkat(directory, name, rx::AtFlags::REMOVEDIR)?;
    Ok(())
}

pub(crate) fn resolve_group(group: &str) -> Result<Gid> {
    for binary in ["/usr/bin/getent", "/bin/getent"] {
        if !Path::new(binary).exists() {
            continue;
        }
        let output = Command::new(binary)
            .arg("group")
            .arg("--")
            .arg(group)
            .output()
            .with_context(|| format!("Failed resolving group '{}'", group))?;
        if output.status.success() {
            let stdout = String::from_utf8(output.stdout)
                .with_context(|| format!("Group '{}' returned non-UTF-8 data", group))?;
            let gid = stdout
                .lines()
                .next()
                .and_then(|line| line.split(':').nth(2))
                .ok_or_else(|| anyhow::anyhow!("Group '{}' returned invalid data", group))?
                .parse::<u32>()
                .with_context(|| format!("Group '{}' returned an invalid GID", group))?;
            return Ok(Gid::from_raw(gid));
        }
    }
    bail!("Group '{}' was not found", group)
}

pub fn read_dir_names_with_root(
    root: Option<&Path>,
    path: impl AsRef<Path>,
) -> Result<Vec<OsString>> {
    let path = path.as_ref();
    match root {
        Some(root) => DryRunRoot::open(root)?.read_dir_names(path),
        None => fs::read_dir(path)?
            .map(|entry| entry.map(|entry| entry.file_name()).map_err(Into::into))
            .collect(),
    }
}

pub fn create_dir_all_with_root(root: Option<&Path>, path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    match root {
        Some(root) => DryRunRoot::open(root)?.create_dir_all(path),
        None => fs::create_dir_all(path).map_err(Into::into),
    }
}

pub fn set_dir_permissions_with_root(
    root: Option<&Path>,
    path: impl AsRef<Path>,
    mode: u32,
) -> Result<()> {
    let path = path.as_ref();
    match root {
        Some(root) => DryRunRoot::open(root)?.set_dir_permissions(path, mode),
        None => fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(Into::into),
    }
}

pub fn write_with_root(
    root: Option<&Path>,
    path: impl AsRef<Path>,
    content: impl AsRef<[u8]>,
) -> Result<()> {
    let path = path.as_ref();
    let content = content.as_ref();
    match root {
        Some(root) => DryRunRoot::open(root)?.write_file(path, content, 0o644),
        None => fs::write(path, content).map_err(Into::into),
    }
}

pub fn copy_with_root(
    root: Option<&Path>,
    source: impl AsRef<Path>,
    target: impl AsRef<Path>,
) -> Result<u64> {
    let source = source.as_ref();
    let target = target.as_ref();
    match root {
        Some(root) => DryRunRoot::open(root)?.copy_file(source, target),
        None => fs::copy(source, target).map_err(Into::into),
    }
}

pub fn rename_with_root(root: Option<&Path>, source: &Path, target: &Path) -> Result<()> {
    match root {
        Some(root) => DryRunRoot::open(root)?.rename(source, target),
        None => fs::rename(source, target).map_err(Into::into),
    }
}

pub fn rename_between_with_root(
    source_root: Option<&Path>,
    target_root: Option<&Path>,
    source: &Path,
    target: &Path,
) -> Result<()> {
    match (source_root, target_root) {
        (Some(source_root), Some(target_root)) => DryRunRoot::open(source_root)?.rename_between(
            source,
            &DryRunRoot::open(target_root)?,
            target,
        ),
        (None, None) => fs::rename(source, target).map_err(Into::into),
        _ => bail!("Support bundle source and target must both use the same dry-run mode"),
    }
}

pub fn remove_file_with_root(root: Option<&Path>, path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    match root {
        Some(root) => DryRunRoot::open(root)?.remove_file(path),
        None => fs::remove_file(path).map_err(Into::into),
    }
}

pub fn remove_file_if_exists_with_root(root: Option<&Path>, path: impl AsRef<Path>) -> Result<()> {
    match remove_file_with_root(root, path) {
        Ok(()) => Ok(()),
        Err(error) if is_not_found_error(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

pub fn remove_dir_with_root(root: Option<&Path>, path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    match root {
        Some(root) => DryRunRoot::open(root)?.remove_dir(path),
        None => fs::remove_dir(path).map_err(Into::into),
    }
}

pub fn remove_dir_all_with_root(root: Option<&Path>, path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    match root {
        Some(root) => DryRunRoot::open(root)?.remove_dir_all(path),
        None => fs::remove_dir_all(path).map_err(Into::into),
    }
}

pub fn create_new_with_root(root: Option<&Path>, path: &Path, mode: u32) -> Result<File> {
    match root {
        Some(root) => DryRunRoot::open(root)?.create_new(path, mode),
        None => OpenOptionsExt::mode(fs::OpenOptions::new().write(true).create_new(true), mode)
            .open(path)
            .map_err(Into::into),
    }
}

pub fn open_lock_with_root(root: Option<&Path>, path: &Path, mode: u32) -> Result<File> {
    match root {
        Some(root) => DryRunRoot::open(root)?.open_lock(path, mode),
        None => OpenOptionsExt::mode(
            fs::OpenOptions::new().read(true).write(true).create(true),
            mode,
        )
        .open(path)
        .map_err(Into::into),
    }
}

pub fn create_lock_with_root(root: Option<&Path>, path: &Path, mode: u32) -> Result<File> {
    open_lock_with_root(root, path, mode)
}

pub fn open_append_with_root(root: Option<&Path>, path: &Path, mode: u32) -> Result<File> {
    match root {
        Some(root) => DryRunRoot::open(root)?.open_append(path, mode),
        None => OpenOptionsExt::mode(fs::OpenOptions::new().create(true).append(true), mode)
            .open(path)
            .map_err(Into::into),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs2::FileExt;
    use tempfile::TempDir;

    fn private_temp() -> TempDir {
        let temp = TempDir::new().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        temp
    }

    #[test]
    fn openat2_nosys_explains_minimum_kernel_and_preserves_other_errors() {
        let error = openat2_error(rustix::io::Errno::NOSYS);
        assert!(error.to_string().contains("Linux 5.6 or newer"));
        assert!(error.to_string().contains("refuse weaker path resolution"));

        let error = openat2_error(rustix::io::Errno::NOENT);
        assert!(is_not_found_error(&error));
        assert_eq!(
            error.downcast_ref::<rustix::io::Errno>(),
            Some(&rustix::io::Errno::NOENT)
        );
    }

    #[test]
    fn root_rejects_permissive_mode_and_wrong_uid() {
        let temp = TempDir::new().unwrap();
        for mode in [0o755, 0o770, 0o707] {
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(mode)).unwrap();
            assert!(DryRunRoot::create(temp.path()).is_err());
        }
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root = DryRunRoot::create(temp.path()).unwrap();
        let meta = fs::metadata(temp.path()).unwrap();
        assert!(validate_root_file(
            &root.file,
            temp.path(),
            Uid::from_raw(root.uid.as_raw() + 1)
        )
        .is_err());
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn root_must_be_direct_child_of_approved_parent() {
        let temp = TempDir::new().unwrap();
        assert!(DryRunRoot::create(&temp.path().join("nested")).is_err());
    }

    #[test]
    fn operations_reject_symlinks_and_escape() {
        let root_temp = private_temp();
        let outside = TempDir::new().unwrap();
        let root = DryRunRoot::create(root_temp.path()).unwrap();
        let link = root_temp.path().join("link");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        assert!(root
            .atomic_write(&link.join("escaped"), b"bad", None, None)
            .is_err());
        assert!(!outside.path().join("escaped").exists());
        assert!(root
            .write_file(&root_temp.path().join("../escaped"), b"bad", 0o644)
            .is_err());
        assert!(root
            .write_file(&outside.path().join("escaped"), b"bad", 0o644)
            .is_err());
        let victim = outside.path().join("victim");
        fs::write(&victim, b"unchanged").unwrap();
        let file_link = root_temp.path().join("file-link");
        std::os::unix::fs::symlink(&victim, &file_link).unwrap();
        assert!(root.atomic_write(&file_link, b"bad", None, None).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"unchanged");
        assert!(!outside.path().join("escaped").exists());
    }

    #[test]
    fn descriptor_operations_roundtrip() {
        let temp = private_temp();
        let root = DryRunRoot::create(temp.path()).unwrap();
        let target = temp.path().join("a/b/value.txt");
        root.atomic_write(&target, b"one", Some(0o640), None)
            .unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"one");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o640
        );
        let renamed = temp.path().join("a/b/renamed.txt");
        root.rename(&target, &renamed).unwrap();
        let copied = temp.path().join("a/c/copied.txt");
        root.copy_file(&renamed, &copied).unwrap();
        assert_eq!(fs::read(&copied).unwrap(), b"one");
        root.remove_dir_all(&temp.path().join("a")).unwrap();
        assert!(!temp.path().join("a").exists());
        assert!(root.read_file(&temp.path().join("missing/child")).is_err());
        assert!(!temp.path().join("missing").exists());

        let lock_path = temp.path().join("audit.lock");
        drop(root.open_lock(&lock_path, 0o600).unwrap());
        let mut append = root.open_append(&lock_path, 0o600).unwrap();
        std::io::Write::write_all(&mut append, b"first\n").unwrap();
        drop(append);
        let mut append = root.open_append(&lock_path, 0o600).unwrap();
        std::io::Write::write_all(&mut append, b"second\n").unwrap();
        drop(append);
        assert_eq!(root.read_file(&lock_path).unwrap().0, b"first\nsecond\n");
    }

    #[test]
    fn remove_dir_entry_unknown_type_recurses_after_eisdir() {
        let temp = private_temp();
        let directory = File::open(temp.path()).unwrap();
        let child = temp.path().join("child/grandchild");
        fs::create_dir_all(&child).unwrap();
        fs::write(child.join("payload"), b"data").unwrap();
        let file = temp.path().join("file");
        fs::write(&file, b"data").unwrap();

        remove_dir_entry(&directory, OsStr::new("file"), rx::FileType::Unknown).unwrap();
        assert!(!file.exists());
        remove_dir_entry(&directory, OsStr::new("child"), rx::FileType::Unknown).unwrap();
        assert!(!temp.path().join("child").exists());
    }

    #[test]
    fn remove_dir_entry_unknown_type_unlinks_symlink_without_following() {
        let temp = private_temp();
        let outside = private_temp();
        let payload = outside.path().join("payload");
        fs::write(&payload, b"unchanged").unwrap();
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        let directory = File::open(temp.path()).unwrap();

        remove_dir_entry(&directory, OsStr::new("link"), rx::FileType::Unknown).unwrap();

        assert!(fs::symlink_metadata(&link).is_err());
        assert_eq!(fs::read(&payload).unwrap(), b"unchanged");
    }

    #[test]
    fn remove_file_if_exists_ignores_only_not_found() {
        for dry_run in [false, true] {
            let temp = private_temp();
            let root = dry_run.then_some(temp.path());
            let target = temp.path().join("pending.conf");

            remove_file_if_exists_with_root(root, &target).unwrap();
            fs::write(&target, b"pending").unwrap();
            remove_file_if_exists_with_root(root, &target).unwrap();
            assert!(!target.exists());
            remove_file_if_exists_with_root(root, &target).unwrap();

            let directory = temp.path().join("pending-dir");
            fs::create_dir(&directory).unwrap();
            assert!(remove_file_if_exists_with_root(root, &directory).is_err());
        }
    }

    #[test]
    fn create_lock_preserves_existing_file_and_applies_mode_to_new_file() {
        for dry_run in [false, true] {
            let temp = private_temp();
            let root = if dry_run { Some(temp.path()) } else { None };
            let existing = temp.path().join("existing.lock");
            fs::write(&existing, b"pending").unwrap();
            fs::set_permissions(&existing, fs::Permissions::from_mode(0o600)).unwrap();

            drop(create_lock_with_root(root, &existing, 0o644).unwrap());

            assert_eq!(fs::read(&existing).unwrap(), b"pending");
            assert_eq!(
                fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
                0o600
            );

            let created = temp.path().join("created.lock");
            drop(create_lock_with_root(root, &created, 0o600).unwrap());
            assert_eq!(
                fs::metadata(&created).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn create_and_open_lock_exclude_concurrently() {
        for dry_run in [false, true] {
            let temp = private_temp();
            let root = if dry_run { Some(temp.path()) } else { None };
            let path = temp.path().join("state.lock");
            let first = create_lock_with_root(root, &path, 0o600).unwrap();
            let second = open_lock_with_root(root, &path, 0o600).unwrap();

            first.lock_exclusive().unwrap();
            assert!(second.try_lock_exclusive().is_err());
            drop(first);
            second.lock_exclusive().unwrap();
        }
    }

    #[test]
    fn write_file_atomically_replaces_existing_file() {
        let temp = private_temp();
        let root = DryRunRoot::create(temp.path()).unwrap();
        let target = temp.path().join("nested/value.txt");
        let linked = temp.path().join("linked.txt");
        root.write_file(&target, b"old", 0o600).unwrap();
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::hard_link(&target, &linked).unwrap();

        root.write_file(&target, b"new", 0o644).unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert_eq!(fs::read(&linked).unwrap(), b"old");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn rename_between_roots_uses_descriptors() {
        let source_temp = private_temp();
        let target_temp = private_temp();
        let source_root = DryRunRoot::create(source_temp.path()).unwrap();
        let target_root = DryRunRoot::create(target_temp.path()).unwrap();
        let source = source_temp.path().join("source");
        let target = target_temp.path().join("nested/target");
        source_root.write_file(&source, b"payload", 0o640).unwrap();
        target_root
            .create_dir_all(target.parent().unwrap())
            .unwrap();
        source_root
            .rename_between(&source, &target_root, &target)
            .unwrap();
        assert!(!source.exists());
        assert_eq!(fs::read(&target).unwrap(), b"payload");
    }

    #[test]
    fn open_root_descriptor_survives_path_replacement() {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).ok();
            }
        }

        let root_temp = private_temp();
        let outside = private_temp();
        let root_path = root_temp.path().to_path_buf();
        let moved_path = root_path.with_extension(format!("moved-{}", uuid::Uuid::new_v4()));
        let _cleanup = Cleanup(moved_path.clone());
        let root = DryRunRoot::create(&root_path).unwrap();
        root.create_dir_all(&root_path.join("dir")).unwrap();
        fs::create_dir(outside.path().join("dir")).unwrap();
        fs::set_permissions(
            outside.path().join("dir"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::rename(&root_path, &moved_path).unwrap();
        std::os::unix::fs::symlink(outside.path(), &root_path).unwrap();

        let target = root_path.join("dir/value");
        root.atomic_write(&target, b"safe", None, None).unwrap();
        assert_eq!(fs::read(moved_path.join("dir/value")).unwrap(), b"safe");
        assert!(!outside.path().join("dir/value").exists());
        assert!(DryRunRoot::open(&root_path).is_err());
    }

    #[test]
    fn runtime_dir_is_validated_and_home_is_not_trusted() {
        let runtime = private_temp();
        let runtime_root = runtime.path().join("secure-profiled");
        DryRunRoot::create_with_runtime_dir(&runtime_root, Some(runtime.path().as_os_str()))
            .unwrap();
        assert!(
            DryRunRoot::open_with_runtime_dir(&runtime_root, Some(runtime.path().as_os_str()),)
                .is_ok()
        );

        let permissive = TempDir::new().unwrap();
        fs::set_permissions(permissive.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(DryRunRoot::create_with_runtime_dir(
            &permissive.path().join("secure-profiled"),
            Some(permissive.path().as_os_str()),
        )
        .is_err());
        fs::set_permissions(permissive.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(validate_parent(
            permissive.path(),
            Uid::from_raw(geteuid().as_raw() + 1),
            Some(permissive.path().as_os_str()),
        )
        .is_err());

        let home = private_temp();
        assert!(
            DryRunRoot::create_with_runtime_dir(&home.path().join("secure-profiled"), None)
                .is_err()
        );
    }

    #[test]
    fn default_root_uses_private_runtime_dir_or_uid_fallback() {
        let uid = geteuid();
        let runtime = private_temp();
        assert_eq!(
            default_dry_run_root_from(Some(runtime.path().as_os_str()), uid),
            runtime.path().join("secure-profiled")
        );
        assert_eq!(
            default_dry_run_root_from(None, uid),
            PathBuf::from(format!("/tmp/secure-profiled-{}", uid.as_raw()))
        );
        assert_eq!(
            default_dry_run_root_from(Some(OsStr::new("relative")), uid),
            PathBuf::from(format!("/tmp/secure-profiled-{}", uid.as_raw()))
        );
    }

    #[test]
    fn default_root_falls_back_for_permissive_missing_or_non_directory_runtime() {
        let uid = geteuid();
        let fallback = PathBuf::from(format!("/tmp/secure-profiled-{}", uid.as_raw()));
        let permissive = private_temp();
        fs::set_permissions(permissive.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            default_dry_run_root_from(Some(permissive.path().as_os_str()), uid),
            fallback
        );

        let parent = private_temp();
        let missing = parent.path().join("missing");
        assert_eq!(
            default_dry_run_root_from(Some(missing.as_os_str()), uid),
            fallback
        );
        let regular_file = parent.path().join("regular-file");
        fs::write(&regular_file, b"not a directory").unwrap();
        assert_eq!(
            default_dry_run_root_from(Some(regular_file.as_os_str()), uid),
            fallback
        );
    }

    #[test]
    fn default_root_falls_back_for_symlinked_runtime_dir_or_ancestor() {
        let uid = geteuid();
        let fallback = PathBuf::from(format!("/tmp/secure-profiled-{}", uid.as_raw()));
        let parent = private_temp();
        let target = private_temp();
        let runtime_link = parent.path().join("runtime-link");
        std::os::unix::fs::symlink(target.path(), &runtime_link).unwrap();
        assert_eq!(
            default_dry_run_root_from(Some(runtime_link.as_os_str()), uid),
            fallback
        );

        let ancestor_link = parent.path().join("ancestor-link");
        std::os::unix::fs::symlink(target.path(), &ancestor_link).unwrap();
        let nested_runtime = ancestor_link.join("runtime");
        fs::create_dir(&nested_runtime).unwrap();
        fs::set_permissions(&nested_runtime, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            default_dry_run_root_from(Some(nested_runtime.as_os_str()), uid),
            fallback
        );
    }

    #[test]
    fn default_root_falls_back_for_foreign_runtime_uid() {
        let uid = geteuid();
        let other_uid = Uid::from_raw(uid.as_raw() + 1);
        let runtime = private_temp();
        assert_eq!(
            default_dry_run_root_from(Some(runtime.path().as_os_str()), other_uid),
            PathBuf::from(format!("/tmp/secure-profiled-{}", other_uid.as_raw()))
        );
    }
}
