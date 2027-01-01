use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use rustix::fs as rx;
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use tracing::warn;

/// Domain separator prefix for v2 signatures (contains NUL byte so it can never collide with
/// any valid UTF-8 TOML payload signed under legacy v1).
const SIG_V2_DOMAIN: &[u8] = b"secure-profiled-sig-v2\0";

/// Maximum size of a signed/loaded profile or override `.toml` file (4 MiB).
/// Note (C4): this is an explicit new signing/loading DoS ceiling introduced with SEC-10 v2.
pub const MAX_SIGNED_PAYLOAD_BYTES: u64 = 4 * 1024 * 1024;

/// Technical ceiling for individual context metadata strings in the v2 transcript.
pub const MAX_CONTEXT_FIELD_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SignaturePolicy {
    /// Do not check detached `.sig` files (default for local development).
    #[default]
    Off,
    /// Verify `.sig` if present and log warnings on unsigned/invalid profiles without blocking.
    Warn,
    /// Fail closed unless the profile (and every parent in its inheritance chain + override drop-ins)
    /// has a valid Ed25519 `.sig` signed by a key in `trusted_key_dirs`.
    Enforce,
}

impl std::str::FromStr for SignaturePolicy {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Ok(SignaturePolicy::Off),
            "warn" | "permissive" => Ok(SignaturePolicy::Warn),
            "enforce" | "strict" => Ok(SignaturePolicy::Enforce),
            other => bail!(
                "Invalid signature policy '{}': expected 'off', 'warn', or 'enforce'",
                other
            ),
        }
    }
}

impl std::fmt::Display for SignaturePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignaturePolicy::Off => f.write_str("off"),
            SignaturePolicy::Warn => f.write_str("warn"),
            SignaturePolicy::Enforce => f.write_str("enforce"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignatureRole {
    Profile,
    Override,
}

impl SignatureRole {
    pub fn as_str(self) -> &'static str {
        match self {
            SignatureRole::Profile => "profile",
            SignatureRole::Override => "override",
        }
    }
}

impl std::fmt::Display for SignatureRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignatureOrigin {
    Etc,
    Vendor,
}

impl SignatureOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            SignatureOrigin::Etc => "etc",
            SignatureOrigin::Vendor => "vendor",
        }
    }
}

impl std::str::FromStr for SignatureOrigin {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "etc" => Ok(SignatureOrigin::Etc),
            "vendor" => Ok(SignatureOrigin::Vendor),
            other => bail!(
                "Invalid signature origin '{}': expected 'etc' or 'vendor'",
                other
            ),
        }
    }
}

impl std::fmt::Display for SignatureOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A logical profile search root paired with its immutable origin (`etc` or `vendor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSearchRoot {
    pub path: PathBuf,
    pub origin: SignatureOrigin,
}

impl ProfileSearchRoot {
    pub fn etc(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            origin: SignatureOrigin::Etc,
        }
    }

    pub fn vendor(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            origin: SignatureOrigin::Vendor,
        }
    }
}

/// Cryptographic binding context for a v2 detached signature.
///
/// - `Profile` signatures are root-independent (`origin: None`, `relative_layer: "<name>.toml"`).
/// - `Override` signatures bind `origin: Some(Etc | Vendor)` and
///   `relative_layer: "overrides.d/<profile>.d/<filename>.toml"` so cross-profile transplants,
///   same-profile lexical reorderings, and cross-root replays (D1) all fail closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureContext {
    pub role: SignatureRole,
    pub target_profile: String,
    pub relative_layer: String,
    pub origin: Option<SignatureOrigin>,
}

impl SignatureContext {
    pub fn profile(target_profile: impl Into<String>) -> Result<Self> {
        let target_profile = target_profile.into();
        let relative_layer = format!("{}.toml", target_profile);
        let ctx = Self {
            role: SignatureRole::Profile,
            target_profile,
            relative_layer,
            origin: None,
        };
        ctx.validate()?;
        Ok(ctx)
    }

    pub fn override_layer(
        target_profile: impl Into<String>,
        filename: impl Into<String>,
        origin: SignatureOrigin,
    ) -> Result<Self> {
        let target_profile = target_profile.into();
        let filename = filename.into();
        validate_override_layer_filename(&filename)?;
        let relative_layer = format!("overrides.d/{}.d/{}", target_profile, filename);
        let ctx = Self {
            role: SignatureRole::Override,
            target_profile,
            relative_layer,
            origin: Some(origin),
        };
        ctx.validate()?;
        Ok(ctx)
    }

    pub fn validate(&self) -> Result<()> {
        crate::profile::ProfileLoader::validate_profile_name(&self.target_profile)?;
        if self.target_profile.len() > MAX_CONTEXT_FIELD_BYTES {
            bail!(
                "Signature target_profile exceeds maximum length ({} bytes)",
                MAX_CONTEXT_FIELD_BYTES
            );
        }
        validate_canonical_relative_layer(&self.relative_layer)?;
        match self.role {
            SignatureRole::Profile => {
                if self.origin.is_some() {
                    bail!("Profile signature context must not specify an origin");
                }
                let expected = format!("{}.toml", self.target_profile);
                if self.relative_layer != expected {
                    bail!(
                        "Profile signature relative_layer '{}' must equal '{}'",
                        self.relative_layer,
                        expected
                    );
                }
            }
            SignatureRole::Override => {
                if self.origin.is_none() {
                    bail!("Override signature context must specify an origin ('etc' or 'vendor')");
                }
                let prefix = format!("overrides.d/{}.d/", self.target_profile);
                let Some(filename) = self.relative_layer.strip_prefix(&prefix) else {
                    bail!(
                        "Override signature relative_layer '{}' must start with '{}'",
                        self.relative_layer,
                        prefix
                    );
                };
                validate_override_layer_filename(filename)?;
            }
        }
        Ok(())
    }
}

impl std::fmt::Display for SignatureContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.origin {
            Some(origin) => write!(
                f,
                "role={} origin={} target_profile={} relative_layer={}",
                self.role, origin, self.target_profile, self.relative_layer
            ),
            None => write!(
                f,
                "role={} target_profile={} relative_layer={}",
                self.role, self.target_profile, self.relative_layer
            ),
        }
    }
}

pub fn validate_override_layer_filename(filename: &str) -> Result<()> {
    if filename.is_empty() || filename.len() > MAX_CONTEXT_FIELD_BYTES {
        bail!(
            "Invalid override layer filename '{}': empty or exceeds {} bytes",
            filename,
            MAX_CONTEXT_FIELD_BYTES
        );
    }
    if filename.starts_with('.') {
        bail!(
            "Invalid override layer filename '{}': must not start with '.' (rename to [a-zA-Z0-9._-]+.toml)",
            filename
        );
    }
    if !filename.ends_with(".toml") || filename == ".toml" {
        bail!(
            "Invalid override layer filename '{}': must end with '.toml'",
            filename
        );
    }
    if filename.contains("..")
        || !filename
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        bail!(
            "Invalid override layer filename '{}': only [a-zA-Z0-9._-]+ without '..' is allowed (rename and re-sign as v2)",
            filename
        );
    }
    Ok(())
}

fn validate_canonical_relative_layer(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.len() > MAX_CONTEXT_FIELD_BYTES {
        bail!(
            "Invalid signature relative_layer '{}': empty or exceeds {} bytes",
            rel,
            MAX_CONTEXT_FIELD_BYTES
        );
    }
    if rel.starts_with('/') || rel.ends_with('/') {
        bail!(
            "Invalid signature relative_layer '{}': must be a canonical relative path",
            rel
        );
    }
    if rel
        .bytes()
        .any(|b| b == 0 || b == b'\\' || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!(
            "Invalid signature relative_layer '{}': contains forbidden characters",
            rel
        );
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!(
                "Invalid signature relative_layer '{}': contains empty or traversal segment",
                rel
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachedSignature {
    pub version: u32,
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<SignatureRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relative_layer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<SignatureOrigin>,
    pub key_id: String,
    pub public_key_hex: String,
    pub file_sha256: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub key_id: String,
    pub version: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct PinnedRootLocation {
    pub(crate) root_dir_fd: std::sync::Arc<fs::File>,
    pub(crate) leaf_parent_fd: Option<std::sync::Arc<fs::File>>,
    pub(crate) leaf_dev: Option<u64>,
    pub(crate) leaf_ino: Option<u64>,
    pub(crate) root_canonical_path: PathBuf,
    pub(crate) root_origin: SignatureOrigin,
    pub(crate) rel_path: PathBuf,
}

/// Exact bytes of a single-read profile or override file paired with its logical verification
/// context so parsing and signature verification operate on the exact same descriptor read.
///
/// When loaded beneath an `OpenedProfileRoot`, `pinned` retains the opened root directory FD,
/// leaf parent directory FD (so nested `overrides.d/<profile>.d/` entries never re-traverse
/// `rel_parent`), and canonical root path captured at payload-read time so detached signature
/// selection and sidecar reads/writes cannot be redirected by a post-read directory rename or
/// symlink swap (C1, R5-B).
#[derive(Debug, Clone)]
pub struct LoadedSignedFile {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub context: SignatureContext,
    pub(crate) pinned: Option<PinnedRootLocation>,
}

impl LoadedSignedFile {
    pub fn new(path: PathBuf, bytes: Vec<u8>, context: SignatureContext) -> Self {
        Self {
            path,
            bytes,
            context,
            pinned: None,
        }
    }

    /// Constructs a root-pinned `LoadedSignedFile` for either top-level (`<name>.toml`) or nested
    /// (`overrides.d/<profile>.d/<layer>.toml`) `rel_path` (F-06 / F-01: fails closed on any nested
    /// `openat2` error, opens the leaf beneath the pinned parent to capture `(leaf_dev, leaf_ino)`,
    /// and verifies that the opened leaf's exact bytes match `bytes` so a caller cannot bind stale
    /// bytes A to a replacement parent generation B).
    pub fn from_opened_root(
        root: &OpenedProfileRoot,
        rel_path: PathBuf,
        path: PathBuf,
        bytes: Vec<u8>,
        context: SignatureContext,
    ) -> Result<Self> {
        validate_relative_subpath(&rel_path)?;
        let rel_parent = rel_path.parent().unwrap_or_else(|| Path::new(""));
        let file_name = rel_path.file_name().ok_or_else(|| {
            anyhow::anyhow!("Relative path '{}' has no filename", rel_path.display())
        })?;
        let leaf_parent_fd = if rel_parent.as_os_str().is_empty() {
            std::sync::Arc::clone(&root.dir_fd)
        } else {
            validate_relative_subpath(rel_parent)?;
            let fd = rx::openat2(
                &*root.dir_fd,
                rel_parent,
                rx::OFlags::RDONLY
                    | rx::OFlags::DIRECTORY
                    | rx::OFlags::CLOEXEC
                    | rx::OFlags::NOFOLLOW,
                rx::Mode::empty(),
                rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS,
            )
            .with_context(|| {
                format!(
                    "Failed pinning nested parent '{}' beneath opened root '{}' for '{}'",
                    rel_parent.display(),
                    root.logical_path.display(),
                    path.display()
                )
            })?;
            std::sync::Arc::new(fs::File::from(fd))
        };
        let fd = rx::openat2(
            &*leaf_parent_fd,
            file_name,
            rx::OFlags::RDONLY | rx::OFlags::CLOEXEC | rx::OFlags::NOFOLLOW | rx::OFlags::NONBLOCK,
            rx::Mode::empty(),
            rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS,
        )
        .with_context(|| {
            format!(
                "Failed pinning payload leaf '{}' beneath opened root '{}'",
                rel_path.display(),
                root.logical_path.display()
            )
        })?;
        let file = fs::File::from(fd);
        let meta = file
            .metadata()
            .with_context(|| format!("Failed stating payload leaf '{}'", path.display()))?;
        if !meta.file_type().is_file() {
            bail!(
                "Refusing non-regular payload leaf '{}' beneath profile root '{}'",
                path.display(),
                root.logical_path.display()
            );
        }
        let current_bytes =
            read_bounded_bytes(file, MAX_SIGNED_PAYLOAD_BYTES, &path, "profile/override")?;
        if current_bytes != bytes {
            bail!(
                "Payload bytes for '{}' do not match pinned leaf beneath opened root '{}'",
                path.display(),
                root.logical_path.display()
            );
        }
        Ok(Self {
            path,
            bytes,
            context,
            pinned: Some(PinnedRootLocation {
                root_dir_fd: std::sync::Arc::clone(&root.dir_fd),
                leaf_parent_fd: Some(leaf_parent_fd),
                leaf_dev: Some(meta.dev()),
                leaf_ino: Some(meta.ino()),
                root_canonical_path: root.canonical_path.clone(),
                root_origin: root.origin,
                rel_path,
            }),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_opened_root_with_parent(
        root: &OpenedProfileRoot,
        leaf_parent_fd: std::sync::Arc<fs::File>,
        leaf_dev: u64,
        leaf_ino: u64,
        rel_path: PathBuf,
        path: PathBuf,
        bytes: Vec<u8>,
        context: SignatureContext,
    ) -> Self {
        Self {
            path,
            bytes,
            context,
            pinned: Some(PinnedRootLocation {
                root_dir_fd: std::sync::Arc::clone(&root.dir_fd),
                leaf_parent_fd: Some(leaf_parent_fd),
                leaf_dev: Some(leaf_dev),
                leaf_ino: Some(leaf_ino),
                root_canonical_path: root.canonical_path.clone(),
                root_origin: root.origin,
                rel_path,
            }),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TrustedKey {
    pub key_id: String,
    pub source_file: PathBuf,
    pub verifying_key: VerifyingKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    pub profile: String,
    pub verified: bool,
    pub checked_files: Vec<String>,
    pub key_ids: Vec<String>,
    pub warnings: Vec<String>,
    #[serde(default)]
    pub legacy_v1_files: Vec<String>,
}

pub fn sig_path_for(toml_path: &Path) -> PathBuf {
    let mut os = toml_path.as_os_str().to_os_string();
    os.push(".sig");
    PathBuf::from(os)
}

pub fn key_fingerprint(vk: &VerifyingKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(vk.as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    hex[..16].to_string()
}

/// Generates an Ed25519 keypair. Refuses to overwrite existing files (replacing the only trusted
/// public key would invalidate every existing signature) and creates the private key atomically
/// with mode 0600, so it is never readable by other users, even briefly.
pub fn generate_keypair(priv_out: &Path, pub_out: &Path) -> Result<String> {
    generate_keypair_with_root(priv_out, pub_out, None)
}

pub fn generate_keypair_with_root(
    priv_out: &Path,
    pub_out: &Path,
    dry_run_root: Option<&Path>,
) -> Result<String> {
    generate_keypair_with_root_using(
        priv_out,
        pub_out,
        dry_run_root,
        &crate::dry_run::create_new_with_root,
    )
}

type CreateKeyFile<'a> = dyn Fn(Option<&Path>, &Path, u32) -> Result<fs::File> + 'a;

fn generate_keypair_with_root_using(
    priv_out: &Path,
    pub_out: &Path,
    dry_run_root: Option<&Path>,
    create_new: &CreateKeyFile<'_>,
) -> Result<String> {
    for path in [priv_out, pub_out] {
        if fs::symlink_metadata(path).is_ok() {
            bail!(
                "{} already exists; refusing to overwrite an existing key (remove it first to rotate keys)",
                path.display()
            );
        }
    }
    if let Some(parent) = priv_out.parent() {
        crate::dry_run::create_dir_all_with_root(dry_run_root, parent)?;
    }
    if let Some(parent) = pub_out.parent() {
        crate::dry_run::create_dir_all_with_root(dry_run_root, parent)?;
    }
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let fp = key_fingerprint(&verifying_key);

    let priv_hex = encode_hex(&signing_key.to_bytes());
    let pub_content = format!(
        "# secure-profiled Ed25519 trusted public key (key_id: {})\n{}\n",
        fp,
        encode_hex(verifying_key.as_bytes())
    );

    let mut priv_created = false;
    let mut pub_created = false;
    let result = (|| -> Result<String> {
        let mut priv_file = create_new(dry_run_root, priv_out, 0o600)
            .with_context(|| format!("Failed creating private key {}", priv_out.display()))?;
        priv_created = true;
        priv_file
            .write_all(format!("{}\n", priv_hex).as_bytes())
            .and_then(|()| priv_file.sync_all())
            .with_context(|| format!("Failed writing private key to {}", priv_out.display()))?;

        let mut pub_file = create_new(dry_run_root, pub_out, 0o644)
            .with_context(|| format!("Failed writing public key to {}", pub_out.display()))?;
        pub_created = true;
        pub_file
            .write_all(pub_content.as_bytes())
            .and_then(|()| pub_file.sync_all())
            .with_context(|| format!("Failed writing public key to {}", pub_out.display()))?;
        Ok(fp)
    })();

    if result.is_err() {
        for (created, path) in [(priv_created, priv_out), (pub_created, pub_out)] {
            if !created {
                continue;
            }
            if let Err(error) = crate::dry_run::remove_file_with_root(dry_run_root, path) {
                warn!(
                    "Failed cleaning up incomplete key {}: {}",
                    path.display(),
                    error
                );
            }
        }
    }
    result
}

const MAX_PRIVATE_KEY_BYTES: u64 = 4 * 1024;
const MAX_TRUSTED_KEY_BYTES: u64 = 4 * 1024;
const MAX_SIG_BYTES: u64 = 64 * 1024;

fn open_regular_nofollow(path: &Path, kind: &str) -> Result<(fs::File, fs::Metadata)> {
    let fd = rx::openat(
        rx::CWD,
        path,
        rx::OFlags::RDONLY | rx::OFlags::CLOEXEC | rx::OFlags::NOFOLLOW | rx::OFlags::NONBLOCK,
        rx::Mode::empty(),
    )
    .with_context(|| format!("Failed opening {} {}", kind, path.display()))?;
    let file = fs::File::from(fd);
    let meta = file
        .metadata()
        .with_context(|| format!("Failed inspecting open {} {}", kind, path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "Refusing to load {} {} (not a regular file)",
            kind,
            path.display()
        );
    }
    Ok((file, meta))
}

fn read_bounded_string(file: fs::File, max_bytes: u64, path: &Path, kind: &str) -> Result<String> {
    let mut buf = String::new();
    file.take(max_bytes + 1)
        .read_to_string(&mut buf)
        .with_context(|| format!("Failed reading {} {}", kind, path.display()))?;
    if buf.len() as u64 > max_bytes {
        bail!(
            "{} {} exceeds maximum allowed size ({} bytes)",
            kind,
            path.display(),
            max_bytes
        );
    }
    Ok(buf)
}

fn trusted_owner_uid(file_uid: u32, process_uid: u32) -> bool {
    file_uid == 0 || file_uid == process_uid
}

fn trusted_owner(meta: &fs::Metadata) -> bool {
    trusted_owner_uid(meta.uid(), rustix::process::geteuid().as_raw())
}

pub fn load_signing_key(priv_path: &Path) -> Result<SigningKey> {
    let (file, meta) = open_regular_nofollow(priv_path, "signing key")?;
    load_signing_key_from_descriptor(priv_path, file, meta)
}

fn load_signing_key_from_descriptor(
    priv_path: &Path,
    file: fs::File,
    meta: fs::Metadata,
) -> Result<SigningKey> {
    if !trusted_owner(&meta) {
        bail!(
            "Refusing to load signing key {} owned by uid {} (must be root or the process user)",
            priv_path.display(),
            meta.uid()
        );
    }
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        bail!(
            "Signing key {} has permissions {:04o}; it must not be accessible by group or others (chmod 600)",
            priv_path.display(),
            mode & 0o7777
        );
    }
    if meta.len() > MAX_PRIVATE_KEY_BYTES {
        bail!(
            "Signing key {} exceeds maximum allowed size ({} bytes)",
            priv_path.display(),
            MAX_PRIVATE_KEY_BYTES
        );
    }
    let raw = read_bounded_string(file, MAX_PRIVATE_KEY_BYTES, priv_path, "Signing key")?;
    let hex_str = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| anyhow::anyhow!("Empty private key file {}", priv_path.display()))?;
    let bytes = decode_hex(hex_str)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        anyhow::anyhow!("Ed25519 private key must be exactly 32 bytes (64 hex chars)")
    })?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn load_trusted_keys(dirs: &[PathBuf]) -> Result<Vec<TrustedKey>> {
    let mut keys = Vec::new();
    for dir in dirs {
        let Ok(dir_meta) = fs::symlink_metadata(dir) else {
            continue;
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            warn!(
                "Skipping trusted key directory {} (symlink or not a directory)",
                dir.display()
            );
            continue;
        }
        if !trusted_owner(&dir_meta) {
            warn!(
                "Skipping trusted key directory {} owned by uid {} (must be root or the daemon user)",
                dir.display(),
                dir_meta.uid()
            );
            continue;
        }
        if dir_meta.permissions().mode() & 0o022 != 0 {
            warn!(
                "Skipping trusted key directory {} with unsafe permissions {:04o} (group/world writable)",
                dir.display(),
                dir_meta.permissions().mode() & 0o7777
            );
            continue;
        }
        let mut entries: Vec<_> = fs::read_dir(dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("pub"))
            .collect();
        entries.sort();
        for path in entries {
            let (file, meta) = match open_regular_nofollow(&path, "trusted public key") {
                Ok(opened) => opened,
                Err(e) => {
                    warn!("Skipping unreadable public key {}: {}", path.display(), e);
                    continue;
                }
            };
            if !trusted_owner(&meta) {
                warn!(
                    "Skipping trusted public key {} owned by uid {} (must be root or the daemon user)",
                    path.display(),
                    meta.uid()
                );
                continue;
            }
            if meta.len() > MAX_TRUSTED_KEY_BYTES {
                warn!(
                    "Skipping trusted public key {}: file larger than {} bytes",
                    path.display(),
                    MAX_TRUSTED_KEY_BYTES
                );
                continue;
            }
            if meta.permissions().mode() & 0o022 != 0 {
                warn!(
                    "Skipping trusted public key {} with unsafe permissions {:04o} (group/world writable)",
                    path.display(),
                    meta.permissions().mode() & 0o7777
                );
                continue;
            }
            let raw =
                match read_bounded_string(file, MAX_TRUSTED_KEY_BYTES, &path, "Trusted public key")
                {
                    Ok(r) => r,
                    Err(e) => {
                        warn!("Skipping unreadable public key {}: {}", path.display(), e);
                        continue;
                    }
                };
            let Some(hex_str) = raw
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with('#'))
            else {
                continue;
            };
            let Ok(bytes) = decode_hex(hex_str) else {
                warn!(
                    "Skipping public key {} with invalid hex encoding",
                    path.display()
                );
                continue;
            };
            let Ok(arr) = <[u8; 32]>::try_from(bytes) else {
                warn!(
                    "Skipping public key {}: Ed25519 key must be 32 bytes (64 hex chars)",
                    path.display()
                );
                continue;
            };
            let Ok(vk) = VerifyingKey::from_bytes(&arr) else {
                warn!(
                    "Skipping public key {}: invalid Ed25519 curve point",
                    path.display()
                );
                continue;
            };
            keys.push(TrustedKey {
                key_id: key_fingerprint(&vk),
                source_file: path,
                verifying_key: vk,
            });
        }
    }
    Ok(keys)
}

fn read_bounded_bytes(file: fs::File, max_bytes: u64, path: &Path, kind: &str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("Failed reading {} {}", kind, path.display()))?;
    if buf.len() as u64 > max_bytes {
        bail!(
            "{} {} exceeds maximum allowed size ({} bytes)",
            kind,
            path.display(),
            max_bytes
        );
    }
    Ok(buf)
}

/// Builds the domain-separated, length-prefixed v2 signing transcript.
pub fn build_v2_transcript(ctx: &SignatureContext, payload: &[u8]) -> Result<Vec<u8>> {
    ctx.validate()?;
    if payload.len() as u64 > MAX_SIGNED_PAYLOAD_BYTES {
        bail!(
            "Signed payload exceeds maximum allowed size ({} bytes)",
            MAX_SIGNED_PAYLOAD_BYTES
        );
    }
    let role_bytes = ctx.role.as_str().as_bytes();
    let origin_bytes = ctx
        .origin
        .map(SignatureOrigin::as_str)
        .unwrap_or("")
        .as_bytes();
    let target_bytes = ctx.target_profile.as_bytes();
    let rel_bytes = ctx.relative_layer.as_bytes();

    let role_len = u32::try_from(role_bytes.len()).context("Signature role length exceeds u32")?;
    let origin_len =
        u32::try_from(origin_bytes.len()).context("Signature origin length exceeds u32")?;
    let target_len =
        u32::try_from(target_bytes.len()).context("Signature target_profile length exceeds u32")?;
    let rel_len =
        u32::try_from(rel_bytes.len()).context("Signature relative_layer length exceeds u32")?;
    let payload_len =
        u64::try_from(payload.len()).context("Signature payload length exceeds u64")?;

    let cap = SIG_V2_DOMAIN.len()
        + 4
        + role_bytes.len()
        + 4
        + origin_bytes.len()
        + 4
        + target_bytes.len()
        + 4
        + rel_bytes.len()
        + 8
        + payload.len();
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(SIG_V2_DOMAIN);
    out.extend_from_slice(&role_len.to_be_bytes());
    out.extend_from_slice(role_bytes);
    out.extend_from_slice(&origin_len.to_be_bytes());
    out.extend_from_slice(origin_bytes);
    out.extend_from_slice(&target_len.to_be_bytes());
    out.extend_from_slice(target_bytes);
    out.extend_from_slice(&rel_len.to_be_bytes());
    out.extend_from_slice(rel_bytes);
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// An already-opened, validated profile search root directory FD (C1: identity, canonical path,
/// duplicate-origin and nesting checks are evaluated on this open FD, never validate-then-open).
#[derive(Debug)]
pub struct OpenedProfileRoot {
    pub logical_path: PathBuf,
    pub canonical_path: PathBuf,
    pub origin: SignatureOrigin,
    pub dir_fd: std::sync::Arc<fs::File>,
    pub dev: u64,
    pub ino: u64,
}

fn normalize_logical_abs_path(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("Failed resolving current working directory for profile path")?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::RootDir => normalized.push(Path::new("/")),
            Component::CurDir => {}
            Component::Normal(part) => normalized.push(part),
            Component::ParentDir => {
                bail!("Refusing path '{}' containing '..'", path.display());
            }
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
        }
    }
    Ok(normalized)
}

fn normalize_nonexistent_root_path(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("Failed resolving current working directory for profile root")?
            .join(path)
    };
    if abs.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("Refusing profile root '{}' containing '..'", path.display());
    }
    let mut suffix = Vec::new();
    let mut cur = abs.as_path();
    loop {
        match fs::canonicalize(cur) {
            Ok(mut canon) => {
                for comp in suffix.into_iter().rev() {
                    canon.push(comp);
                }
                return Ok(canon);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = cur.file_name() else {
                    return Ok(abs);
                };
                suffix.push(name.to_os_string());
                let Some(parent) = cur.parent() else {
                    return Ok(abs);
                };
                cur = parent;
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "Failed inspecting ancestor of profile root '{}'",
                        path.display()
                    )
                });
            }
        }
    }
}

/// An already-opened, descriptor-pinned central signatures directory (`signatures_dir`) captured
/// up front alongside profile search roots so post-read directory renames/replacements cannot hide
/// higher-priority central signatures (C1, R5-B).
#[derive(Debug, Clone)]
pub struct OpenedSignatureDir {
    pub logical_path: PathBuf,
    pub dir_fd: std::sync::Arc<fs::File>,
    pub dev: u64,
    pub ino: u64,
}

/// Opens and pins all existing central `sig_dirs` up front using
/// `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` and performs post-open `(dev, ino)` identity
/// verification against `dir` (F-02 / R5-A parity).
///
/// Missing directories (`ENOENT`) are skipped as optional; symlinked directories, concurrent
/// directory swaps during open, or non-`ENOENT` errors (e.g. `EACCES`) fail closed immediately.
pub fn open_and_validate_sig_dirs(sig_dirs: &[PathBuf]) -> Result<Vec<OpenedSignatureDir>> {
    let (opened, _) = open_and_validate_sig_dirs_for_policy(sig_dirs, SignaturePolicy::Enforce)?;
    Ok(opened)
}

/// Policy-aware up-front central `sig_dirs` opener (N4, F-02):
/// - `Off`: returns empty without touching disk.
/// - `Enforce`: skips only an initial missing directory (`ENOENT` on open); ANY non-`ENOENT` open
///   error OR ANY post-open recheck error (including `ENOENT` if the directory vanished right after
///   open!) fails closed immediately.
/// - `Warn`: records non-`ENOENT` open errors and ALL post-open recheck errors (including post-open
///   vanish) as warnings (preserving `Warn`'s non-blocking behavior with `verified = false`).
pub fn open_and_validate_sig_dirs_for_policy(
    sig_dirs: &[PathBuf],
    policy: SignaturePolicy,
) -> Result<(Vec<OpenedSignatureDir>, Vec<String>)> {
    if policy == SignaturePolicy::Off {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut opened = Vec::new();
    let mut warnings = Vec::new();
    for dir in sig_dirs {
        // Step 1: initial open. ONLY an `ENOENT` here is an optional absent directory.
        let fd = match crate::backends::open_existing_parent_dir_nofollow(dir, dir) {
            Ok(fd) => fd,
            Err(err) => {
                let is_not_found = err.chain().any(|cause| {
                    cause
                        .downcast_ref::<Errno>()
                        .is_some_and(|e| *e == Errno::NOENT)
                        || cause
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                });
                if is_not_found {
                    continue;
                }
                let wrapped = err.context(format!(
                    "Failed opening central signature directory '{}'",
                    dir.display()
                ));
                if policy == SignaturePolicy::Enforce {
                    return Err(wrapped);
                }
                let msg = format!("{:#}", wrapped);
                warn!("{}", msg);
                warnings.push(msg);
                continue;
            }
        };

        #[cfg(test)]
        r5a_test_hooks::invoke_sig_dir_post_open_hook(dir);

        // Step 2: post-open identity recheck. ANY error here (including `ENOENT` from a post-open
        // rename/removal!) is a real identity violation and MUST NEVER be silently skipped.
        let recheck_res = (|| -> Result<OpenedSignatureDir> {
            let meta = fd.metadata().with_context(|| {
                format!(
                    "Failed stating opened central signature directory '{}'",
                    dir.display()
                )
            })?;
            if !meta.is_dir() {
                bail!(
                    "Central signature directory '{}' is not a directory",
                    dir.display()
                );
            }
            let re_meta = fs::symlink_metadata(dir).with_context(|| {
                format!(
                    "Central signature directory '{}' moved or vanished during open",
                    dir.display()
                )
            })?;
            if !re_meta.is_dir()
                || re_meta.file_type().is_symlink()
                || re_meta.dev() != meta.dev()
                || re_meta.ino() != meta.ino()
            {
                bail!(
                    "Central signature directory '{}' changed directory identity during open",
                    dir.display()
                );
            }
            Ok(OpenedSignatureDir {
                logical_path: dir.clone(),
                dir_fd: std::sync::Arc::new(fd),
                dev: meta.dev(),
                ino: meta.ino(),
            })
        })();
        match recheck_res {
            Ok(osd) => opened.push(osd),
            Err(err) => {
                let wrapped = err.context(format!(
                    "Failed validating central signature directory '{}'",
                    dir.display()
                ));
                if policy == SignaturePolicy::Enforce {
                    return Err(wrapped);
                }
                let msg = format!("{:#}", wrapped);
                warn!("{}", msg);
                warnings.push(msg);
            }
        }
    }
    Ok((opened, warnings))
}

fn verify_opened_root_recheck_identity(
    root_path: &Path,
    expected_dev: u64,
    expected_ino: u64,
    re_is_dir: bool,
    re_dev: u64,
    re_ino: u64,
) -> Result<()> {
    if !re_is_dir || re_dev != expected_dev || re_ino != expected_ino {
        bail!(
            "Profile search root '{}' changed directory identity during open",
            root_path.display()
        );
    }
    Ok(())
}

/// Opens all existing profile search roots as directory FDs first and validates root identity,
/// canonical paths, duplicate origins, and nesting directly on the opened FDs (C1, V2-1, R5-A).
///
/// Missing roots (`ENOENT`) are skipped as optional while still checking canonical path
/// collisions/nesting; non-`ENOENT` errors (e.g. `EACCES`, `ENOTDIR`) and concurrent root renames
/// or replacements during open fail closed.
pub fn open_and_validate_profile_roots(
    roots: &[ProfileSearchRoot],
) -> Result<Vec<OpenedProfileRoot>> {
    #[cfg(test)]
    {
        open_and_validate_profile_roots_with_hook(roots, |path, fd| {
            r5a_test_hooks::invoke_root_open_hook(path, fd);
        })
    }
    #[cfg(not(test))]
    {
        open_and_validate_profile_roots_with_hook(roots, |_, _| {})
    }
}

fn open_and_validate_profile_roots_with_hook<F>(
    roots: &[ProfileSearchRoot],
    mut after_open_hook: F,
) -> Result<Vec<OpenedProfileRoot>>
where
    F: FnMut(&Path, &fs::File),
{
    struct RootCanonEntry {
        logical_abs: PathBuf,
        canonical_path: PathBuf,
        origin: SignatureOrigin,
        dev_ino: Option<(u64, u64)>,
    }

    let mut seen_origins: Vec<SignatureOrigin> = Vec::new();
    let mut all_canon_paths: Vec<RootCanonEntry> = Vec::new();
    let mut opened = Vec::new();

    for root in roots {
        if seen_origins.contains(&root.origin) {
            bail!(
                "Duplicate profile search root origin '{}' (root '{}')",
                root.origin,
                root.path.display()
            );
        }
        seen_origins.push(root.origin);

        let logical_abs = normalize_logical_abs_path(&root.path)?;

        // Capture expected canonical path BEFORE openat so any concurrent rename/move between
        // openat and `/proc/self/fd` lookup is detected and rejected fail-closed (R5-A).
        let pre_canon = match fs::canonicalize(&root.path) {
            Ok(canon) => Some(canon),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "Failed canonicalizing profile search root '{}'",
                        root.path.display()
                    )
                });
            }
        };

        // Open root directory FD (distro-level symlink of the root itself such as
        // /lib -> /usr/lib is resolved once here; every component beneath is strictly NO_SYMLINKS).
        match rx::openat(
            rx::CWD,
            &root.path,
            rx::OFlags::RDONLY | rx::OFlags::DIRECTORY | rx::OFlags::CLOEXEC,
            rx::Mode::empty(),
        ) {
            Ok(fd) => {
                let dir_fd = fs::File::from(fd);
                after_open_hook(&root.path, &dir_fd);

                let meta = dir_fd.metadata().with_context(|| {
                    format!("Failed stating open profile root '{}'", root.path.display())
                })?;
                if !meta.is_dir() {
                    bail!(
                        "Profile search root '{}' is not a directory",
                        root.path.display()
                    );
                }
                let fd_link = format!("/proc/self/fd/{}", dir_fd.as_raw_fd());
                let canonical_path = fs::read_link(&fd_link).with_context(|| {
                    format!(
                        "Failed reading canonical path of open profile root '{}'",
                        root.path.display()
                    )
                })?;
                let dev = meta.dev();
                let ino = meta.ino();

                // R5-A: verify that the opened FD's canonical path matches the pre-open canonical
                // path AND that `root.path` still resolves to the exact same (dev, ino) directory.
                match pre_canon {
                    Some(ref expected) if *expected == canonical_path => {}
                    Some(ref expected) => {
                        bail!(
                            "Profile search root '{}' moved or changed canonical path during open (expected '{}', got '{}')",
                            root.path.display(),
                            expected.display(),
                            canonical_path.display()
                        );
                    }
                    None => {
                        bail!(
                            "Profile search root '{}' appeared concurrently during open (got '{}')",
                            root.path.display(),
                            canonical_path.display()
                        );
                    }
                }
                let re_meta = fs::metadata(&root.path).with_context(|| {
                    format!(
                        "Profile search root '{}' moved or vanished during open",
                        root.path.display()
                    )
                })?;
                verify_opened_root_recheck_identity(
                    &root.path,
                    dev,
                    ino,
                    re_meta.is_dir(),
                    re_meta.dev(),
                    re_meta.ino(),
                )?;

                all_canon_paths.push(RootCanonEntry {
                    logical_abs,
                    canonical_path: canonical_path.clone(),
                    origin: root.origin,
                    dev_ino: Some((dev, ino)),
                });
                opened.push(OpenedProfileRoot {
                    logical_path: root.path.clone(),
                    canonical_path,
                    origin: root.origin,
                    dir_fd: std::sync::Arc::new(dir_fd),
                    dev,
                    ino,
                });
            }
            Err(Errno::NOENT) => {
                if pre_canon.is_some() {
                    bail!(
                        "Profile search root '{}' vanished concurrently during open",
                        root.path.display()
                    );
                }
                let norm = normalize_nonexistent_root_path(&root.path)?;
                all_canon_paths.push(RootCanonEntry {
                    logical_abs,
                    canonical_path: norm,
                    origin: root.origin,
                    dev_ino: None,
                });
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Failed opening profile search root '{}'",
                        root.path.display()
                    )
                });
            }
        }
    }

    // Fail closed if any two roots resolve to the same directory or are nested inside each other
    // either canonically or logically (e.g. a symlink inside one root pointing elsewhere).
    for i in 0..all_canon_paths.len() {
        for j in (i + 1)..all_canon_paths.len() {
            let a = &all_canon_paths[i];
            let b = &all_canon_paths[j];
            if a.dev_ino.is_some() && a.dev_ino == b.dev_ino {
                bail!(
                    "Ambiguous profile roots: '{}' ({}) and '{}' ({}) refer to the same directory",
                    a.canonical_path.display(),
                    a.origin,
                    b.canonical_path.display(),
                    b.origin
                );
            }
            if a.canonical_path == b.canonical_path
                || a.canonical_path.starts_with(&b.canonical_path)
                || b.canonical_path.starts_with(&a.canonical_path)
            {
                bail!(
                    "Ambiguous nested or identical profile roots: '{}' ({}) and '{}' ({})",
                    a.canonical_path.display(),
                    a.origin,
                    b.canonical_path.display(),
                    b.origin
                );
            }
            if a.logical_abs == b.logical_abs
                || a.logical_abs.starts_with(&b.logical_abs)
                || b.logical_abs.starts_with(&a.logical_abs)
            {
                bail!(
                    "Ambiguous logically nested or identical profile roots: '{}' ({}) and '{}' ({})",
                    a.logical_abs.display(),
                    a.origin,
                    b.logical_abs.display(),
                    b.origin
                );
            }
        }
    }

    Ok(opened)
}

fn validate_relative_subpath(rel_path: &Path) -> Result<()> {
    if rel_path.is_absolute() {
        bail!("Refusing absolute relative path '{}'", rel_path.display());
    }
    let mut saw_normal = false;
    for comp in rel_path.components() {
        match comp {
            Component::Normal(part) => {
                if part.is_empty() || part.as_bytes().contains(&0) {
                    bail!("Invalid path component in '{}'", rel_path.display());
                }
                saw_normal = true;
            }
            _ => {
                bail!(
                    "Refusing non-canonical path component in '{}'",
                    rel_path.display()
                );
            }
        }
    }
    if !saw_normal {
        bail!("Empty relative path");
    }
    Ok(())
}

/// Result of a single root-pinned descriptor read beneath an `OpenedProfileRoot`, carrying the
/// logical path, exact bytes, opened immediate parent directory FD (`leaf_parent_fd`), and leaf
/// inode identity (`leaf_dev`, `leaf_ino`) for post-read generation continuity checks (F-01 / F-06).
#[derive(Debug)]
pub struct PinnedReadFile {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub leaf_parent_fd: std::sync::Arc<fs::File>,
    pub leaf_dev: u64,
    pub leaf_ino: u64,
}

/// Opens and reads a regular `.toml` file strictly beneath an already-opened `OpenedProfileRoot`,
/// returning `PinnedReadFile` where `leaf_parent_fd` pins the exact immediate parent directory
/// (either `root.dir_fd` for top-level profiles or the opened `overrides.d/<profile>.d` directory
/// FD for override drop-ins) so subsequent sidecar reads and writes never re-traverse `rel_parent`
/// (V2-2, R5-B).
pub fn open_and_read_beneath_opened_root_pinned(
    root: &OpenedProfileRoot,
    rel_path: &Path,
) -> Result<Option<PinnedReadFile>> {
    #[cfg(test)]
    r5a_test_hooks::record_payload_read();
    validate_relative_subpath(rel_path)?;
    let full_path = root.logical_path.join(rel_path);
    let rel_parent = rel_path.parent().unwrap_or_else(|| Path::new(""));
    let file_name = rel_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("Relative path '{}' has no filename", rel_path.display()))?;

    let leaf_parent_fd = if rel_parent.as_os_str().is_empty() {
        std::sync::Arc::clone(&root.dir_fd)
    } else {
        match rx::openat2(
            &*root.dir_fd,
            rel_parent,
            rx::OFlags::RDONLY | rx::OFlags::DIRECTORY | rx::OFlags::CLOEXEC | rx::OFlags::NOFOLLOW,
            rx::Mode::empty(),
            rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(fd) => std::sync::Arc::new(fs::File::from(fd)),
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP | Errno::XDEV) => {
                bail!(
                    "Refusing symlink traversal beneath profile root '{}' for '{}'",
                    root.logical_path.display(),
                    rel_path.display()
                );
            }
            Err(Errno::NOSYS) => {
                bail!("openat2() is unavailable (ENOSYS); refusing weaker profile path resolution");
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Failed opening '{}' beneath profile root '{}'",
                        rel_parent.display(),
                        root.logical_path.display()
                    )
                });
            }
        }
    };

    let fd = match rx::openat2(
        &*leaf_parent_fd,
        file_name,
        rx::OFlags::RDONLY | rx::OFlags::CLOEXEC | rx::OFlags::NOFOLLOW | rx::OFlags::NONBLOCK,
        rx::Mode::empty(),
        rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS,
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP | Errno::XDEV) => {
            bail!(
                "Refusing symlink traversal beneath profile root '{}' for '{}'",
                root.logical_path.display(),
                rel_path.display()
            );
        }
        Err(Errno::NOSYS) => {
            bail!("openat2() is unavailable (ENOSYS); refusing weaker profile path resolution");
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "Failed opening '{}' beneath profile root '{}'",
                    rel_path.display(),
                    root.logical_path.display()
                )
            });
        }
    };
    let file = fs::File::from(fd);
    let meta = file
        .metadata()
        .with_context(|| format!("Failed stating '{}'", full_path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "Refusing non-regular file '{}' beneath profile root '{}'",
            full_path.display(),
            root.logical_path.display()
        );
    }
    if meta.len() > MAX_SIGNED_PAYLOAD_BYTES {
        bail!(
            "Profile or override '{}' exceeds maximum allowed size ({} bytes)",
            full_path.display(),
            MAX_SIGNED_PAYLOAD_BYTES
        );
    }
    let leaf_dev = meta.dev();
    let leaf_ino = meta.ino();
    let bytes = read_bounded_bytes(
        file,
        MAX_SIGNED_PAYLOAD_BYTES,
        &full_path,
        "profile/override",
    )?;
    Ok(Some(PinnedReadFile {
        path: full_path,
        bytes,
        leaf_parent_fd,
        leaf_dev,
        leaf_ino,
    }))
}

/// Opens and reads a regular `.toml` file strictly beneath an already-opened `OpenedProfileRoot`
/// using `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` + `fstat` + single bounded read (V2-2).
pub fn open_and_read_beneath_opened_root(
    root: &OpenedProfileRoot,
    rel_path: &Path,
) -> Result<Option<(PathBuf, Vec<u8>)>> {
    Ok(open_and_read_beneath_opened_root_pinned(root, rel_path)?
        .map(|read| (read.path, read.bytes)))
}

/// Lists sorted `*.toml` filenames inside `overrides.d/<profile_name>.d` directly beneath an
/// already-opened root FD using `openat2(DIRECTORY | NOFOLLOW, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
pub fn list_override_filenames_beneath_root(
    root: &OpenedProfileRoot,
    profile_name: &str,
) -> Result<Vec<String>> {
    crate::profile::ProfileLoader::validate_profile_name(profile_name)?;
    let rel_dir = PathBuf::from("overrides.d").join(format!("{}.d", profile_name));
    let dir_fd = match rx::openat2(
        &*root.dir_fd,
        &rel_dir,
        rx::OFlags::RDONLY | rx::OFlags::DIRECTORY | rx::OFlags::CLOEXEC | rx::OFlags::NOFOLLOW,
        rx::Mode::empty(),
        rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS,
    ) {
        Ok(fd) => fs::File::from(fd),
        Err(Errno::NOENT) => return Ok(Vec::new()),
        Err(Errno::LOOP | Errno::XDEV) => {
            bail!(
                "Refusing symlinked override directory '{}' beneath '{}'",
                rel_dir.display(),
                root.logical_path.display()
            );
        }
        Err(Errno::NOSYS) => {
            bail!(
                "openat2() is unavailable (ENOSYS); refusing weaker override directory resolution"
            );
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "Failed opening override directory '{}' beneath '{}'",
                    rel_dir.display(),
                    root.logical_path.display()
                )
            });
        }
    };

    let mut names = Vec::new();
    let dir = rx::Dir::read_from(&dir_fd).with_context(|| {
        format!(
            "Failed reading override directory '{}' beneath '{}'",
            rel_dir.display(),
            root.logical_path.display()
        )
    })?;
    for entry_res in dir {
        let entry = entry_res.with_context(|| {
            format!(
                "Failed iterating override directory '{}' beneath '{}'",
                rel_dir.display(),
                root.logical_path.display()
            )
        })?;
        let raw_name = entry.file_name().to_bytes();
        if raw_name == b"." || raw_name == b".." {
            continue;
        }
        let Ok(name_str) = std::str::from_utf8(raw_name) else {
            bail!(
                "Non-UTF-8 entry in override directory '{}' beneath '{}'",
                rel_dir.display(),
                root.logical_path.display()
            );
        };
        if name_str.ends_with(".toml") {
            names.push(name_str.to_string());
        }
    }
    names.sort();
    Ok(names)
}

/// Lists sorted valid profile names (`*.toml` directly inside an already-opened root FD).
pub fn list_profile_names_beneath_root(root: &OpenedProfileRoot) -> Result<Vec<String>> {
    let mut names = Vec::new();
    let dir = rx::Dir::read_from(&*root.dir_fd).with_context(|| {
        format!(
            "Failed reading profile directory '{}'",
            root.logical_path.display()
        )
    })?;
    for entry_res in dir {
        let entry = entry_res.with_context(|| {
            format!(
                "Failed iterating profile directory '{}'",
                root.logical_path.display()
            )
        })?;
        let raw_name = entry.file_name().to_bytes();
        if raw_name == b"." || raw_name == b".." {
            continue;
        }
        let Ok(name_str) = std::str::from_utf8(raw_name) else {
            continue;
        };
        if let Some(stem) = name_str.strip_suffix(".toml") {
            if crate::profile::ProfileLoader::validate_profile_name(stem).is_ok() {
                names.push(stem.to_string());
            }
        }
    }
    names.sort();
    Ok(names)
}

/// Opens and reads a managed profile or override `.toml` file strictly beneath one of the
/// already-opened, validated `opened_roots` in a single root-pinned descriptor operation
/// (C1, V2-1, V2-2).
pub fn open_managed_toml_from_opened_roots(
    path: &Path,
    opened_roots: &[OpenedProfileRoot],
) -> Result<LoadedSignedFile> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("Refusing profile path '{}' containing '..'", path.display());
    }
    let abs_path = normalize_logical_abs_path(path)?;

    let mut matched: Option<(&OpenedProfileRoot, PathBuf)> = None;
    for root in opened_roots {
        let root_logical_abs = normalize_logical_abs_path(&root.logical_path)?;
        let rel_opt = abs_path
            .strip_prefix(&root_logical_abs)
            .ok()
            .or_else(|| abs_path.strip_prefix(&root.canonical_path).ok());
        if let Some(rel) = rel_opt {
            if matched.is_some() {
                bail!(
                    "Ambiguous profile path '{}': matches multiple configured roots",
                    path.display()
                );
            }
            matched = Some((root, rel.to_path_buf()));
        }
    }

    let (root, rel) = matched.ok_or_else(|| {
        anyhow::anyhow!(
            "Profile path '{}' does not reside directly inside managed profile directories",
            path.display()
        )
    })?;

    let comps: Vec<&str> = rel
        .components()
        .map(|c| match c {
            Component::Normal(s) => s
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("Non-UTF-8 path component in '{}'", rel.display())),
            _ => bail!("Non-canonical path component in '{}'", rel.display()),
        })
        .collect::<Result<Vec<_>>>()?;

    let context = match comps.as_slice() {
        [filename] => {
            let Some(stem) = filename.strip_suffix(".toml") else {
                bail!(
                    "Managed profile '{}' must have a .toml extension",
                    path.display()
                );
            };
            SignatureContext::profile(stem)?
        }
        ["overrides.d", profile_dir, filename] => {
            let Some(target_profile) = profile_dir.strip_suffix(".d") else {
                bail!(
                    "Managed override directory '{}' must end with '.d'",
                    profile_dir
                );
            };
            SignatureContext::override_layer(target_profile, *filename, root.origin)?
        }
        _ => {
            bail!(
                "Refusing non-canonical managed path '{}' (expected '<name>.toml' or 'overrides.d/<profile>.d/<layer>.toml' beneath root)",
                rel.display()
            );
        }
    };

    let Some(read) = open_and_read_beneath_opened_root_pinned(root, &rel)? else {
        bail!("Profile or override '{}' does not exist", path.display());
    };

    Ok(LoadedSignedFile::from_opened_root_with_parent(
        root,
        read.leaf_parent_fd,
        read.leaf_dev,
        read.leaf_ino,
        rel,
        read.path,
        read.bytes,
        context,
    ))
}

/// Opens and reads a managed profile or override `.toml` file in a single root-pinned descriptor
/// operation (C1, V2-1, V2-2).
pub fn open_managed_toml_with_context(
    path: &Path,
    etc_profiles_dir: &Path,
    vendor_profiles_dir: &Path,
) -> Result<LoadedSignedFile> {
    let opened_roots = open_and_validate_profile_roots(&[
        ProfileSearchRoot::etc(etc_profiles_dir),
        ProfileSearchRoot::vendor(vendor_profiles_dir),
    ])?;
    open_managed_toml_from_opened_roots(path, &opened_roots)
}

/// Opens and pins the existing parent directory FD of an out-of-root `.toml` file using
/// `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` without creating directories (C1).
pub fn open_out_of_root_parent_dir(path: &Path) -> Result<(fs::File, std::ffi::OsString)> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("Refusing path '{}' containing '..'", path.display());
    }
    let file_name = path
        .file_name()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| anyhow::anyhow!("Path '{}' has no valid file name", path.display()))?
        .to_os_string();
    let raw_parent = path.parent().unwrap_or_else(|| Path::new(""));
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    let parent_fd = crate::backends::open_existing_parent_dir_nofollow(parent, path)?;
    Ok((parent_fd, file_name))
}

/// Reads a regular `.toml` file strictly beneath an already-pinned out-of-root parent directory FD
/// using `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` + `fstat` + single bounded read (C1).
pub fn read_out_of_root_toml_from_parent(
    parent_fd: &fs::File,
    file_name: &std::ffi::OsStr,
    display_path: &Path,
) -> Result<Vec<u8>> {
    let (bytes, _dev, _ino) =
        read_out_of_root_toml_from_parent_with_id(parent_fd, file_name, display_path)?;
    Ok(bytes)
}

fn read_out_of_root_toml_from_parent_with_id(
    parent_fd: &fs::File,
    file_name: &std::ffi::OsStr,
    display_path: &Path,
) -> Result<(Vec<u8>, u64, u64)> {
    let fd = rx::openat2(
        parent_fd,
        file_name,
        rx::OFlags::RDONLY | rx::OFlags::CLOEXEC | rx::OFlags::NOFOLLOW | rx::OFlags::NONBLOCK,
        rx::Mode::empty(),
        rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|err| {
        if matches!(err, Errno::LOOP | Errno::XDEV) {
            anyhow::anyhow!("Refusing symlinked input file '{}'", display_path.display())
        } else if err == Errno::NOSYS {
            anyhow::anyhow!("openat2() is unavailable (ENOSYS); refusing weaker file open")
        } else {
            anyhow::Error::from(err).context(format!("Failed opening '{}'", display_path.display()))
        }
    })?;
    let file = fs::File::from(fd);
    let meta = file
        .metadata()
        .with_context(|| format!("Failed stating '{}'", display_path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "Refusing non-regular input file '{}'",
            display_path.display()
        );
    }
    if meta.len() > MAX_SIGNED_PAYLOAD_BYTES {
        bail!(
            "Input file '{}' exceeds maximum allowed size ({} bytes)",
            display_path.display(),
            MAX_SIGNED_PAYLOAD_BYTES
        );
    }
    let dev = meta.dev();
    let ino = meta.ino();
    let bytes = read_bounded_bytes(
        file,
        MAX_SIGNED_PAYLOAD_BYTES,
        display_path,
        "profile/override",
    )?;
    Ok((bytes, dev, ino))
}

/// Verifies on an already-pinned parent directory FD that the payload leaf still has the exact
/// same `(dev, ino)` AND exact bytes as captured at read time (F-01 / F-06: catches both
/// same-parent leaf inode replacement AND same-inode in-place content mutation).
fn verify_pinned_payload_leaf_unchanged(
    parent_fd: &fs::File,
    file_name: &std::ffi::OsStr,
    expected_dev: u64,
    expected_ino: u64,
    expected_bytes: &[u8],
    display_path: &Path,
) -> Result<()> {
    let (current_bytes, cur_dev, cur_ino) =
        read_out_of_root_toml_from_parent_with_id(parent_fd, file_name, display_path)
            .with_context(|| {
                format!(
                    "Payload leaf '{}' vanished or became unreadable beneath pinned parent before sign/verify",
                    display_path.display()
                )
            })?;
    if cur_dev != expected_dev || cur_ino != expected_ino {
        bail!(
            "Payload leaf '{}' changed identity (dev/ino) beneath pinned parent since read",
            display_path.display()
        );
    }
    if current_bytes != expected_bytes {
        bail!(
            "Payload leaf '{}' content changed in place beneath pinned parent since read",
            display_path.display()
        );
    }
    Ok(())
}

fn verify_loaded_pinned_leaf_unchanged(loaded: &LoadedSignedFile) -> Result<()> {
    let Some(ref pinned) = loaded.pinned else {
        return Ok(());
    };
    let (Some(leaf_parent_fd), Some(exp_dev), Some(exp_ino)) = (
        pinned.leaf_parent_fd.as_ref(),
        pinned.leaf_dev,
        pinned.leaf_ino,
    ) else {
        return Ok(());
    };
    let file_name = pinned.rel_path.file_name().ok_or_else(|| {
        anyhow::anyhow!(
            "Pinned profile path '{}' has no filename",
            loaded.path.display()
        )
    })?;
    verify_pinned_payload_leaf_unchanged(
        leaf_parent_fd,
        file_name,
        exp_dev,
        exp_ino,
        &loaded.bytes,
        &loaded.path,
    )
}

/// Opens and reads an out-of-root `.toml` file using a pinned existing parent directory FD
/// (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`) so parent-swap races cannot occur (C1).
pub fn open_out_of_root_toml_single_read(path: &Path) -> Result<Vec<u8>> {
    let (_parent_fd, _file_name, bytes, _dev, _ino) =
        open_out_of_root_toml_single_read_with_parent(path)?;
    Ok(bytes)
}

fn open_out_of_root_toml_single_read_with_parent(
    path: &Path,
) -> Result<(fs::File, std::ffi::OsString, Vec<u8>, u64, u64)> {
    let (parent_fd, file_name) = open_out_of_root_parent_dir(path)?;
    let (bytes, dev, ino) =
        read_out_of_root_toml_from_parent_with_id(&parent_fd, &file_name, path)?;
    Ok((parent_fd, file_name, bytes, dev, ino))
}

/// Validates exact single-read TOML bytes against `ctx` before signing (D3, V2-2).
///
/// - For `Profile`: requires valid UTF-8, valid TOML, and `meta.name == ctx.target_profile`.
/// - For `Override`: requires valid UTF-8 and valid TOML (semantic `meta.inherits` matching
///   stays in `ProfileLoader`, avoiding any second read of the target profile).
pub fn validate_toml_bytes_for_context(
    ctx: &SignatureContext,
    payload: &[u8],
    path: &Path,
) -> Result<()> {
    ctx.validate()?;
    let raw = std::str::from_utf8(payload)
        .with_context(|| format!("File '{}' is not valid UTF-8", path.display()))?;
    let val: toml::Value = toml::from_str(raw)
        .with_context(|| format!("File '{}' is not valid TOML", path.display()))?;
    if ctx.role == SignatureRole::Profile {
        let meta_name = val
            .get("meta")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str());
        if meta_name != Some(ctx.target_profile.as_str()) {
            bail!(
                "Profile '{}' declares meta.name = '{}'; expected '{}'",
                path.display(),
                meta_name.unwrap_or("<missing>"),
                ctx.target_profile
            );
        }
    }
    Ok(())
}

/// Low-level cryptographic v2 signing primitive: takes an explicit validated `SignatureContext`,
/// exact payload bytes, and an already-loaded `SigningKey` (D2).
pub fn sign_payload_with_context(
    ctx: &SignatureContext,
    payload: &[u8],
    sk: &SigningKey,
) -> Result<DetachedSignature> {
    let transcript = build_v2_transcript(ctx, payload)?;
    let vk = sk.verifying_key();
    let mut hasher = Sha256::new();
    hasher.update(payload);
    let file_sha256 = format!("{:x}", hasher.finalize());

    let sig: Signature = sk.sign(&transcript);
    Ok(DetachedSignature {
        version: 2,
        algorithm: "ed25519".to_string(),
        role: Some(ctx.role),
        target_profile: Some(ctx.target_profile.clone()),
        relative_layer: Some(ctx.relative_layer.clone()),
        origin: ctx.origin,
        key_id: key_fingerprint(&vk),
        public_key_hex: encode_hex(vk.as_bytes()),
        file_sha256,
        signature_hex: encode_hex(&sig.to_bytes()),
    })
}

/// Fail-closed check verifying that no vendor profile `<profile_name>.toml` exists under
/// `profiles_dir`, walking every ancestor component from `/` without following symlinks (F-04).
///
/// - Dangling or unreadable symlink on ANY ancestor (e.g. `/tmp/dangling-link/profiles`) or on
///   `profiles_dir` itself fails closed while preserving the underlying OS error.
/// - Non-`NotFound` errors (such as `EACCES`) on any ancestor or candidate leaf fail closed.
/// - Only a genuinely missing non-symlink directory prefix or missing leaf returns `Ok(())`.
pub fn check_vendor_profile_not_present(profiles_dir: &Path, profile_name: &str) -> Result<()> {
    let abs_dir = normalize_logical_abs_path(profiles_dir).with_context(|| {
        format!(
            "Refusing operation for profile '{}' because vendor profile directory '{}' could not be normalized",
            profile_name,
            profiles_dir.display()
        )
    })?;
    let mut prefix = PathBuf::new();
    for comp in abs_dir.components() {
        prefix.push(comp);
        if matches!(comp, Component::RootDir) {
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target_meta = fs::metadata(&prefix).with_context(|| {
                    format!(
                        "Refusing operation for profile '{}' because vendor profile directory ancestor '{}' is a dangling or unreadable symlink",
                        profile_name,
                        prefix.display()
                    )
                })?;
                if !target_meta.is_dir() {
                    bail!(
                        "Refusing operation for profile '{}' because vendor profile directory ancestor '{}' symlink does not target a directory",
                        profile_name,
                        prefix.display()
                    );
                }
            }
            Ok(meta) if !meta.is_dir() => {
                bail!(
                    "Refusing operation for profile '{}' because vendor profile directory ancestor '{}' is not a directory",
                    profile_name,
                    prefix.display()
                );
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Every ancestor above this missing component was verified as a real directory, so
                // the vendor profile directory genuinely does not exist.
                return Ok(());
            }
            Err(e) => {
                return Err(anyhow::Error::from(e)).with_context(|| {
                    format!(
                        "Refusing operation for profile '{}' because vendor profile directory ancestor '{}' could not be verified",
                        profile_name,
                        prefix.display()
                    )
                });
            }
        }
    }

    let vendor_candidate = abs_dir.join(format!("{}.toml", profile_name));
    match fs::symlink_metadata(&vendor_candidate) {
        Ok(_) => bail!(
            "Profile name '{}' belongs to a vendor profile ({}) and cannot be overridden; choose another name",
            profile_name,
            vendor_candidate.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow::Error::from(e)).with_context(|| {
            format!(
                "Refusing to save profile '{}' because vendor profile path '{}' could not be verified",
                profile_name,
                vendor_candidate.display()
            )
        }),
    }
}

/// Fail-closed check returning `true` when `target_sig` targets a file directly inside
/// `signatures_dir` (logically after absolute normalization OR physically via `(dev, ino)` of the
/// parent directory, catching symlink aliases like `--signatures-dir link` vs `--sig-out real/x.sig`).
///
/// Any normalization error (such as `..` in `target_sig` or `signatures_dir`) returns `Err(...)`
/// instead of silently returning `false` (F-02 / R5-B).
pub fn targets_central_sig_dir_checked(target_sig: &Path, signatures_dir: &Path) -> Result<bool> {
    let raw_parent = target_sig.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "Signature path '{}' has no parent directory",
            target_sig.display()
        )
    })?;
    let effective_parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    let norm_parent = normalize_logical_abs_path(effective_parent).with_context(|| {
        format!(
            "Refusing signature output '{}' whose parent cannot be normalized",
            target_sig.display()
        )
    })?;
    let norm_sig_dir = normalize_logical_abs_path(signatures_dir).with_context(|| {
        format!(
            "Refusing central signatures directory '{}' that cannot be normalized",
            signatures_dir.display()
        )
    })?;
    if norm_parent == norm_sig_dir {
        return Ok(true);
    }
    // Physical alias check: if both directories exist on disk (following symlinks on either
    // configured `signatures_dir` or `target_sig`'s parent), compare `(dev, ino)` so symlink
    // aliases like `--signatures-dir link` vs `--sig-out real/x.sig` are classified as central.
    // Non-`NotFound` metadata errors (such as `EACCES`) MUST fail closed as `Err`, never `Ok(false)`.
    let parent_meta = match fs::metadata(&norm_parent) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(anyhow::Error::from(e)).with_context(|| {
                format!(
                    "Failed inspecting signature output parent '{}' for central-directory classification",
                    norm_parent.display()
                )
            });
        }
    };
    let sig_meta = match fs::metadata(&norm_sig_dir) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(anyhow::Error::from(e)).with_context(|| {
                format!(
                    "Failed inspecting central signatures directory '{}' for classification",
                    norm_sig_dir.display()
                )
            });
        }
    };
    if let (Some(pm), Some(sm)) = (parent_meta, sig_meta) {
        if pm.dev() == sm.dev() && pm.ino() == sm.ino() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Fail-closed wrapper for parent creation checks: returns `true` only when `target_sig` is placed
/// directly inside `signatures_dir` (failing closed on `..` or normalization errors).
pub fn should_create_sig_parents_checked(target_sig: &Path, signatures_dir: &Path) -> Result<bool> {
    targets_central_sig_dir_checked(target_sig, signatures_dir)
}

/// Returns `true` only when `target_sig` is placed directly inside `signatures_dir` (e.g.
/// `/etc/secure-profiled/signatures/`, which may not yet exist on first local re-sign of a
/// vendor profile). Uses normalized absolute logical path comparison (F-02 / F-04).
pub fn should_create_sig_parents(target_sig: &Path, signatures_dir: &Path) -> bool {
    targets_central_sig_dir_checked(target_sig, signatures_dir).unwrap_or(false)
}

/// Compares two paths after logical absolute normalization (resolving relative paths against CWD
/// and stripping `.` components, without following symlinks) so relative/`./` path aliases match
/// consistently across CLI/wizard/central-signature checks (F-01, F-02, F-04).
pub fn same_normalized_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (normalize_logical_abs_path(a), normalize_logical_abs_path(b)) {
        (Ok(na), Ok(nb)) => na == nb,
        _ => false,
    }
}

/// Returns `true` if `candidate` (after logical absolute normalization without following symlinks)
/// resides anywhere beneath `dir` (direct child OR nested subdirectory such as `overrides.d/...`).
pub fn path_is_inside_dir_normalized(candidate: &Path, dir: &Path) -> bool {
    match (
        normalize_logical_abs_path(candidate),
        normalize_logical_abs_path(dir),
    ) {
        (Ok(nc), Ok(nd)) => nc.starts_with(&nd),
        _ => candidate.starts_with(dir),
    }
}

/// Returns `true` whenever `target_sig` targets a file directly inside the configured central
/// `signatures_dir` (failing closed to `true` on normalization errors such as `..` so callers
/// never bypass the central FD gate on malformed paths). Prefer `targets_central_sig_dir_checked`
/// in new callers to propagate the explicit normalization error.
pub fn targets_central_sig_dir(target_sig: &Path, signatures_dir: &Path) -> bool {
    targets_central_sig_dir_checked(target_sig, signatures_dir).unwrap_or(true)
}

/// Atomically writes a detached `.sig` file via `SafeDirectFileTarget` (C2):
/// - When `create_parents == false` (all in-tree sidecars next to existing `.toml` files and
///   explicit `--sig-out` targets): opens a descriptor-pinned existing parent directory via
///   `SafeDirectFileTarget::open_existing_parent` and NEVER calls `mkdirat` in either live or
///   dry-run mode.
/// - When `create_parents == true` (used by production CLI/D-Bus/wizard callers strictly for the
///   managed `signatures_dir` such as `/etc/secure-profiled/signatures/` via
///   `should_create_sig_parents`, and by the legacy compatibility helper
///   `sign_profile_to_sig_path_with_root` whenever `sig_file.parent() != toml_path.parent()`):
///   creates missing components via `SafeDirectFileTarget::open`, which walks
///   component-by-component with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (never following
///   symlinks, restrictive `0600` temp file, `fsync`, atomic `renameat`).
pub fn write_detached_signature_safe(
    sig_file: &Path,
    detached: &DetachedSignature,
    dry_run_root: Option<&Path>,
    create_parents: bool,
) -> Result<PathBuf> {
    if sig_file.extension().and_then(|s| s.to_str()) != Some("sig") {
        bail!(
            "Refusing signature output '{}' without '.sig' extension",
            sig_file.display()
        );
    }
    let json = serde_json::to_string_pretty(detached)? + "\n";
    let target = if create_parents {
        crate::backends::SafeDirectFileTarget::open(sig_file, dry_run_root)?
    } else {
        crate::backends::SafeDirectFileTarget::open_existing_parent(sig_file, dry_run_root)?
    };
    let previous_sig = target.read_existing().with_context(|| {
        format!(
            "Failed reading existing signature '{}' before signing",
            sig_file.display()
        )
    })?;
    target
        .atomic_write_default_mode_with_rollback(json.as_bytes(), previous_sig.as_ref())
        .with_context(|| format!("Failed writing signature file {}", sig_file.display()))?;
    Ok(sig_file.to_path_buf())
}

fn write_detached_signature_in_pinned_root(
    pinned: &PinnedRootLocation,
    sig_file: &Path,
    detached: &DetachedSignature,
) -> Result<PathBuf> {
    if sig_file.extension().and_then(|s| s.to_str()) != Some("sig") {
        bail!(
            "Refusing signature output '{}' without '.sig' extension",
            sig_file.display()
        );
    }
    let parent_fd = match pinned.leaf_parent_fd {
        Some(ref leaf_fd) => leaf_fd
            .try_clone()
            .context("Failed cloning pinned leaf parent descriptor for signature write")?,
        None => {
            let rel_parent = pinned.rel_path.parent().unwrap_or_else(|| Path::new(""));
            if rel_parent.as_os_str().is_empty() {
                pinned
                    .root_dir_fd
                    .try_clone()
                    .context("Failed cloning pinned root descriptor for signature write")?
            } else {
                validate_relative_subpath(rel_parent)?;
                let fd = rx::openat2(
                    &*pinned.root_dir_fd,
                    rel_parent,
                    rx::OFlags::RDONLY
                        | rx::OFlags::DIRECTORY
                        | rx::OFlags::CLOEXEC
                        | rx::OFlags::NOFOLLOW,
                    rx::Mode::empty(),
                    rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS,
                )
                .with_context(|| {
                    format!(
                        "Failed opening nested parent '{}' beneath pinned root for '{}'",
                        rel_parent.display(),
                        sig_file.display()
                    )
                })?;
                fs::File::from(fd)
            }
        }
    };
    let mut sig_name = pinned
        .rel_path
        .file_name()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Pinned profile path '{}' has no filename",
                pinned.rel_path.display()
            )
        })?
        .to_os_string();
    sig_name.push(".sig");
    let json = serde_json::to_string_pretty(detached)? + "\n";
    let target = crate::backends::SafeDirectFileTarget::from_open_parent_dir(
        parent_fd,
        sig_name,
        sig_file.to_path_buf(),
    );
    let previous_sig = target.read_existing().with_context(|| {
        format!(
            "Failed reading existing signature '{}' before signing",
            sig_file.display()
        )
    })?;
    target
        .atomic_write_default_mode_with_rollback(json.as_bytes(), previous_sig.as_ref())
        .with_context(|| format!("Failed writing signature file {}", sig_file.display()))?;
    Ok(sig_file.to_path_buf())
}

/// Validates and signs `loaded` and atomically writes the detached v2 signature directly through
/// an already-pinned `SafeDirectFileTarget` (such as `profile_target.sibling_target(...)`),
/// guaranteeing that profile and sidecar signature land in the exact same parent directory
/// generation (F-01) and rolling back the signature itself on post-rename `sync_all` failure
/// (F-03).
pub fn sign_loaded_file_into_target(
    loaded: &LoadedSignedFile,
    priv_key_path: &Path,
    sig_target: &crate::backends::SafeDirectFileTarget,
    sig_file: &Path,
) -> Result<PathBuf> {
    let previous_sig = sig_target.read_existing().with_context(|| {
        format!(
            "Failed reading existing signature '{}' before signing",
            sig_file.display()
        )
    })?;
    let (path, _) = sign_loaded_file_into_target_with_previous(
        loaded,
        priv_key_path,
        sig_target,
        sig_file,
        previous_sig.as_ref(),
    )?;
    Ok(path)
}

/// Like `sign_loaded_file_into_target`, using a caller-captured `previous_sig` snapshot so outer
/// profile+signature transactions can coordinate joint rollback and verify written leaf `(dev, ino)`
/// identity (F-03).
pub fn sign_loaded_file_into_target_with_previous(
    loaded: &LoadedSignedFile,
    priv_key_path: &Path,
    sig_target: &crate::backends::SafeDirectFileTarget,
    sig_file: &Path,
    previous_sig: Option<&crate::backends::PreviousFileSnapshot>,
) -> Result<(PathBuf, (u64, u64))> {
    sign_loaded_file_into_target_with_sync_hook(
        loaded,
        priv_key_path,
        sig_target,
        sig_file,
        previous_sig,
        |dir| dir.sync_all().map_err(anyhow::Error::from),
    )
}

pub(crate) fn sign_loaded_file_into_target_with_sync_hook<F>(
    loaded: &LoadedSignedFile,
    priv_key_path: &Path,
    sig_target: &crate::backends::SafeDirectFileTarget,
    sig_file: &Path,
    previous_sig: Option<&crate::backends::PreviousFileSnapshot>,
    sync_parent: F,
) -> Result<(PathBuf, (u64, u64))>
where
    F: FnOnce(&fs::File) -> Result<()>,
{
    sign_loaded_file_into_target_with_hooks(
        loaded,
        priv_key_path,
        sig_target,
        sig_file,
        previous_sig,
        sync_parent,
        |dir| dir.sync_all().map_err(anyhow::Error::from),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_loaded_file_into_target_with_hooks<F1, F2>(
    loaded: &LoadedSignedFile,
    priv_key_path: &Path,
    sig_target: &crate::backends::SafeDirectFileTarget,
    sig_file: &Path,
    previous_sig: Option<&crate::backends::PreviousFileSnapshot>,
    sync_parent: F1,
    rollback_sync_parent: F2,
) -> Result<(PathBuf, (u64, u64))>
where
    F1: FnOnce(&fs::File) -> Result<()>,
    F2: FnOnce(&fs::File) -> Result<()>,
{
    if sig_file.extension().and_then(|s| s.to_str()) != Some("sig") {
        bail!(
            "Refusing signature output '{}' without '.sig' extension",
            sig_file.display()
        );
    }
    validate_toml_bytes_for_context(&loaded.context, &loaded.bytes, &loaded.path)?;
    let sk = load_signing_key(priv_key_path)?;
    let detached = sign_payload_with_context(&loaded.context, &loaded.bytes, &sk)?;
    let json = serde_json::to_string_pretty(&detached)? + "\n";
    let written_id = sig_target
        .atomic_write_default_mode_with_hooks(
            json.as_bytes(),
            previous_sig,
            sync_parent,
            rollback_sync_parent,
        )
        .with_context(|| format!("Failed writing signature file {}", sig_file.display()))?;
    Ok((sig_file.to_path_buf(), written_id))
}

fn write_detached_signature_in_opened_sig_dir(
    sig_dir: &OpenedSignatureDir,
    sig_file: &Path,
    detached: &DetachedSignature,
) -> Result<PathBuf> {
    if sig_file.extension().and_then(|s| s.to_str()) != Some("sig") {
        bail!(
            "Refusing signature output '{}' without '.sig' extension",
            sig_file.display()
        );
    }
    let fd_meta = sig_dir
        .dir_fd
        .metadata()
        .context("Failed verifying pinned signatures_dir descriptor before signature write")?;
    if !fd_meta.is_dir() || fd_meta.dev() != sig_dir.dev || fd_meta.ino() != sig_dir.ino {
        bail!(
            "Pinned central signatures_dir '{}' descriptor identity (dev/ino) mismatch",
            sig_dir.logical_path.display()
        );
    }
    let sig_name = sig_file
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("Signature path '{}' has no filename", sig_file.display()))?
        .to_os_string();
    let parent_fd = sig_dir
        .dir_fd
        .try_clone()
        .context("Failed cloning pinned signatures_dir descriptor for signature write")?;
    let json = serde_json::to_string_pretty(detached)? + "\n";
    let target = crate::backends::SafeDirectFileTarget::from_open_parent_dir(
        parent_fd,
        sig_name,
        sig_file.to_path_buf(),
    );
    let previous_sig = target.read_existing().with_context(|| {
        format!(
            "Failed reading existing signature '{}' before signing",
            sig_file.display()
        )
    })?;
    target
        .atomic_write_default_mode_with_rollback(json.as_bytes(), previous_sig.as_ref())
        .with_context(|| format!("Failed writing signature file {}", sig_file.display()))?;
    Ok(sig_file.to_path_buf())
}

/// Legacy compatibility wrapper — passes `configured_central_sig_dir = None` and does NOT enforce
/// the mandatory central `OpenedSignatureDir` FD gate for non-local explicit central outputs.
/// Prefer `sign_loaded_file_with_central_sig_dir` for all production and security-sensitive callers.
pub fn sign_loaded_file_with_key(
    loaded: &LoadedSignedFile,
    priv_key_path: &Path,
    sig_file: &Path,
    dry_run_root: Option<&Path>,
    create_parents: bool,
) -> Result<PathBuf> {
    sign_loaded_file_with_central_sig_dir(
        loaded,
        priv_key_path,
        sig_file,
        None,
        None,
        dry_run_root,
        create_parents,
    )
}

/// Legacy compatibility wrapper — passes `configured_central_sig_dir = None` and does NOT enforce
/// the mandatory central `OpenedSignatureDir` FD gate when `opened_sig_dir = None`.
/// Prefer `sign_loaded_file_with_central_sig_dir` for all production and security-sensitive callers.
pub fn sign_loaded_file_with_opened_sig_dir(
    loaded: &LoadedSignedFile,
    priv_key_path: &Path,
    sig_file: &Path,
    opened_sig_dir: Option<&OpenedSignatureDir>,
    dry_run_root: Option<&Path>,
    create_parents: bool,
) -> Result<PathBuf> {
    sign_loaded_file_with_central_sig_dir(
        loaded,
        priv_key_path,
        sig_file,
        opened_sig_dir,
        None,
        dry_run_root,
        create_parents,
    )
}

/// Like `sign_loaded_file_with_opened_sig_dir`, additionally enforcing fail-closed mandatory
/// `OpenedSignatureDir` pinning whenever `configured_central_sig_dir` is supplied and `sig_file`
/// targets that central directory in live mode with `create_parents == false` (F-02 / R5-B), and
/// verifying that a root-pinned payload leaf's `(dev, ino)` and content have not changed since
/// read before writing the detached signature (F-01 / F-06).
///
/// Once the caller supplies `opened_sig_dir = Some(osd)`, this helper NEVER falls back to unpinned
/// pathname opening (`write_detached_signature_safe`): if `sig_file` no longer matches `osd` (e.g.
/// due to a post-open alias replacement), it fails closed immediately.
#[allow(clippy::too_many_arguments)]
pub fn sign_loaded_file_with_central_sig_dir(
    loaded: &LoadedSignedFile,
    priv_key_path: &Path,
    sig_file: &Path,
    opened_sig_dir: Option<&OpenedSignatureDir>,
    configured_central_sig_dir: Option<&Path>,
    dry_run_root: Option<&Path>,
    create_parents: bool,
) -> Result<PathBuf> {
    validate_toml_bytes_for_context(&loaded.context, &loaded.bytes, &loaded.path)?;
    verify_loaded_pinned_leaf_unchanged(loaded)?;
    let sk = load_signing_key(priv_key_path)?;
    let detached = sign_payload_with_context(&loaded.context, &loaded.bytes, &sk)?;
    if dry_run_root.is_none() {
        if let Some(central_dir) = configured_central_sig_dir {
            if targets_central_sig_dir_checked(sig_file, central_dir)?
                && !create_parents
                && opened_sig_dir.is_none()
            {
                bail!(
                    "Refusing unpinned live central signature write to '{}' (central dir '{}') without a validated OpenedSignatureDir",
                    sig_file.display(),
                    central_dir.display()
                );
            }
        }
        if same_normalized_path(sig_file, &sig_path_for(&loaded.path)) {
            if let Some(ref pinned) = loaded.pinned {
                return write_detached_signature_in_pinned_root(pinned, sig_file, &detached);
            }
        }
        if let Some(osd) = opened_sig_dir {
            if targets_central_sig_dir_checked(sig_file, &osd.logical_path)? {
                return write_detached_signature_in_opened_sig_dir(osd, sig_file, &detached);
            }
            bail!(
                "Refusing unpinned fallback: opened central signature directory '{}' no longer matches target '{}'",
                osd.logical_path.display(),
                sig_file.display()
            );
        }
    }
    write_detached_signature_safe(sig_file, &detached, dry_run_root, create_parents)
}

/// Reads an out-of-root `.toml` file once via pinned parent dirfd, validates it against explicit
/// `ctx`, and writes a v2 detached signature to `sig_file` (D2, D3, C1, C2).
///
/// When writing a live local sidecar (comparing normalized paths so relative/`.` aliases match),
/// retains the EXACT pinned parent directory FD captured during payload read so post-read parent
/// swaps cannot split payload and signature across different parent generations (F-01).
pub fn sign_file_with_context(
    toml_path: &Path,
    ctx: &SignatureContext,
    priv_key_path: &Path,
    sig_file: &Path,
    dry_run_root: Option<&Path>,
    create_parents: bool,
) -> Result<PathBuf> {
    sign_file_with_context_and_central_sig_dir(
        toml_path,
        ctx,
        priv_key_path,
        sig_file,
        None,
        None,
        dry_run_root,
        create_parents,
    )
}

/// Like `sign_file_with_context`, additionally accepting an up-front pinned `OpenedSignatureDir`
/// FD when an out-of-root `--sig-out` targets the central `signatures_dir` (F-02 / R5-B).
pub fn sign_file_with_context_and_opened_sig_dir(
    toml_path: &Path,
    ctx: &SignatureContext,
    priv_key_path: &Path,
    sig_file: &Path,
    opened_sig_dir: Option<&OpenedSignatureDir>,
    dry_run_root: Option<&Path>,
    create_parents: bool,
) -> Result<PathBuf> {
    sign_file_with_context_and_central_sig_dir(
        toml_path,
        ctx,
        priv_key_path,
        sig_file,
        opened_sig_dir,
        None,
        dry_run_root,
        create_parents,
    )
}

/// Like `sign_file_with_context_and_opened_sig_dir`, additionally enforcing mandatory validated
/// `OpenedSignatureDir` pinning when `configured_central_sig_dir` is supplied and verifying that
/// the out-of-root payload leaf `(dev, ino)` and bytes have not changed beneath `parent_fd`
/// before writing the signature (F-01 / F-02).
#[allow(clippy::too_many_arguments)]
pub fn sign_file_with_context_and_central_sig_dir(
    toml_path: &Path,
    ctx: &SignatureContext,
    priv_key_path: &Path,
    sig_file: &Path,
    opened_sig_dir: Option<&OpenedSignatureDir>,
    configured_central_sig_dir: Option<&Path>,
    dry_run_root: Option<&Path>,
    create_parents: bool,
) -> Result<PathBuf> {
    ctx.validate()?;
    let (parent_fd, file_name, bytes, leaf_dev, leaf_ino) =
        open_out_of_root_toml_single_read_with_parent(toml_path)?;
    #[cfg(test)]
    r5a_test_hooks::invoke_oor_post_read_hook(toml_path);
    verify_pinned_payload_leaf_unchanged(
        &parent_fd, &file_name, leaf_dev, leaf_ino, &bytes, toml_path,
    )?;
    let loaded = LoadedSignedFile::new(toml_path.to_path_buf(), bytes, ctx.clone());
    if dry_run_root.is_none() && same_normalized_path(sig_file, &sig_path_for(toml_path)) {
        if let Some(central_dir) = configured_central_sig_dir {
            if targets_central_sig_dir_checked(sig_file, central_dir)?
                && !create_parents
                && opened_sig_dir.is_none()
            {
                bail!(
                    "Refusing unpinned live central signature write to '{}' (central dir '{}') without a validated OpenedSignatureDir",
                    sig_file.display(),
                    central_dir.display()
                );
            }
        }
        let mut sig_name = file_name;
        sig_name.push(".sig");
        let sig_target = crate::backends::SafeDirectFileTarget::from_open_parent_dir(
            parent_fd,
            sig_name,
            sig_file.to_path_buf(),
        );
        return sign_loaded_file_into_target(&loaded, priv_key_path, &sig_target, sig_file);
    }
    sign_loaded_file_with_central_sig_dir(
        &loaded,
        priv_key_path,
        sig_file,
        opened_sig_dir,
        configured_central_sig_dir,
        dry_run_root,
        create_parents,
    )
}

fn derive_profile_only_context_for_compat(toml_path: &Path) -> Result<SignatureContext> {
    if toml_path.components().any(|c| {
        matches!(c, Component::Normal(s) if s == "overrides.d" || s.to_str().is_some_and(|n| n.ends_with(".d")))
    }) {
        bail!(
            "Refusing to sign/verify override path '{}' through Profile-only helper; pass an explicit SignatureContext",
            toml_path.display()
        );
    }
    let fname = toml_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("Invalid profile path '{}'", toml_path.display()))?;
    let Some(stem) = fname.strip_suffix(".toml") else {
        bail!(
            "Profile path '{}' must end with '.toml'",
            toml_path.display()
        );
    };
    SignatureContext::profile(stem)
}

/// Profile-only convenience helper (emits v2 `SignatureRole::Profile`; refuses override paths).
pub fn sign_profile_file(toml_path: &Path, priv_key_path: &Path) -> Result<PathBuf> {
    sign_profile_to_sig_path(toml_path, priv_key_path, &sig_path_for(toml_path))
}

/// Profile-only convenience helper (emits v2 `SignatureRole::Profile`; refuses override paths).
pub fn sign_profile_to_sig_path(
    toml_path: &Path,
    priv_key_path: &Path,
    sig_file: &Path,
) -> Result<PathBuf> {
    sign_profile_to_sig_path_with_root(toml_path, priv_key_path, sig_file, None)
}

/// Profile-only compatibility helper (emits v2 `SignatureRole::Profile`; refuses override paths).
///
/// Uses `create_parents = false` for sidecars next to `toml_path`, and `create_parents = true`
/// whenever `sig_file.parent() != toml_path.parent()` (broader compatibility rule for legacy/test
/// callers writing into a not-yet-created external signatures directory). In-tree production
/// CLI/D-Bus/wizard code never calls this helper; it uses `sign_loaded_file_with_central_sig_dir`
/// / `sign_file_with_context_and_central_sig_dir` / `sign_wizard_profile_verified_in_target` with
/// explicit `should_create_sig_parents_checked(&target_sig, &cfg.signatures_dir)` or `false`.
pub fn sign_profile_to_sig_path_with_root(
    toml_path: &Path,
    priv_key_path: &Path,
    sig_file: &Path,
    dry_run_root: Option<&Path>,
) -> Result<PathBuf> {
    let ctx = derive_profile_only_context_for_compat(toml_path)?;
    let create_parents = sig_file.parent() != toml_path.parent();
    sign_file_with_context(
        toml_path,
        &ctx,
        priv_key_path,
        sig_file,
        dry_run_root,
        create_parents,
    )
}

fn located_sig_name_for_canonical_parent(
    canon_parent: &Path,
    fname: &std::ffi::OsStr,
) -> std::ffi::OsString {
    let mut hasher = Sha256::new();
    hasher.update(std::os::unix::ffi::OsStrExt::as_bytes(
        canon_parent.as_os_str(),
    ));
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for b in digest.iter().take(8) {
        hex.push_str(&format!("{:02x}", b));
    }
    let mut name = std::ffi::OsString::from(format!("{}-", hex));
    name.push(fname);
    name.push(".sig");
    name
}

fn normalize_parent_dir_strict(toml_path: &Path) -> Result<PathBuf> {
    let raw_parent = toml_path.parent().unwrap_or_else(|| Path::new(""));
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    match fs::canonicalize(parent) {
        Ok(canon) => Ok(canon),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            normalize_nonexistent_root_path(parent)
        }
        Err(e) => Err(e).with_context(|| {
            format!(
                "Failed canonicalizing parent directory of '{}'",
                toml_path.display()
            )
        }),
    }
}

fn normalize_vendor_root_strict(vendor_root: &Path) -> Result<PathBuf> {
    match fs::canonicalize(vendor_root) {
        Ok(canon) => Ok(canon),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            normalize_nonexistent_root_path(vendor_root)
        }
        Err(e) => Err(e).with_context(|| {
            format!(
                "Failed canonicalizing vendor root '{}'",
                vendor_root.display()
            )
        }),
    }
}

/// Strict fallible variant of `located_sig_name`: propagates canonicalization errors (such as
/// `EACCES`, `ENOTDIR`, or `ELOOP`) fail-closed instead of returning `None` (R10-A).
pub fn located_sig_name_strict(toml_path: &Path) -> Result<std::ffi::OsString> {
    let fname = toml_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("Profile path '{}' has no filename", toml_path.display()))?;
    let canon = normalize_parent_dir_strict(toml_path)?;
    Ok(located_sig_name_for_canonical_parent(&canon, fname))
}

/// File name under which a detached signature for `toml_path` is stored in a signatures
/// directory: `<16 hex of sha256(canonical parent dir)>-<file name>.sig`.
///
/// Compatibility wrapper around `located_sig_name_strict` (prefer the fallible variant in
/// security-critical paths so canonicalization errors are never swallowed).
pub fn located_sig_name(toml_path: &Path) -> Option<std::ffi::OsString> {
    located_sig_name_strict(toml_path).ok()
}

fn normalize_path_with_canonical_parent_strict(toml_path: &Path) -> Result<PathBuf> {
    let real_parent = normalize_parent_dir_strict(toml_path)?;
    match toml_path.file_name() {
        Some(name) => Ok(real_parent.join(name)),
        None => Ok(toml_path.to_path_buf()),
    }
}

fn is_under_vendor_root_strict(toml_path: &Path, vendor_root: &Path) -> Result<bool> {
    let normalized = normalize_path_with_canonical_parent_strict(toml_path)?;
    let root = normalize_vendor_root_strict(vendor_root)?;
    Ok(normalized.starts_with(&root))
}

fn path_entry_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| {
            format!(
                "Failed inspecting detached signature candidate {}",
                path.display()
            )
        }),
    }
}

/// Strict fallible signature target resolver: returns `signatures_dir/<hash>-<file>.sig` for files
/// under `vendor_root` and `sig_path_for(toml_path)` otherwise, propagating canonicalization
/// errors fail-closed instead of silently falling back to a sidecar (R10-A).
pub fn detached_sig_target_strict(
    toml_path: &Path,
    vendor_root: &Path,
    signatures_dir: &Path,
) -> Result<PathBuf> {
    let canon_parent = normalize_parent_dir_strict(toml_path)?;
    let root = normalize_vendor_root_strict(vendor_root)?;
    let fname = toml_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("Profile path '{}' has no filename", toml_path.display()))?;
    let normalized = canon_parent.join(fname);
    if normalized.starts_with(&root) {
        return Ok(signatures_dir.join(located_sig_name_for_canonical_parent(&canon_parent, fname)));
    }
    Ok(sig_path_for(toml_path))
}

/// Computes the detached signature output path for an already-loaded `LoadedSignedFile`, deriving
/// both vendor classification (`pinned.root_origin`) and vendor hash strictly from the pinned
/// `OpenedProfileRoot` captured at open time so post-open root renames/symlinks (including
/// swapping `vendor_root -> etc_root`) cannot reclassify files or redirect signer output (C1, N2).
pub fn detached_sig_target_for_loaded(
    loaded: &LoadedSignedFile,
    vendor_root: &Path,
    signatures_dir: &Path,
) -> Result<PathBuf> {
    if let Some(ref pinned) = loaded.pinned {
        let rel_parent = pinned.rel_path.parent().unwrap_or_else(|| Path::new(""));
        let pinned_canon_parent = if rel_parent.as_os_str().is_empty() {
            pinned.root_canonical_path.clone()
        } else {
            pinned.root_canonical_path.join(rel_parent)
        };
        let fname = pinned.rel_path.file_name().ok_or_else(|| {
            anyhow::anyhow!(
                "Pinned profile path '{}' has no filename",
                loaded.path.display()
            )
        })?;
        // N2: captured root_origin is authoritative; never re-canonicalize live `vendor_root`.
        if pinned.root_origin == SignatureOrigin::Vendor {
            return Ok(signatures_dir.join(located_sig_name_for_canonical_parent(
                &pinned_canon_parent,
                fname,
            )));
        }
        return Ok(sig_path_for(&loaded.path));
    }
    detached_sig_target_strict(&loaded.path, vendor_root, signatures_dir)
}

/// Where a signature for `toml_path` must be written: inside `signatures_dir` (named by
/// location) for files located under `vendor_root`, next to the file for everything else.
/// Compatibility wrapper around `detached_sig_target_strict` (production callers use
/// `detached_sig_target_for_loaded` or `detached_sig_target_strict`).
pub fn detached_sig_target(toml_path: &Path, vendor_root: &Path, signatures_dir: &Path) -> PathBuf {
    detached_sig_target_strict(toml_path, vendor_root, signatures_dir)
        .unwrap_or_else(|_| sig_path_for(toml_path))
}

/// Resolves the detached `.sig` path for `toml_path`.
///
/// Precedence (SEC-06):
/// - Files under `vendor_root`: prefer `sig_dirs` (e.g. `/etc/secure-profiled/signatures/`)
///   over the bundled vendor `.toml.sig` so local re-signing of read-only vendor profiles works.
/// - Local files outside `vendor_root` (or when `vendor_root` is `None`): prefer the sidecar
///   `.toml.sig` next to the file so stale entries in `sig_dirs` cannot shadow a re-signed local
///   profile.
///
/// Uses `symlink_metadata()` rather than `Path::exists()` so symlink entries are never
/// silently skipped as missing, normalizes bare relative paths against CWD, and propagates
/// non-`NotFound` canonicalization/metadata errors (e.g. `EACCES`) fail-closed instead of
/// falling back to a lower-priority signature location.
pub fn resolve_detached_sig_file_with_vendor_root(
    toml_path: &Path,
    sig_dirs: &[PathBuf],
    vendor_root: Option<&Path>,
) -> Result<PathBuf> {
    let local = sig_path_for(toml_path);
    let canon_parent = normalize_parent_dir_strict(toml_path)?;
    let located_name = toml_path
        .file_name()
        .map(|fname| located_sig_name_for_canonical_parent(&canon_parent, fname));
    let find_in_sig_dirs = || -> Result<Option<PathBuf>> {
        let Some(ref name) = located_name else {
            return Ok(None);
        };
        for dir in sig_dirs {
            let candidate = dir.join(name);
            if path_entry_exists(&candidate)? {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    };

    let is_vendor = match vendor_root {
        Some(vr) => is_under_vendor_root_strict(toml_path, vr)?,
        None => false,
    };

    if is_vendor {
        if let Some(sig_dir_match) = find_in_sig_dirs()? {
            return Ok(sig_dir_match);
        }
        path_entry_exists(&local)?;
        return Ok(local);
    }

    if path_entry_exists(&local)? {
        return Ok(local);
    }
    if let Some(sig_dir_match) = find_in_sig_dirs()? {
        return Ok(sig_dir_match);
    }
    Ok(local)
}

pub fn resolve_detached_sig_file(toml_path: &Path, sig_dirs: &[PathBuf]) -> Result<PathBuf> {
    resolve_detached_sig_file_with_vendor_root(toml_path, sig_dirs, None)
}

/// Low-level detached signature verification against an explicit expected `SignatureContext` (D1-D6).
///
/// Never falls back to lower-priority signatures or v1 when a selected v2 signature is invalid.
pub fn verify_detached_signature_for_context(
    expected_ctx: &SignatureContext,
    toml_path: &Path,
    payload: &[u8],
    sig_file: &Path,
    trusted_keys: &[TrustedKey],
) -> Result<VerifiedSignature> {
    expected_ctx.validate()?;
    if payload.len() as u64 > MAX_SIGNED_PAYLOAD_BYTES {
        bail!(
            "Signed payload '{}' exceeds maximum allowed size ({} bytes)",
            toml_path.display(),
            MAX_SIGNED_PAYLOAD_BYTES
        );
    }
    if !path_entry_exists(sig_file)? {
        bail!("Missing detached signature file {}", sig_file.display());
    }
    let (file, sig_meta) = open_regular_nofollow(sig_file, "detached signature")?;
    if sig_meta.len() > MAX_SIG_BYTES {
        bail!(
            "Detached signature {} exceeds maximum allowed size ({} bytes)",
            sig_file.display(),
            MAX_SIG_BYTES
        );
    }
    let raw_sig = read_bounded_string(file, MAX_SIG_BYTES, sig_file, "Detached signature")?;
    verify_detached_signature_json_for_context(
        expected_ctx,
        toml_path,
        payload,
        sig_file,
        &raw_sig,
        trusted_keys,
    )
}

fn verify_detached_signature_json_for_context(
    expected_ctx: &SignatureContext,
    toml_path: &Path,
    payload: &[u8],
    sig_file: &Path,
    raw_sig: &str,
    trusted_keys: &[TrustedKey],
) -> Result<VerifiedSignature> {
    expected_ctx.validate()?;
    if payload.len() as u64 > MAX_SIGNED_PAYLOAD_BYTES {
        bail!(
            "Signed payload '{}' exceeds maximum allowed size ({} bytes)",
            toml_path.display(),
            MAX_SIGNED_PAYLOAD_BYTES
        );
    }
    let raw_val: serde_json::Value = serde_json::from_str(raw_sig)
        .with_context(|| format!("Malformed JSON in signature {}", sig_file.display()))?;
    let Some(raw_obj) = raw_val.as_object() else {
        bail!("Malformed JSON object in signature {}", sig_file.display());
    };
    let detached: DetachedSignature = serde_json::from_str(raw_sig)
        .with_context(|| format!("Malformed JSON in signature {}", sig_file.display()))?;

    if detached.algorithm != "ed25519" {
        bail!(
            "Unsupported signature algorithm '{}' in {}",
            detached.algorithm,
            sig_file.display()
        );
    }

    let mut hasher = Sha256::new();
    hasher.update(payload);
    let actual_sha = format!("{:x}", hasher.finalize());
    if actual_sha != detached.file_sha256 {
        bail!(
            "SHA-256 mismatch for {}: signature covers {}, file has {}",
            toml_path.display(),
            detached.file_sha256,
            actual_sha
        );
    }

    let sig_bytes = decode_hex(&detached.signature_hex)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        anyhow::anyhow!(
            "Invalid Ed25519 signature length in {} (expected 64 bytes / 128 hex chars)",
            sig_file.display()
        )
    })?;
    let sig = Signature::from_bytes(&sig_arr);

    match detached.version {
        2 => {
            let Some(sig_role) = detached.role else {
                bail!(
                    "v2 signature {} is missing required 'role' field",
                    sig_file.display()
                );
            };
            let Some(sig_target) = detached.target_profile.as_deref() else {
                bail!(
                    "v2 signature {} is missing required 'target_profile' field",
                    sig_file.display()
                );
            };
            let Some(sig_rel) = detached.relative_layer.as_deref() else {
                bail!(
                    "v2 signature {} is missing required 'relative_layer' field",
                    sig_file.display()
                );
            };
            match sig_role {
                SignatureRole::Profile
                    if detached.origin.is_some() || raw_obj.contains_key("origin") =>
                {
                    bail!(
                        "v2 profile signature {} must not include 'origin'",
                        sig_file.display()
                    );
                }
                SignatureRole::Override if detached.origin.is_none() => {
                    bail!(
                        "v2 override signature {} is missing required 'origin' field",
                        sig_file.display()
                    );
                }
                _ => {}
            }
            if sig_role != expected_ctx.role
                || sig_target != expected_ctx.target_profile
                || sig_rel != expected_ctx.relative_layer
                || detached.origin != expected_ctx.origin
            {
                bail!(
                    "v2 signature context mismatch in {}: signed for (role={}, origin={:?}, target_profile='{}', relative_layer='{}'), expected ({})",
                    sig_file.display(),
                    sig_role,
                    detached.origin,
                    sig_target,
                    sig_rel,
                    expected_ctx
                );
            }

            let pk_bytes = decode_hex(&detached.public_key_hex).with_context(|| {
                format!(
                    "Invalid public_key_hex in v2 signature {}",
                    sig_file.display()
                )
            })?;
            if pk_bytes.len() != 32 {
                bail!(
                    "Invalid Ed25519 public_key_hex length in v2 signature {} (expected 32 bytes / 64 hex chars)",
                    sig_file.display()
                );
            }

            let transcript = build_v2_transcript(expected_ctx, payload)?;
            for tk in trusted_keys {
                if tk.verifying_key.verify_strict(&transcript, &sig).is_ok() {
                    let expected_pk_hex = encode_hex(tk.verifying_key.as_bytes());
                    if !detached
                        .public_key_hex
                        .eq_ignore_ascii_case(&expected_pk_hex)
                    {
                        bail!(
                            "Signature metadata public_key_hex mismatch in {}",
                            sig_file.display()
                        );
                    }
                    if detached.key_id != tk.key_id {
                        bail!(
                            "Signature metadata key_id mismatch in {} (got '{}', expected '{}')",
                            sig_file.display(),
                            detached.key_id,
                            tk.key_id
                        );
                    }
                    return Ok(VerifiedSignature {
                        key_id: tk.key_id.clone(),
                        version: 2,
                    });
                }
            }

            bail!(
                "v2 signature in {} (key_id: {}) is not trusted by any key in trusted-keys.d",
                sig_file.display(),
                detached.key_id
            );
        }
        1 => {
            if detached.role.is_some()
                || detached.target_profile.is_some()
                || detached.relative_layer.is_some()
                || detached.origin.is_some()
                || ["role", "target_profile", "relative_layer", "origin"]
                    .iter()
                    .any(|key| raw_obj.contains_key(*key))
            {
                bail!(
                    "Malformed legacy v1 signature {} contains v2 context fields",
                    sig_file.display()
                );
            }
            if expected_ctx.role == SignatureRole::Override {
                bail!(
                    "Legacy v1 signature in {} is not permitted for override drop-in '{}' (profile '{}'); re-sign as v2 with: sudo secureprofilectl sign {}",
                    sig_file.display(),
                    expected_ctx.relative_layer,
                    expected_ctx.target_profile,
                    toml_path.display()
                );
            }
            // R1: prevent v2 -> v1 transcript replay (`payload = build_v2_transcript(ctx, P)`)
            // by rejecting the v2 domain separator / NUL bytes AND requiring valid UTF-8 TOML
            // matching `expected_ctx` (meta.name == target_profile) before accepting legacy v1.
            if payload.starts_with(SIG_V2_DOMAIN) || payload.contains(&0) {
                bail!(
                    "Refusing legacy v1 verification of v2 domain-separated transcript or NUL-containing payload '{}' (signature {})",
                    toml_path.display(),
                    sig_file.display()
                );
            }
            validate_toml_bytes_for_context(expected_ctx, payload, toml_path).with_context(
                || {
                    format!(
                        "Refusing legacy v1 signature {} for non-TOML or context-mismatched payload '{}'",
                        sig_file.display(),
                        toml_path.display()
                    )
                },
            )?;
            for tk in trusted_keys {
                if tk.verifying_key.verify_strict(payload, &sig).is_ok() {
                    let expected_pk_hex = encode_hex(tk.verifying_key.as_bytes());
                    if !detached.public_key_hex.is_empty()
                        && !detached
                            .public_key_hex
                            .eq_ignore_ascii_case(&expected_pk_hex)
                    {
                        bail!(
                            "Signature metadata public_key_hex mismatch in {}",
                            sig_file.display()
                        );
                    }
                    if detached.key_id != tk.key_id {
                        bail!(
                            "Signature metadata key_id mismatch in {} (got '{}', expected '{}')",
                            sig_file.display(),
                            detached.key_id,
                            tk.key_id
                        );
                    }
                    return Ok(VerifiedSignature {
                        key_id: tk.key_id.clone(),
                        version: 1,
                    });
                }
            }

            bail!(
                "Signature in {} (key_id: {}) is not trusted by any key in trusted-keys.d",
                sig_file.display(),
                detached.key_id
            );
        }
        other => {
            bail!(
                "Unsupported signature format version {} in {}",
                other,
                sig_file.display()
            );
        }
    }
}

fn read_sig_beneath_dir_fd(
    dir_fd: &fs::File,
    rel_sig: &Path,
    display_path: &Path,
) -> Result<Option<String>> {
    validate_relative_subpath(rel_sig)?;
    let fd = match rx::openat2(
        dir_fd,
        rel_sig,
        rx::OFlags::RDONLY | rx::OFlags::CLOEXEC | rx::OFlags::NOFOLLOW | rx::OFlags::NONBLOCK,
        rx::Mode::empty(),
        rx::ResolveFlags::BENEATH | rx::ResolveFlags::NO_SYMLINKS,
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP | Errno::XDEV) => {
            bail!(
                "Refusing symlinked detached signature {}",
                display_path.display()
            );
        }
        Err(Errno::NOSYS) => {
            bail!("openat2() is unavailable (ENOSYS); refusing weaker signature file open");
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "Failed opening detached signature {}",
                    display_path.display()
                )
            });
        }
    };
    let file = fs::File::from(fd);
    let meta = file.metadata().with_context(|| {
        format!(
            "Failed inspecting detached signature {}",
            display_path.display()
        )
    })?;
    if !meta.file_type().is_file() {
        bail!(
            "Refusing to load detached signature {} (not a regular file)",
            display_path.display()
        );
    }
    if meta.len() > MAX_SIG_BYTES {
        bail!(
            "Detached signature {} exceeds maximum allowed size ({} bytes)",
            display_path.display(),
            MAX_SIG_BYTES
        );
    }
    let raw_sig = read_bounded_string(file, MAX_SIG_BYTES, display_path, "Detached signature")?;
    Ok(Some(raw_sig))
}

fn read_sig_from_opened_sig_dirs(
    canon_parent: &Path,
    fname: &std::ffi::OsStr,
    opened_sig_dirs: &[OpenedSignatureDir],
) -> Result<Option<(PathBuf, String)>> {
    let located = located_sig_name_for_canonical_parent(canon_parent, fname);
    for sig_dir in opened_sig_dirs {
        let candidate = sig_dir.logical_path.join(&located);
        if let Some(raw_sig) =
            read_sig_beneath_dir_fd(&sig_dir.dir_fd, Path::new(&located), &candidate)?
        {
            return Ok(Some((candidate, raw_sig)));
        }
    }
    Ok(None)
}

fn verify_loaded_file_signature(
    loaded: &LoadedSignedFile,
    trusted_keys: &[TrustedKey],
    opened_sig_dirs: &[OpenedSignatureDir],
    sig_dirs: &[PathBuf],
    vendor_root: Option<&Path>,
) -> Result<VerifiedSignature> {
    #[cfg(test)]
    r5a_test_hooks::record_verifier_call();
    verify_loaded_pinned_leaf_unchanged(loaded)?;
    if let Some(ref pinned) = loaded.pinned {
        let rel_parent = pinned.rel_path.parent().unwrap_or_else(|| Path::new(""));
        let pinned_canon_parent = if rel_parent.as_os_str().is_empty() {
            pinned.root_canonical_path.clone()
        } else {
            pinned.root_canonical_path.join(rel_parent)
        };
        let fname = pinned.rel_path.file_name().ok_or_else(|| {
            anyhow::anyhow!(
                "Pinned profile path '{}' has no filename",
                loaded.path.display()
            )
        })?;
        let mut local_sig_name = fname.to_os_string();
        local_sig_name.push(".sig");
        let mut rel_sig_os = pinned.rel_path.as_os_str().to_os_string();
        rel_sig_os.push(".sig");
        let rel_sig = PathBuf::from(rel_sig_os);
        let local_sig_display = sig_path_for(&loaded.path);
        let read_local_sidecar = || -> Result<Option<String>> {
            match pinned.leaf_parent_fd {
                Some(ref leaf_fd) => {
                    read_sig_beneath_dir_fd(leaf_fd, Path::new(&local_sig_name), &local_sig_display)
                }
                None => read_sig_beneath_dir_fd(&pinned.root_dir_fd, &rel_sig, &local_sig_display),
            }
        };

        // N2: for a root-pinned file, captured `root_origin` is authoritative — never
        // re-canonicalize live `vendor_root` (a post-open `vendor -> etc` symlink swap must
        // not reclassify an `/etc` file to central-first vendor precedence).
        let is_vendor = vendor_root.is_some() && pinned.root_origin == SignatureOrigin::Vendor;

        if is_vendor {
            if let Some((sig_path, raw_sig)) =
                read_sig_from_opened_sig_dirs(&pinned_canon_parent, fname, opened_sig_dirs)?
            {
                return verify_detached_signature_json_for_context(
                    &loaded.context,
                    &loaded.path,
                    &loaded.bytes,
                    &sig_path,
                    &raw_sig,
                    trusted_keys,
                );
            }
            if let Some(raw_sig) = read_local_sidecar()? {
                return verify_detached_signature_json_for_context(
                    &loaded.context,
                    &loaded.path,
                    &loaded.bytes,
                    &local_sig_display,
                    &raw_sig,
                    trusted_keys,
                );
            }
            bail!(
                "Missing detached signature file {}",
                local_sig_display.display()
            );
        }

        if let Some(raw_sig) = read_local_sidecar()? {
            return verify_detached_signature_json_for_context(
                &loaded.context,
                &loaded.path,
                &loaded.bytes,
                &local_sig_display,
                &raw_sig,
                trusted_keys,
            );
        }
        if let Some((sig_path, raw_sig)) =
            read_sig_from_opened_sig_dirs(&pinned_canon_parent, fname, opened_sig_dirs)?
        {
            return verify_detached_signature_json_for_context(
                &loaded.context,
                &loaded.path,
                &loaded.bytes,
                &sig_path,
                &raw_sig,
                trusted_keys,
            );
        }
        bail!(
            "Missing detached signature file {}",
            local_sig_display.display()
        );
    }

    verify_payload_signature_for_context(
        &loaded.context,
        &loaded.path,
        &loaded.bytes,
        trusted_keys,
        sig_dirs,
        vendor_root,
    )
}

pub fn verify_payload_signature_for_context(
    expected_ctx: &SignatureContext,
    toml_path: &Path,
    payload: &[u8],
    trusted_keys: &[TrustedKey],
    sig_dirs: &[PathBuf],
    vendor_root: Option<&Path>,
) -> Result<VerifiedSignature> {
    let sig_file = resolve_detached_sig_file_with_vendor_root(toml_path, sig_dirs, vendor_root)?;
    verify_detached_signature_for_context(expected_ctx, toml_path, payload, &sig_file, trusted_keys)
}

/// Enforces the signature policy over single-read `LoadedSignedFile` entries with explicit
/// `SignatureContext` (D1-D6, V2-2).
pub fn enforce_policy_on_loaded_contexts(
    profile_name: &str,
    files: &[LoadedSignedFile],
    policy: SignaturePolicy,
    trusted_key_dirs: &[PathBuf],
    sig_dirs: &[PathBuf],
    vendor_root: Option<&Path>,
) -> Result<VerificationReport> {
    if policy == SignaturePolicy::Off {
        return enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
            profile_name,
            files,
            policy,
            trusted_key_dirs,
            &[],
            &[],
            sig_dirs,
            vendor_root,
        );
    }
    let (opened_sig_dirs, sig_dir_warnings) =
        open_and_validate_sig_dirs_for_policy(sig_dirs, policy)?;
    enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
        profile_name,
        files,
        policy,
        trusted_key_dirs,
        &opened_sig_dirs,
        &sig_dir_warnings,
        sig_dirs,
        vendor_root,
    )
}

/// Enforces the signature policy using already-pinned `OpenedSignatureDir` descriptors captured
/// before payload reads AND explicitly preserves `Warn`-mode `sig_dir` open warnings so
/// `report.verified` stays `false` whenever any central signature directory failed to open (C1,
/// R5-B, N4).
#[allow(clippy::too_many_arguments)]
pub fn enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
    profile_name: &str,
    files: &[LoadedSignedFile],
    policy: SignaturePolicy,
    trusted_key_dirs: &[PathBuf],
    opened_sig_dirs: &[OpenedSignatureDir],
    sig_dir_warnings: &[String],
    sig_dirs: &[PathBuf],
    vendor_root: Option<&Path>,
) -> Result<VerificationReport> {
    let mut report = VerificationReport {
        profile: profile_name.to_string(),
        verified: false,
        checked_files: files.iter().map(|f| f.path.display().to_string()).collect(),
        key_ids: Vec::new(),
        warnings: sig_dir_warnings.to_vec(),
        legacy_v1_files: Vec::new(),
    };

    if policy == SignaturePolicy::Off {
        return Ok(report);
    }

    let trusted_keys = load_trusted_keys(trusted_key_dirs)?;
    if trusted_keys.is_empty() && policy == SignaturePolicy::Enforce {
        bail!(
            "Signature policy is 'enforce', but no trusted *.pub keys were found in {:?}",
            trusted_key_dirs
        );
    }

    let mut all_ok = sig_dir_warnings.is_empty();
    for loaded in files {
        match verify_loaded_file_signature(
            loaded,
            &trusted_keys,
            opened_sig_dirs,
            sig_dirs,
            vendor_root,
        ) {
            Ok(verified) => {
                if !report.key_ids.contains(&verified.key_id) {
                    report.key_ids.push(verified.key_id);
                }
                if verified.version == 1 {
                    let path_str = loaded.path.display().to_string();
                    if !report.legacy_v1_files.contains(&path_str) {
                        report.legacy_v1_files.push(path_str.clone());
                    }
                    let msg = format!(
                        "Deprecated v1 signature on '{}' (profile '{}'); re-sign to upgrade to v2",
                        path_str, loaded.context.target_profile
                    );
                    warn!("{}", msg);
                    report.warnings.push(msg);
                }
            }
            Err(e) => {
                all_ok = false;
                if policy == SignaturePolicy::Enforce {
                    return Err(e).with_context(|| {
                        format!(
                            "Signature verification failed for profile '{}' under enforce policy",
                            profile_name
                        )
                    });
                }
                let msg = format!("Profile '{}': {}", profile_name, e);
                warn!("{}", msg);
                report.warnings.push(msg);
            }
        }
    }

    report.verified = all_ok && !files.is_empty();
    Ok(report)
}

/// Verifies that the live pathname's parent directory still resolves (without following symlinks)
/// to the exact same `(dev, ino)` directory as the pinned `parent_fd` (F-01 / F-06: detects a
/// `P -> P-old` + replacement `Q` parent swap that an old-FD-only leaf check would miss).
fn verify_live_parent_matches_pinned_fd(path: &Path, parent_fd: &fs::File) -> Result<()> {
    let raw_parent = path.parent().unwrap_or_else(|| Path::new(""));
    let parent_path = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    let pinned_meta = parent_fd.metadata().with_context(|| {
        format!(
            "Failed stating pinned parent directory for '{}'",
            path.display()
        )
    })?;
    let live_meta = fs::symlink_metadata(parent_path).with_context(|| {
        format!(
            "Parent directory '{}' for '{}' moved or vanished during verification",
            parent_path.display(),
            path.display()
        )
    })?;
    if !live_meta.is_dir()
        || live_meta.file_type().is_symlink()
        || live_meta.dev() != pinned_meta.dev()
        || live_meta.ino() != pinned_meta.ino()
    {
        bail!(
            "Parent directory '{}' for '{}' changed identity (dev/ino) during verification",
            parent_path.display(),
            path.display()
        );
    }
    Ok(())
}

/// Profile-only compatibility wrapper (refuses override paths; prefer `verify_payload_signature_for_context`).
///
/// Captures the pinned parent FD and `(dev, ino)` on read, runs verification, and checks both
/// live parent directory identity (`P -> P-old` / `Q` swap detection) and leaf `(dev, ino)` +
/// exact byte continuity before returning success (F-01 / F-06).
///
/// Note: POSIX does not provide an atomic cross-syscall verify+recheck; this closes non-atomic
/// stale-generation mismatches with a best-effort post-verify check.
pub fn verify_file_signature(toml_path: &Path, trusted_keys: &[TrustedKey]) -> Result<String> {
    let (parent_fd, file_name, payload, leaf_dev, leaf_ino) =
        open_out_of_root_toml_single_read_with_parent(toml_path)?;
    #[cfg(test)]
    r5a_test_hooks::invoke_compat_verify_hook(toml_path);
    let key_id = verify_payload_signature(toml_path, &payload, trusted_keys)?;
    verify_live_parent_matches_pinned_fd(toml_path, &parent_fd)?;
    verify_pinned_payload_leaf_unchanged(
        &parent_fd, &file_name, leaf_dev, leaf_ino, &payload, toml_path,
    )?;
    Ok(key_id)
}

/// Profile-only compatibility wrapper (refuses override paths; prefer `verify_payload_signature_for_context`).
pub fn verify_payload_signature(
    toml_path: &Path,
    payload: &[u8],
    trusted_keys: &[TrustedKey],
) -> Result<String> {
    verify_payload_signature_with_dirs(toml_path, payload, trusted_keys, &[])
}

/// Profile-only compatibility wrapper (refuses override paths; prefer `verify_payload_signature_for_context`).
pub fn verify_payload_signature_with_dirs(
    toml_path: &Path,
    payload: &[u8],
    trusted_keys: &[TrustedKey],
    sig_dirs: &[PathBuf],
) -> Result<String> {
    verify_payload_signature_with_dirs_and_vendor_root(
        toml_path,
        payload,
        trusted_keys,
        sig_dirs,
        None,
    )
}

/// Profile-only compatibility wrapper (refuses override paths; prefer `verify_payload_signature_for_context`).
pub fn verify_payload_signature_with_dirs_and_vendor_root(
    toml_path: &Path,
    payload: &[u8],
    trusted_keys: &[TrustedKey],
    sig_dirs: &[PathBuf],
    vendor_root: Option<&Path>,
) -> Result<String> {
    let ctx = derive_profile_only_context_for_compat(toml_path)?;
    verify_payload_signature_for_context(
        &ctx,
        toml_path,
        payload,
        trusted_keys,
        sig_dirs,
        vendor_root,
    )
    .map(|v| v.key_id)
}

/// Profile-only compatibility wrapper; prefer `enforce_policy_on_loaded_contexts`.
///
/// Captures the pinned parent FD and `(dev, ino)` on read for every file and verifies both live
/// parent directory identity and leaf `(dev, ino)` + exact byte continuity before returning
/// (F-01 / F-06).
pub fn enforce_policy_on_files(
    profile_name: &str,
    files: &[PathBuf],
    policy: SignaturePolicy,
    trusted_key_dirs: &[PathBuf],
) -> Result<VerificationReport> {
    if policy == SignaturePolicy::Off {
        return enforce_policy_on_loaded(profile_name, &[], policy, trusted_key_dirs);
    }
    let mut pinned_reads = Vec::with_capacity(files.len());
    let mut loaded = Vec::with_capacity(files.len());
    for p in files {
        let (parent_fd, file_name, bytes, leaf_dev, leaf_ino) =
            open_out_of_root_toml_single_read_with_parent(p)
                .with_context(|| format!("Failed reading {}", p.display()))?;
        #[cfg(test)]
        r5a_test_hooks::invoke_compat_verify_hook(p);
        loaded.push((p.clone(), bytes.clone()));
        pinned_reads.push((p.clone(), parent_fd, file_name, leaf_dev, leaf_ino, bytes));
    }
    let report = enforce_policy_on_loaded(profile_name, &loaded, policy, trusted_key_dirs)?;
    for (p, parent_fd, file_name, leaf_dev, leaf_ino, bytes) in &pinned_reads {
        verify_live_parent_matches_pinned_fd(p, parent_fd)?;
        verify_pinned_payload_leaf_unchanged(parent_fd, file_name, *leaf_dev, *leaf_ino, bytes, p)?;
    }
    Ok(report)
}

/// Legacy compatibility wrapper — constructs unpinned `LoadedSignedFile::new` (`pinned = None`)
/// and does NOT provide live-path or leaf `(dev, ino)` continuity against concurrent replacement.
/// Do NOT rely on this wrapper when concurrent file/directory replacement is in threat scope;
/// prefer `enforce_policy_on_loaded_contexts` with root-pinned `LoadedSignedFile` values.
pub fn enforce_policy_on_loaded(
    profile_name: &str,
    files: &[(PathBuf, Vec<u8>)],
    policy: SignaturePolicy,
    trusted_key_dirs: &[PathBuf],
) -> Result<VerificationReport> {
    enforce_policy_on_loaded_with_sig_dirs(profile_name, files, policy, trusted_key_dirs, &[])
}

/// Legacy compatibility wrapper — constructs unpinned `LoadedSignedFile::new` (`pinned = None`)
/// and does NOT provide live-path or leaf `(dev, ino)` continuity against concurrent replacement.
/// Prefer `enforce_policy_on_loaded_contexts` with root-pinned `LoadedSignedFile` values.
pub fn enforce_policy_on_loaded_with_sig_dirs(
    profile_name: &str,
    files: &[(PathBuf, Vec<u8>)],
    policy: SignaturePolicy,
    trusted_key_dirs: &[PathBuf],
    sig_dirs: &[PathBuf],
) -> Result<VerificationReport> {
    enforce_policy_on_loaded_with_sig_dirs_and_vendor_root(
        profile_name,
        files,
        policy,
        trusted_key_dirs,
        sig_dirs,
        None,
    )
}

/// Legacy compatibility wrapper — constructs unpinned `LoadedSignedFile::new` (`pinned = None`)
/// and does NOT provide live-path or leaf `(dev, ino)` continuity against concurrent replacement.
/// Prefer `enforce_policy_on_loaded_contexts` with root-pinned `LoadedSignedFile` values.
pub fn enforce_policy_on_loaded_with_sig_dirs_and_vendor_root(
    profile_name: &str,
    files: &[(PathBuf, Vec<u8>)],
    policy: SignaturePolicy,
    trusted_key_dirs: &[PathBuf],
    sig_dirs: &[PathBuf],
    vendor_root: Option<&Path>,
) -> Result<VerificationReport> {
    let loaded = files
        .iter()
        .map(|(path, bytes)| {
            let context = derive_profile_only_context_for_compat(path)?;
            Ok(LoadedSignedFile::new(path.clone(), bytes.clone(), context))
        })
        .collect::<Result<Vec<_>>>()?;
    enforce_policy_on_loaded_contexts(
        profile_name,
        &loaded,
        policy,
        trusted_key_dirs,
        sig_dirs,
        vendor_root,
    )
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        bail!("Hex string has odd length");
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().chunks(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("Invalid hex character '{}'", b as char),
    }
}

/// Resolves `path` (following `..` and symlinks) and verifies that the real location is a
/// regular `*.toml` file inside one of `roots` (also resolved). A purely lexical
/// `Path::starts_with` check is NOT sufficient: `/root-dir/../../x.toml` has `/root-dir` as a
/// prefix component-wise.
pub fn canonical_toml_within(
    path: &std::path::Path,
    roots: &[&std::path::Path],
) -> Result<std::path::PathBuf> {
    let real = fs::canonicalize(path)
        .with_context(|| format!("Cannot resolve profile path {}", path.display()))?;
    if !real.is_file() || real.extension().and_then(|e| e.to_str()) != Some("toml") {
        anyhow::bail!("{} is not a regular .toml file", real.display());
    }
    let inside = roots
        .iter()
        .filter_map(|r| fs::canonicalize(r).ok())
        .any(|r| real.starts_with(&r));
    if !inside {
        anyhow::bail!("Profile path over D-Bus must reside inside managed profile directories");
    }
    Ok(real)
}

#[cfg(test)]
mod keygen_tests {
    use super::*;
    use tempfile::TempDir;

    fn private_temp() -> TempDir {
        let temp = TempDir::new().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        temp
    }

    fn create_read_only(root: Option<&Path>, path: &Path, mode: u32) -> Result<fs::File> {
        let file = crate::dry_run::create_new_with_root(root, path, mode)?;
        drop(file);
        Ok(fs::File::open(path)?)
    }

    #[test]
    fn private_write_failure_removes_incomplete_private_key() {
        for dry_run in [false, true] {
            let temp = private_temp();
            let root = if dry_run { Some(temp.path()) } else { None };
            let priv_out = temp.path().join("private.key");
            let pub_out = temp.path().join("public.pub");

            let result =
                generate_keypair_with_root_using(&priv_out, &pub_out, root, &create_read_only);

            assert!(result.is_err());
            assert!(!priv_out.exists());
            assert!(!pub_out.exists());
        }
    }

    #[test]
    fn public_write_failure_removes_both_incomplete_keys() {
        for dry_run in [false, true] {
            let temp = private_temp();
            let root = if dry_run { Some(temp.path()) } else { None };
            let priv_out = temp.path().join("private.key");
            let pub_out = temp.path().join("public.pub");

            let result =
                generate_keypair_with_root_using(&priv_out, &pub_out, root, &|root, path, mode| {
                    if path == pub_out.as_path() {
                        create_read_only(root, path, mode)
                    } else {
                        crate::dry_run::create_new_with_root(root, path, mode)
                    }
                });

            assert!(result.is_err());
            assert!(!priv_out.exists());
            assert!(!pub_out.exists());
        }
    }

    #[test]
    fn public_create_race_preserves_the_other_public_key() {
        for dry_run in [false, true] {
            let temp = private_temp();
            let root = if dry_run { Some(temp.path()) } else { None };
            let priv_out = temp.path().join("private.key");
            let pub_out = temp.path().join("public.pub");

            let result =
                generate_keypair_with_root_using(&priv_out, &pub_out, root, &|root, path, mode| {
                    if path == pub_out.as_path() {
                        fs::write(path, b"other public key").unwrap();
                        bail!("simulated public key creation race");
                    }
                    crate::dry_run::create_new_with_root(root, path, mode)
                });

            assert!(result.is_err());
            assert!(!priv_out.exists());
            assert_eq!(fs::read(&pub_out).unwrap(), b"other public key");
        }
    }
}

#[cfg(test)]
mod descriptor_tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tempfile::TempDir;

    #[test]
    fn trusted_owner_uid_accepts_root_or_process_user_only() {
        assert!(trusted_owner_uid(0, 1000));
        assert!(trusted_owner_uid(1000, 1000));
        assert!(!trusted_owner_uid(1001, 1000));
    }

    #[test]
    fn open_regular_nofollow_rejects_symlink_and_directory() {
        let temp = TempDir::new().unwrap();
        let target = temp.path().join("key");
        fs::write(&target, b"key").unwrap();
        let (file, _) = open_regular_nofollow(&target, "test key").unwrap();
        assert!(rustix::io::fcntl_getfd(&file)
            .unwrap()
            .contains(rustix::io::FdFlags::CLOEXEC));
        let link = temp.path().join("link");
        symlink(&target, &link).unwrap();

        assert!(open_regular_nofollow(&link, "test key").is_err());
        assert!(open_regular_nofollow(temp.path(), "test key").is_err());
    }

    #[test]
    fn signing_key_reads_metadata_and_content_from_open_descriptor() {
        let temp = TempDir::new().unwrap();
        let key = temp.path().join("private.key");
        let public = temp.path().join("public.pub");
        let fingerprint = generate_keypair(&key, &public).unwrap();
        let (file, meta) = open_regular_nofollow(&key, "signing key").unwrap();
        let moved = temp.path().join("moved.key");

        fs::rename(&key, &moved).unwrap();
        fs::write(&key, b"attacker controlled").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o666)).unwrap();

        let loaded = load_signing_key_from_descriptor(&key, file, meta).unwrap();
        assert_eq!(key_fingerprint(&loaded.verifying_key()), fingerprint);
    }

    #[test]
    fn detached_signature_rejects_symlink() {
        let temp = TempDir::new().unwrap();
        let key = temp.path().join("private.key");
        let public = temp.path().join("public.pub");
        generate_keypair(&key, &public).unwrap();
        let profile = temp.path().join("profile.toml");
        let payload = b"[meta]\nname = \"profile\"\n";
        fs::write(&profile, payload).unwrap();
        let signature = sign_profile_file(&profile, &key).unwrap();
        let trusted = load_trusted_keys(&[temp.path().to_path_buf()]).unwrap();
        assert!(verify_payload_signature(&profile, payload, &trusted).is_ok());

        let moved = temp.path().join("moved.sig");
        fs::rename(&signature, &moved).unwrap();
        symlink(&moved, &signature).unwrap();

        assert!(verify_payload_signature(&profile, payload, &trusted).is_err());
    }

    #[test]
    fn r5a_root_rename_between_openat_and_readlink_fails_closed() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        // Case 1: rename R -> R1 right between openat(R) and read_link(/proc/self/fd/N)
        let vendor_r = root.join("vendor-r");
        let vendor_r1 = root.join("vendor-r1");
        fs::create_dir_all(&vendor_r).unwrap();
        fs::write(vendor_r.join("p.toml"), "[meta]\nname = \"p\"\n").unwrap();

        let err = open_and_validate_profile_roots_with_hook(
            &[ProfileSearchRoot::vendor(&vendor_r)],
            |path, _fd| {
                if path == vendor_r {
                    fs::rename(&vendor_r, &vendor_r1).unwrap();
                }
            },
        )
        .expect_err("R5-A: rename between openat and read_link must fail closed");
        assert!(
            format!("{err:#}").contains("moved or changed canonical path during open"),
            "unexpected error: {err:#}"
        );

        // Case 2: rename R -> R1 AND symlink R -> R1 in the same window
        let vendor_s = root.join("vendor-s");
        let vendor_s1 = root.join("vendor-s1");
        fs::create_dir_all(&vendor_s).unwrap();
        let err_sym = open_and_validate_profile_roots_with_hook(
            &[ProfileSearchRoot::vendor(&vendor_s)],
            |path, _fd| {
                if path == vendor_s {
                    fs::rename(&vendor_s, &vendor_s1).unwrap();
                    symlink(&vendor_s1, &vendor_s).unwrap();
                }
            },
        )
        .expect_err("R5-A: rename+symlink between openat and read_link must fail closed");
        assert!(
            format!("{err_sym:#}").contains("moved or changed canonical path during open"),
            "unexpected error: {err_sym:#}"
        );

        // Case 3: rename R -> R1 AND recreate new directory R in the same window
        let vendor_d = root.join("vendor-d");
        let vendor_d1 = root.join("vendor-d1");
        fs::create_dir_all(&vendor_d).unwrap();
        let err_recreate = open_and_validate_profile_roots_with_hook(
            &[ProfileSearchRoot::vendor(&vendor_d)],
            |path, _fd| {
                if path == vendor_d {
                    fs::rename(&vendor_d, &vendor_d1).unwrap();
                    fs::create_dir_all(&vendor_d).unwrap();
                }
            },
        )
        .expect_err("R5-A: rename+recreate between openat and read_link must fail closed");
        assert!(
            format!("{err_recreate:#}").contains("moved or changed canonical path during open"),
            "unexpected error: {err_recreate:#}"
        );

        // Case 4: Full loader/verifier scenario with valid trusted local sidecar + invalid
        // higher-priority central v2 signature at H(R). Renaming R -> R1 in the openat->read_link
        // window must abort before any payload read or verifier fallback to the local sidecar.
        let keys_dir = root.join("r5a-keys");
        let sigs_dir = root.join("r5a-sigs");
        let vendor_v = root.join("r5a-vendor");
        let vendor_v1 = root.join("r5a-vendor-moved");
        fs::create_dir_all(&keys_dir).unwrap();
        fs::create_dir_all(&sigs_dir).unwrap();
        fs::create_dir_all(&vendor_v).unwrap();
        let priv_key = root.join("r5a-good.key");
        let pub_key = keys_dir.join("r5a-good.pub");
        generate_keypair(&priv_key, &pub_key).unwrap();
        let rogue_priv = root.join("r5a-rogue.key");
        let rogue_pub = root.join("r5a-rogue.pub");
        generate_keypair(&rogue_priv, &rogue_pub).unwrap();
        let v_toml = vendor_v.join("p.toml");
        let payload = b"[meta]\nname = \"p\"\n";
        fs::write(&v_toml, payload).unwrap();
        sign_profile_file(&v_toml, &priv_key).unwrap();
        let h_r_sig = detached_sig_target_strict(&v_toml, &vendor_v, &sigs_dir).unwrap();
        let rogue_sk = load_signing_key(&rogue_priv).unwrap();
        let bad_central =
            sign_payload_with_context(&SignatureContext::profile("p").unwrap(), payload, &rogue_sk)
                .unwrap();
        fs::write(
            &h_r_sig,
            serde_json::to_string_pretty(&bad_central).unwrap(),
        )
        .unwrap();

        let opened_sig_dirs = open_and_validate_sig_dirs(std::slice::from_ref(&sigs_dir)).unwrap();
        let payload_read_ran = std::sync::atomic::AtomicBool::new(false);
        let verifier_ran = std::sync::atomic::AtomicBool::new(false);
        let pipeline_err = open_and_validate_profile_roots_with_hook(
            &[ProfileSearchRoot::vendor(&vendor_v)],
            |path, _fd| {
                if path == vendor_v {
                    fs::rename(&vendor_v, &vendor_v1).unwrap();
                }
            },
        )
        .and_then(|roots| {
            payload_read_ran.store(true, std::sync::atomic::Ordering::SeqCst);
            let loaded = open_managed_toml_from_opened_roots(&v_toml, &roots)?;
            verifier_ran.store(true, std::sync::atomic::Ordering::SeqCst);
            enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
                "p",
                std::slice::from_ref(&loaded),
                SignaturePolicy::Enforce,
                std::slice::from_ref(&keys_dir),
                &opened_sig_dirs,
                &[],
                std::slice::from_ref(&sigs_dir),
                Some(&vendor_v),
            )
        })
        .expect_err("R5-A: loader/verifier pipeline must fail closed on openat->read_link rename");
        assert!(
            format!("{pipeline_err:#}").contains("moved or changed canonical path during open"),
            "F-05: must fail specifically on early root identity check, got: {pipeline_err:#}"
        );
        assert!(
            !payload_read_ran.load(std::sync::atomic::Ordering::SeqCst),
            "F-05: payload read must never run after root identity mismatch"
        );
        assert!(
            !verifier_ran.load(std::sync::atomic::Ordering::SeqCst),
            "F-05: verifier fallback must never run after root identity mismatch"
        );

        // Case 4b (F-05 production-path ProfileLoader proof):
        // Drive the REAL `ProfileLoader::load_resolved("p")` AND
        // `ProfileLoader::verify_profile_signatures("p")` with thread-local hooks/counters
        // instrumented directly inside `open_and_validate_profile_roots`,
        // `open_and_read_beneath_opened_root_pinned`, and `verify_loaded_file_signature`.
        // 1) With valid local sidecar + invalid central sig at H(R):
        let etc_empty = root.join("r5a-prod-etc");
        let vendor_prod = root.join("r5a-prod-vendor");
        let vendor_prod_moved = root.join("r5a-prod-vendor-moved");
        fs::create_dir_all(&etc_empty).unwrap();
        fs::create_dir_all(&vendor_prod).unwrap();
        let prod_toml = vendor_prod.join("p.toml");
        fs::write(&prod_toml, payload).unwrap();
        sign_profile_file(&prod_toml, &priv_key).unwrap();
        let prod_bad_central_sig =
            detached_sig_target_strict(&prod_toml, &vendor_prod, &sigs_dir).unwrap();
        fs::write(
            &prod_bad_central_sig,
            serde_json::to_string_pretty(&bad_central).unwrap(),
        )
        .unwrap();

        let loader_bad_central = crate::profile::ProfileLoader::with_roots_and_signing(
            vec![
                ProfileSearchRoot::etc(&etc_empty),
                ProfileSearchRoot::vendor(&vendor_prod),
            ],
            vec![keys_dir.clone()],
            vec![sigs_dir.clone()],
            SignaturePolicy::Enforce,
        );
        {
            let _guard =
                r5a_test_hooks::install_rename_hook(vendor_prod.clone(), vendor_prod_moved.clone());
            let load_err = loader_bad_central
                .load_resolved("p")
                .expect_err("F-05: ProfileLoader::load_resolved must fail closed on root rename");
            assert!(
                format!("{load_err:#}").contains("moved or changed canonical path during open"),
                "F-05: load_resolved failed with unexpected error: {load_err:#}"
            );
            assert_eq!(
                r5a_test_hooks::payload_read_count(),
                0,
                "F-05: real payload read must not execute after root identity mismatch"
            );
            assert_eq!(
                r5a_test_hooks::verifier_call_count(),
                0,
                "F-05: real verifier must not execute after root identity mismatch"
            );
        }
        // Move directory back and test `verify_profile_signatures("p")` too.
        fs::rename(&vendor_prod_moved, &vendor_prod).unwrap();
        {
            let _guard =
                r5a_test_hooks::install_rename_hook(vendor_prod.clone(), vendor_prod_moved.clone());
            let verify_err = loader_bad_central
                .verify_profile_signatures("p")
                .expect_err(
                "F-05: ProfileLoader::verify_profile_signatures must fail closed on root rename",
            );
            assert!(
                format!("{verify_err:#}").contains("moved or changed canonical path during open"),
                "F-05: verify_profile_signatures failed with unexpected error: {verify_err:#}"
            );
            assert_eq!(r5a_test_hooks::payload_read_count(), 0);
            assert_eq!(r5a_test_hooks::verifier_call_count(), 0);
        }

        // 2) Control run WITH THE EXACT SAME central `signature_dirs: vec![sigs_dir]` config
        //    (removing only the bad central sig file, so without the rename abort the exact same
        //    ProfileLoader succeeds with trusted local sidecar!).
        fs::rename(&vendor_prod_moved, &vendor_prod).unwrap();
        fs::remove_file(&prod_bad_central_sig).unwrap();
        {
            let _guard =
                r5a_test_hooks::install_rename_hook(vendor_prod.clone(), vendor_prod_moved.clone());
            let ctrl_load_err = loader_bad_central.load_resolved("p").expect_err(
                "F-05 control: load_resolved must still fail on root identity mismatch",
            );
            assert!(
                format!("{ctrl_load_err:#}")
                    .contains("moved or changed canonical path during open"),
                "F-05 control: unexpected load_resolved error: {ctrl_load_err:#}"
            );
            assert_eq!(r5a_test_hooks::payload_read_count(), 0);
            assert_eq!(r5a_test_hooks::verifier_call_count(), 0);
        }
        fs::rename(&vendor_prod_moved, &vendor_prod).unwrap();
        {
            let _guard =
                r5a_test_hooks::install_rename_hook(vendor_prod.clone(), vendor_prod_moved.clone());
            let ctrl_verify_err = loader_bad_central
                .verify_profile_signatures("p")
                .expect_err(
                "F-05 control: verify_profile_signatures must still fail on root identity mismatch",
            );
            assert!(
                format!("{ctrl_verify_err:#}")
                    .contains("moved or changed canonical path during open"),
                "F-05 control: unexpected verify_profile_signatures error: {ctrl_verify_err:#}"
            );
            assert_eq!(r5a_test_hooks::payload_read_count(), 0);
            assert_eq!(r5a_test_hooks::verifier_call_count(), 0);
        }
        // Positive control: move directory back WITHOUT rename hook — the exact same loader MUST
        // succeed AND increment both real production counters (> 0) for BOTH `load_resolved` AND
        // `verify_profile_signatures`.
        fs::rename(&vendor_prod_moved, &vendor_prod).unwrap();
        {
            let _guard = r5a_test_hooks::reset_counters_only();
            loader_bad_central
                .load_resolved("p")
                .expect("F-05 positive control: unmodified root must load_resolved cleanly");
            assert!(
                r5a_test_hooks::payload_read_count() > 0,
                "F-05 positive control must prove real payload read counter fires"
            );
            assert!(
                r5a_test_hooks::verifier_call_count() > 0,
                "F-05 positive control must prove real verifier counter fires"
            );
        }
        {
            let _guard = r5a_test_hooks::reset_counters_only();
            let rep = loader_bad_central.verify_profile_signatures("p").expect(
                "F-05 positive control: unmodified root must verify_profile_signatures cleanly",
            );
            assert!(rep.verified);
            assert!(r5a_test_hooks::payload_read_count() > 0);
            assert!(r5a_test_hooks::verifier_call_count() > 0);
        }

        // Case 5: Standalone (dev, ino) / non-dir recheck identity unit check
        assert!(verify_opened_root_recheck_identity(&vendor_v, 10, 20, true, 10, 20).is_ok());
        assert!(verify_opened_root_recheck_identity(&vendor_v, 10, 20, true, 11, 20).is_err());
        assert!(verify_opened_root_recheck_identity(&vendor_v, 10, 20, true, 10, 21).is_err());
        assert!(verify_opened_root_recheck_identity(&vendor_v, 10, 20, false, 10, 20).is_err());
    }

    #[test]
    fn f03_joint_profile_and_signature_post_rename_sync_failure_rolls_back_both() {
        let tmp = TempDir::new().unwrap();
        let priv_key = tmp.path().join("tx.key");
        let pub_key = tmp.path().join("tx.pub");
        generate_keypair(&priv_key, &pub_key).unwrap();

        // 1. Pre-existing profile + pre-existing signature:
        //    Profile write succeeds, then signature post-rename parent sync fails.
        //    Signature rolls back to original signature AND profile rolls back to original bytes.
        let exist_prof = tmp.path().join("exist.toml");
        let exist_sig = sig_path_for(&exist_prof);
        let orig_prof_bytes = b"[meta]\nname = \"exist\"\ndescription = \"orig\"\n";
        let new_prof_bytes = b"[meta]\nname = \"exist\"\ndescription = \"updated\"\n";
        fs::write(&exist_prof, orig_prof_bytes).unwrap();
        sign_profile_file(&exist_prof, &priv_key).unwrap();
        let orig_sig_bytes = fs::read(&exist_sig).unwrap();

        let prof_target = crate::backends::SafeDirectFileTarget::open(&exist_prof, None).unwrap();
        let sig_target = prof_target.sibling_target(exist_sig.clone()).unwrap();
        let prev_prof = prof_target.read_existing().unwrap();
        let prev_sig = sig_target.read_existing().unwrap();

        let written_prof_id = prof_target
            .atomic_write_with_rollback_tracked(new_prof_bytes, 0o644, None, prev_prof.as_ref())
            .unwrap();
        let loaded = LoadedSignedFile::new(
            exist_prof.clone(),
            new_prof_bytes.to_vec(),
            SignatureContext::profile("exist").unwrap(),
        );
        let sign_err = sign_loaded_file_into_target_with_sync_hook(
            &loaded,
            &priv_key,
            &sig_target,
            &exist_sig,
            prev_sig.as_ref(),
            |_| bail!("injected post-rename signature parent sync failure"),
        )
        .expect_err("F-03: injected post-rename signature sync failure must fail");
        assert!(format!("{sign_err:#}").contains("Parent sync failed after rename; reverted"));
        // Outer transaction rolls back the profile bound to its written leaf (dev, ino).
        prof_target
            .rollback_if_unchanged(prev_prof.as_ref(), Some(written_prof_id))
            .unwrap();
        assert_eq!(fs::read(&exist_prof).unwrap(), orig_prof_bytes);
        assert_eq!(fs::read(&exist_sig).unwrap(), orig_sig_bytes);

        // 2. Brand-new profile + brand-new signature:
        //    Profile write succeeds, then signature post-rename parent sync fails.
        //    BOTH brand-new profile AND brand-new signature must be removed (zero orphan sig!).
        let fresh_prof = tmp.path().join("fresh.toml");
        let fresh_sig = sig_path_for(&fresh_prof);
        let fresh_bytes = b"[meta]\nname = \"fresh\"\n";
        let fresh_prof_target =
            crate::backends::SafeDirectFileTarget::open(&fresh_prof, None).unwrap();
        let fresh_sig_target = fresh_prof_target.sibling_target(fresh_sig.clone()).unwrap();
        let fresh_written_id = fresh_prof_target
            .atomic_write_with_rollback_tracked(fresh_bytes, 0o644, None, None)
            .unwrap();
        let fresh_loaded = LoadedSignedFile::new(
            fresh_prof.clone(),
            fresh_bytes.to_vec(),
            SignatureContext::profile("fresh").unwrap(),
        );
        let fresh_sign_err = sign_loaded_file_into_target_with_sync_hook(
            &fresh_loaded,
            &priv_key,
            &fresh_sig_target,
            &fresh_sig,
            None,
            |_| bail!("injected post-rename signature parent sync failure"),
        )
        .expect_err("F-03: injected post-rename signature sync failure on new file must fail");
        assert!(format!("{fresh_sign_err:#}").contains("Parent sync failed after rename; reverted"));
        fresh_prof_target
            .rollback_if_unchanged(None, Some(fresh_written_id))
            .unwrap();
        assert!(
            !fresh_prof.exists(),
            "F-03: brand-new profile must be removed on post-rename signature sync failure"
        );
        assert!(
            !fresh_sig.exists(),
            "F-03: brand-new signature must be removed (no orphan sig) on post-rename sync failure"
        );
    }

    #[test]
    fn f01_out_of_root_post_read_parent_swap_lands_signature_in_original_generation() {
        let tmp = TempDir::new().unwrap();
        let priv_key = tmp.path().join("oor.key");
        let pub_key = tmp.path().join("oor.pub");
        generate_keypair(&priv_key, &pub_key).unwrap();

        // 1. Swap parent directory RIGHT AFTER payload read inside `sign_file_with_context`:
        //    even with a `./` path-aliased `sig_file`, signature MUST land strictly in the
        //    original payload parent generation (`stage_old`), NEVER in replacement `stage`.
        let stage = tmp.path().join("oor-stage");
        let stage_old = tmp.path().join("oor-stage-old");
        fs::create_dir_all(&stage).unwrap();
        let toml_path = stage.join("staged.toml");
        fs::write(&toml_path, "[meta]\nname = \"staged\"\n").unwrap();
        // Use a normalized-equivalent `./` alias for sig_file to also prove path-alias pinning!
        let aliased_sig = stage.join(".").join("staged.toml.sig");

        {
            let _guard = r5a_test_hooks::install_oor_swap_hook(
                toml_path.clone(),
                stage.clone(),
                stage_old.clone(),
            );
            sign_file_with_context(
                &toml_path,
                &SignatureContext::profile("staged").unwrap(),
                &priv_key,
                &aliased_sig,
                None,
                false,
            )
            .unwrap();
        }
        assert!(
            stage_old.join("staged.toml.sig").exists(),
            "F-01: out-of-root signature must land in the exact pinned parent generation that was read"
        );
        assert!(
            !stage.join("staged.toml.sig").exists(),
            "F-01: replacement parent generation must NOT receive signature for old payload"
        );
    }

    #[test]
    fn f02_central_sig_dir_post_open_vanish_fails_enforce_and_warns_warn() {
        let tmp = TempDir::new().unwrap();
        let sig_dir = tmp.path().join("central-sigs");
        let sig_dir_moved = tmp.path().join("central-sigs-moved");
        fs::create_dir_all(&sig_dir).unwrap();

        // 1. Under Enforce: directory vanishes AFTER open and BEFORE symlink_metadata recheck!
        //    MUST FAIL CLOSED (NEVER treated as optional missing ENOENT!).
        {
            let _guard =
                r5a_test_hooks::install_sig_dir_vanish_hook(sig_dir.clone(), sig_dir_moved.clone());
            let err = open_and_validate_sig_dirs_for_policy(
                std::slice::from_ref(&sig_dir),
                SignaturePolicy::Enforce,
            )
            .expect_err("F-02: post-open central sig_dir vanish MUST fail closed under Enforce");
            assert!(
                format!("{err:#}").contains("moved or vanished during open"),
                "unexpected post-open vanish error: {err:#}"
            );
        }

        // 2. Under Warn: directory vanishes AFTER open -> MUST record a non-empty warning AND
        //    result in `VerificationReport.verified == false` through
        //    `enforce_policy_on_loaded_contexts_with_sig_dir_warnings`!
        fs::rename(&sig_dir_moved, &sig_dir).unwrap();
        let prof_dir = tmp.path().join("warn-prof");
        let keys_dir = tmp.path().join("warn-keys");
        fs::create_dir_all(&prof_dir).unwrap();
        fs::create_dir_all(&keys_dir).unwrap();
        let priv_key = tmp.path().join("warn.key");
        let pub_key = keys_dir.join("warn.pub");
        generate_keypair(&priv_key, &pub_key).unwrap();
        let prof_path = prof_dir.join("warnp.toml");
        fs::write(&prof_path, "[meta]\nname = \"warnp\"\n").unwrap();
        sign_profile_file(&prof_path, &priv_key).unwrap();
        let opened_roots =
            open_and_validate_profile_roots(&[ProfileSearchRoot::etc(&prof_dir)]).unwrap();
        let loaded = open_managed_toml_from_opened_roots(&prof_path, &opened_roots).unwrap();
        {
            let _guard =
                r5a_test_hooks::install_sig_dir_vanish_hook(sig_dir.clone(), sig_dir_moved.clone());
            let (opened, warnings) = open_and_validate_sig_dirs_for_policy(
                std::slice::from_ref(&sig_dir),
                SignaturePolicy::Warn,
            )
            .expect("Warn mode must remain non-blocking while recording post-open vanish warning");
            assert!(opened.is_empty());
            assert!(
                warnings
                    .iter()
                    .any(|w| w.contains("moved or vanished during open")),
                "F-02: Warn mode must record post-open vanish warning, got: {:?}",
                warnings
            );
            let report = enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
                "warnp",
                std::slice::from_ref(&loaded),
                SignaturePolicy::Warn,
                std::slice::from_ref(&keys_dir),
                &opened,
                &warnings,
                std::slice::from_ref(&sig_dir),
                None,
            )
            .expect("Warn mode enforcement must remain non-blocking");
            assert!(
                !report.verified,
                "F-02: Warn post-open sig_dir vanish MUST set VerificationReport.verified = false"
            );
            assert!(
                report
                    .warnings
                    .iter()
                    .any(|w| w.contains("moved or vanished during open")),
                "F-02: VerificationReport.warnings must carry post-open vanish warning: {:?}",
                report.warnings
            );
        }
    }

    #[test]
    fn f02_central_classification_fails_closed_on_parent_dir_and_catches_symlink_alias() {
        let tmp = TempDir::new().unwrap();
        let real_sigs = tmp.path().join("real-central");
        let link_sigs = tmp.path().join("link-central");
        fs::create_dir_all(&real_sigs).unwrap();
        symlink(&real_sigs, &link_sigs).unwrap();

        // 1. `..` in `--signatures-dir` MUST fail closed (`Err`) instead of returning `false`.
        let traversal_sigs = tmp.path().join("a/../real-central");
        let target_sig = real_sigs.join("p.toml.sig");
        assert!(
            targets_central_sig_dir_checked(&target_sig, &traversal_sigs).is_err(),
            "F-02: '..' in signatures_dir must fail closed"
        );
        assert!(
            targets_central_sig_dir(&target_sig, &traversal_sigs),
            "F-02: bool wrapper must fail closed to true on normalization error"
        );

        // 2. Physical symlink alias (`--signatures-dir link` vs `--sig-out real/p.toml.sig`)
        //    MUST classify as `Ok(true)` so the strict central FD gate rejects symlinked `link`.
        assert!(
            targets_central_sig_dir_checked(&target_sig, &link_sigs).unwrap(),
            "F-02: symlinked signatures_dir aliasing physical target parent must classify as central"
        );
    }

    #[test]
    fn f01_f06_standalone_sign_and_verify_detect_same_parent_leaf_replacement_and_inplace_mutation()
    {
        let tmp = TempDir::new().unwrap();
        let etc_dir = tmp.path().join("etc");
        let keys_dir = tmp.path().join("keys");
        fs::create_dir_all(&etc_dir).unwrap();
        fs::create_dir_all(&keys_dir).unwrap();
        let priv_key = tmp.path().join("k.key");
        let pub_key = keys_dir.join("k.pub");
        generate_keypair(&priv_key, &pub_key).unwrap();

        // 1. Standalone sign: read leaf I0 (`v1`), then replace leaf with I1 (`v2`) inside the
        //    SAME pinned parent directory -> signing `loaded` MUST fail closed!
        let p = etc_dir.join("leaf-test.toml");
        fs::write(&p, "[meta]\nname = \"leaf-test\"\ndescription = \"v1\"\n").unwrap();
        let opened = open_and_validate_profile_roots(&[ProfileSearchRoot::etc(&etc_dir)]).unwrap();
        let loaded = open_managed_toml_from_opened_roots(&p, &opened).unwrap();
        let tmp_new = etc_dir.join(".replacement.tmp");
        fs::write(
            &tmp_new,
            "[meta]\nname = \"leaf-test\"\ndescription = \"v2\"\n",
        )
        .unwrap();
        fs::rename(&tmp_new, &p).unwrap();

        let sign_err =
            sign_loaded_file_with_key(&loaded, &priv_key, &sig_path_for(&p), None, false)
                .expect_err(
                    "F-01/F-06: standalone sign must reject post-read leaf inode replacement",
                );
        assert!(
            format!("{sign_err:#}").contains("changed identity (dev/ino)"),
            "unexpected leaf replacement sign error: {sign_err:#}"
        );
        assert!(
            !sig_path_for(&p).exists(),
            "F-01/F-06: stale signature must NOT be written beside replacement leaf"
        );

        // 2. Standalone verify: sign valid `p`, load pinned `loaded2`, then mutate `p` IN PLACE
        //    (preserving the exact same inode!) -> verify MUST fail closed!
        let loaded2 = open_managed_toml_from_opened_roots(&p, &opened).unwrap();
        sign_loaded_file_with_key(&loaded2, &priv_key, &sig_path_for(&p), None, false).unwrap();
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&p)
                .unwrap();
            f.write_all(b"[meta]\nname = \"leaf-test\"\ndescription = \"mutated-inplace\"\n")
                .unwrap();
        }
        let verify_err = enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
            "leaf-test",
            std::slice::from_ref(&loaded2),
            SignaturePolicy::Enforce,
            std::slice::from_ref(&keys_dir),
            &[],
            &[],
            &[],
            None,
        )
        .expect_err(
            "F-01/F-06: standalone verify must detect same-inode in-place content mutation",
        );
        assert!(
            format!("{verify_err:#}").contains("content changed in place"),
            "unexpected in-place verify error: {verify_err:#}"
        );
    }

    #[test]
    fn f04_check_vendor_profile_not_present_rejects_dangling_ancestor_symlink_preserving_os_cause()
    {
        let tmp = TempDir::new().unwrap();
        let dangling_ancestor = tmp.path().join("vendor-link");
        symlink(tmp.path().join("nonexistent-target"), &dangling_ancestor).unwrap();
        let nested_vendor_root = dangling_ancestor.join("profiles");

        let err = check_vendor_profile_not_present(&nested_vendor_root, "fresh")
            .expect_err("F-04: dangling vendor ancestor symlink MUST fail closed");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("dangling or unreadable symlink"),
            "unexpected dangling ancestor error: {msg}"
        );
        assert!(
            msg.contains("No such file or directory") || msg.contains("os error 2"),
            "F-04: error chain must preserve underlying OS cause: {msg}"
        );

        // Genuine missing non-symlink vendor directory returns Ok(()).
        let absent_root = tmp.path().join("truly-absent/profiles");
        check_vendor_profile_not_present(&absent_root, "fresh")
            .expect("genuine absent vendor root must return Ok(())");
    }

    #[test]
    fn f02_central_classification_propagates_eacces_metadata_error() {
        if rustix::process::geteuid().as_raw() == 0 {
            return;
        }
        let tmp = TempDir::new().unwrap();
        let blocked = tmp.path().join("blocked-dir");
        let real = tmp.path().join("real-central");
        fs::create_dir_all(&blocked).unwrap();
        fs::create_dir_all(&real).unwrap();
        let link_inside_blocked = blocked.join("link");
        symlink(&real, &link_inside_blocked).unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();

        let target_sig = real.join("p.toml.sig");
        let res = targets_central_sig_dir_checked(&target_sig, &link_inside_blocked);
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();

        let err =
            res.expect_err("F-02: EACCES metadata error must fail closed as Err, not Ok(false)");
        assert!(
            format!("{err:#}").contains("Failed inspecting central signatures directory"),
            "unexpected metadata EACCES error: {err:#}"
        );
    }

    #[test]
    fn f01_f06_compat_verify_file_and_enforce_policy_on_files_pin_and_verify() {
        let tmp = TempDir::new().unwrap();
        let keys_dir = tmp.path().join("keys");
        fs::create_dir_all(&keys_dir).unwrap();
        let priv_key = tmp.path().join("k.key");
        let pub_key = keys_dir.join("k.pub");
        generate_keypair(&priv_key, &pub_key).unwrap();
        let trusted = load_trusted_keys(std::slice::from_ref(&keys_dir)).unwrap();

        let p = tmp.path().join("compat.toml");
        fs::write(&p, "[meta]\nname = \"compat\"\n").unwrap();
        sign_profile_file(&p, &priv_key).unwrap();

        let kid = verify_file_signature(&p, &trusted).unwrap();
        assert!(!kid.is_empty());

        let rep = enforce_policy_on_files(
            "compat",
            std::slice::from_ref(&p),
            SignaturePolicy::Enforce,
            std::slice::from_ref(&keys_dir),
        )
        .unwrap();
        assert!(rep.verified);

        // Wrapper-level attack tests directly invoking PUBLIC `verify_file_signature()` AND
        // `enforce_policy_on_files()` via `#[cfg(test)]` post-read hook (would FAIL if wrapper
        // post-checks were removed!):
        //
        // (a) Parent swap `P -> P-old` + replacement `Q` containing malicious `B` + copy of valid `S(A)`.
        let parent_dir = tmp.path().join("compat-parent");
        let parent_old = tmp.path().join("compat-parent-old");
        fs::create_dir_all(&parent_dir).unwrap();
        let p_swap = parent_dir.join("compat-swap.toml");
        let s_swap = sig_path_for(&p_swap);
        let payload_a = b"[meta]\nname = \"compat-swap\"\ndescription = \"A\"\n";
        let payload_b = b"[meta]\nname = \"compat-swap\"\ndescription = \"B-malicious\"\n";
        fs::write(&p_swap, payload_a).unwrap();
        sign_profile_file(&p_swap, &priv_key).unwrap();
        let sig_a = fs::read(&s_swap).unwrap();

        let run_parent_swap = |mode: &str| {
            if parent_old.exists() {
                fs::remove_dir_all(&parent_old).unwrap();
            }
            if parent_dir.exists() {
                fs::remove_dir_all(&parent_dir).unwrap();
            }
            fs::create_dir_all(&parent_dir).unwrap();
            fs::write(&p_swap, payload_a).unwrap();
            fs::write(&s_swap, &sig_a).unwrap();

            let p_c = p_swap.clone();
            let dir_c = parent_dir.clone();
            let old_c = parent_old.clone();
            let sig_c = sig_a.clone();
            let _guard = r5a_test_hooks::install_compat_verify_hook(p_swap.clone(), move || {
                fs::rename(&dir_c, &old_c).unwrap();
                fs::create_dir_all(&dir_c).unwrap();
                fs::write(&p_c, payload_b).unwrap();
                fs::write(sig_path_for(&p_c), &sig_c).unwrap();
            });
            let err = if mode == "single" {
                verify_file_signature(&p_swap, &trusted)
                    .expect_err("F-01/F-06: verify_file_signature must reject parent swap Q/B+S(A)")
            } else {
                enforce_policy_on_files(
                    "compat-swap",
                    std::slice::from_ref(&p_swap),
                    SignaturePolicy::Enforce,
                    std::slice::from_ref(&keys_dir),
                )
                .expect_err("F-01/F-06: enforce_policy_on_files must reject parent swap Q/B+S(A)")
            };
            assert!(
                format!("{err:#}").contains("changed identity (dev/ino) during verification"),
                "unexpected wrapper ({mode}) parent-swap error: {err:#}"
            );
            assert_eq!(fs::read(&p_swap).unwrap(), payload_b);
        };
        run_parent_swap("single");
        run_parent_swap("enforce");

        // (b) Same-inode in-place mutation directly through public wrappers:
        let run_inplace = |mode: &str| {
            fs::write(&p_swap, payload_a).unwrap();
            fs::write(&s_swap, &sig_a).unwrap();
            let p_c = p_swap.clone();
            let _guard = r5a_test_hooks::install_compat_verify_hook(p_swap.clone(), move || {
                use std::io::Write;
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&p_c)
                    .unwrap();
                f.write_all(payload_b).unwrap();
            });
            let err = if mode == "single" {
                verify_file_signature(&p_swap, &trusted)
                    .expect_err("F-01/F-06: verify_file_signature must detect in-place mutation")
            } else {
                enforce_policy_on_files(
                    "compat-swap",
                    std::slice::from_ref(&p_swap),
                    SignaturePolicy::Enforce,
                    std::slice::from_ref(&keys_dir),
                )
                .expect_err("F-01/F-06: enforce_policy_on_files must detect in-place mutation")
            };
            assert!(
                format!("{err:#}").contains("content changed in place"),
                "unexpected wrapper ({mode}) in-place error: {err:#}"
            );
        };
        run_inplace("single");
        run_inplace("enforce");

        // (c) Leaf inode replacement directly through public wrappers:
        let run_leaf_replace = |mode: &str| {
            fs::write(&p_swap, payload_a).unwrap();
            fs::write(&s_swap, &sig_a).unwrap();
            let p_c = p_swap.clone();
            let tmp_c = parent_dir.join(".repl.tmp");
            let _guard = r5a_test_hooks::install_compat_verify_hook(p_swap.clone(), move || {
                fs::write(&tmp_c, payload_a).unwrap();
                fs::rename(&tmp_c, &p_c).unwrap();
            });
            let err = if mode == "single" {
                verify_file_signature(&p_swap, &trusted).expect_err(
                    "F-01/F-06: verify_file_signature must detect leaf inode replacement",
                )
            } else {
                enforce_policy_on_files(
                    "compat-swap",
                    std::slice::from_ref(&p_swap),
                    SignaturePolicy::Enforce,
                    std::slice::from_ref(&keys_dir),
                )
                .expect_err("F-01/F-06: enforce_policy_on_files must detect leaf inode replacement")
            };
            assert!(
                format!("{err:#}").contains("changed identity (dev/ino)"),
                "unexpected wrapper ({mode}) leaf-replace error: {err:#}"
            );
        };
        run_leaf_replace("single");
        run_leaf_replace("enforce");
    }
}

#[cfg(test)]
mod r5a_test_hooks {
    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::path::{Path, PathBuf};

    type CompatVerifyHook = (PathBuf, Box<dyn FnOnce()>);

    thread_local! {
        static RENAME_HOOK: RefCell<Option<(PathBuf, PathBuf)>> = const { RefCell::new(None) };
        static OOR_SWAP_HOOK: RefCell<Option<(PathBuf, PathBuf, PathBuf)>> = const { RefCell::new(None) };
        static SIG_DIR_VANISH_HOOK: RefCell<Option<(PathBuf, PathBuf)>> = const { RefCell::new(None) };
        static COMPAT_VERIFY_HOOK: RefCell<Option<CompatVerifyHook>> = const { RefCell::new(None) };
        static PAYLOAD_READS: Cell<usize> = const { Cell::new(0) };
        static VERIFIER_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) struct HookGuard;

    impl Drop for HookGuard {
        fn drop(&mut self) {
            RENAME_HOOK.with(|slot| *slot.borrow_mut() = None);
            OOR_SWAP_HOOK.with(|slot| *slot.borrow_mut() = None);
            SIG_DIR_VANISH_HOOK.with(|slot| *slot.borrow_mut() = None);
            COMPAT_VERIFY_HOOK.with(|slot| *slot.borrow_mut() = None);
            PAYLOAD_READS.with(|c| c.set(0));
            VERIFIER_CALLS.with(|c| c.set(0));
        }
    }

    pub(crate) fn install_compat_verify_hook<F: FnOnce() + 'static>(
        path: PathBuf,
        f: F,
    ) -> HookGuard {
        COMPAT_VERIFY_HOOK.with(|slot| *slot.borrow_mut() = Some((path, Box::new(f))));
        HookGuard
    }

    pub(crate) fn invoke_compat_verify_hook(path: &Path) {
        let cb = COMPAT_VERIFY_HOOK.with(|slot| {
            let mut guard = slot.borrow_mut();
            if guard.as_ref().is_some_and(|(p, _)| p == path) {
                return guard.take().map(|(_, f)| f);
            }
            None
        });
        if let Some(f) = cb {
            f();
        }
    }

    pub(crate) fn install_sig_dir_vanish_hook(dir_from: PathBuf, dir_to: PathBuf) -> HookGuard {
        SIG_DIR_VANISH_HOOK.with(|slot| *slot.borrow_mut() = Some((dir_from, dir_to)));
        HookGuard
    }

    pub(crate) fn invoke_sig_dir_post_open_hook(dir: &Path) {
        let pair = SIG_DIR_VANISH_HOOK.with(|slot| {
            let mut guard = slot.borrow_mut();
            if guard.as_ref().is_some_and(|(from, _)| from == dir) {
                return guard.take();
            }
            None
        });
        if let Some((from, to)) = pair {
            fs::rename(from, to).expect("test sig_dir vanish hook failed");
        }
    }

    pub(crate) fn install_rename_hook(from: PathBuf, to: PathBuf) -> HookGuard {
        PAYLOAD_READS.with(|c| c.set(0));
        VERIFIER_CALLS.with(|c| c.set(0));
        RENAME_HOOK.with(|slot| *slot.borrow_mut() = Some((from, to)));
        HookGuard
    }

    pub(crate) fn install_oor_swap_hook(
        toml_path: PathBuf,
        dir_from: PathBuf,
        dir_to: PathBuf,
    ) -> HookGuard {
        OOR_SWAP_HOOK.with(|slot| *slot.borrow_mut() = Some((toml_path, dir_from, dir_to)));
        HookGuard
    }

    pub(crate) fn reset_counters_only() -> HookGuard {
        RENAME_HOOK.with(|slot| *slot.borrow_mut() = None);
        OOR_SWAP_HOOK.with(|slot| *slot.borrow_mut() = None);
        PAYLOAD_READS.with(|c| c.set(0));
        VERIFIER_CALLS.with(|c| c.set(0));
        HookGuard
    }

    pub(crate) fn invoke_root_open_hook(path: &Path, _fd: &fs::File) {
        let rename_pair = RENAME_HOOK.with(|slot| {
            let mut guard = slot.borrow_mut();
            if let Some((ref from, _)) = *guard {
                if from == path {
                    return guard.take();
                }
            }
            None
        });
        if let Some((from, to)) = rename_pair {
            fs::rename(from, to).expect("test rename hook failed");
        }
    }

    pub(crate) fn invoke_oor_post_read_hook(toml_path: &Path) {
        let swap = OOR_SWAP_HOOK.with(|slot| {
            let mut guard = slot.borrow_mut();
            if guard
                .as_ref()
                .is_some_and(|(expected, _, _)| expected == toml_path)
            {
                return guard.take();
            }
            None
        });
        if let Some((_, dir_from, dir_to)) = swap {
            fs::rename(&dir_from, &dir_to).expect("test oor rename failed");
            fs::create_dir_all(&dir_from).expect("test oor recreate failed");
        }
    }

    pub(crate) fn record_payload_read() {
        PAYLOAD_READS.with(|c| c.set(c.get() + 1));
    }

    pub(crate) fn record_verifier_call() {
        VERIFIER_CALLS.with(|c| c.set(c.get() + 1));
    }

    pub(crate) fn payload_read_count() -> usize {
        PAYLOAD_READS.with(Cell::get)
    }

    pub(crate) fn verifier_call_count() -> usize {
        VERIFIER_CALLS.with(Cell::get)
    }
}
