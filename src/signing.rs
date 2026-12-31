use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use rustix::fs as rx;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tracing::warn;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetachedSignature {
    pub version: u32,
    pub algorithm: String,
    pub key_id: String,
    pub public_key_hex: String,
    pub file_sha256: String,
    pub signature_hex: String,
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

pub fn sign_profile_file(toml_path: &Path, priv_key_path: &Path) -> Result<PathBuf> {
    sign_profile_to_sig_path(toml_path, priv_key_path, &sig_path_for(toml_path))
}

pub fn sign_profile_to_sig_path(
    toml_path: &Path,
    priv_key_path: &Path,
    sig_file: &Path,
) -> Result<PathBuf> {
    sign_profile_to_sig_path_with_root(toml_path, priv_key_path, sig_file, None)
}

pub fn sign_profile_to_sig_path_with_root(
    toml_path: &Path,
    priv_key_path: &Path,
    sig_file: &Path,
    dry_run_root: Option<&Path>,
) -> Result<PathBuf> {
    let sk = load_signing_key(priv_key_path)?;
    let vk = sk.verifying_key();
    let payload = fs::read(toml_path)
        .with_context(|| format!("Failed reading profile file {}", toml_path.display()))?;

    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let file_sha256 = format!("{:x}", hasher.finalize());

    let sig: Signature = sk.sign(&payload);
    let detached = DetachedSignature {
        version: 1,
        algorithm: "ed25519".to_string(),
        key_id: key_fingerprint(&vk),
        public_key_hex: encode_hex(vk.as_bytes()),
        file_sha256,
        signature_hex: encode_hex(&sig.to_bytes()),
    };

    crate::backends::atomic_write_synced_and_root(
        sig_file,
        &(serde_json::to_string_pretty(&detached)? + "\n"),
        dry_run_root,
    )
    .with_context(|| format!("Failed writing signature file {}", sig_file.display()))?;
    Ok(sig_file.to_path_buf())
}

/// File name under which a detached signature for `toml_path` is stored in a signatures
/// directory: `<16 hex of sha256(canonical parent dir)>-<file name>.sig`.
///
/// A bare `<file name>.sig` is ambiguous: a local copy of a vendor profile, or two override
/// drop-ins with the same name in different `overrides.d/<profile>.d/` directories, would share
/// (and overwrite) one signature. Deriving the name from the file's location keeps every file's
/// signature separate.
pub fn located_sig_name(toml_path: &Path) -> Option<std::ffi::OsString> {
    let fname = toml_path.file_name()?;
    let parent = toml_path.parent()?;
    let canon = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(std::os::unix::ffi::OsStrExt::as_bytes(canon.as_os_str()));
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for b in digest.iter().take(8) {
        hex.push_str(&format!("{:02x}", b));
    }
    let mut name = std::ffi::OsString::from(format!("{}-", hex));
    name.push(fname);
    name.push(".sig");
    Some(name)
}

fn normalize_path_with_canonical_parent(toml_path: &Path) -> PathBuf {
    let real_parent = toml_path
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .unwrap_or_else(|| {
            toml_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf()
        });
    match toml_path.file_name() {
        Some(name) => real_parent.join(name),
        None => toml_path.to_path_buf(),
    }
}

fn is_under_vendor_root(toml_path: &Path, vendor_root: &Path) -> bool {
    let normalized = normalize_path_with_canonical_parent(toml_path);
    let root = fs::canonicalize(vendor_root).unwrap_or_else(|_| vendor_root.to_path_buf());
    normalized.starts_with(&root)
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

/// Where a signature for `toml_path` must be written: inside `signatures_dir` (named by
/// location) for files located under `vendor_root`, next to the file for everything else.
/// Both paths are canonicalized first so symlinked `/lib` -> `/usr/lib` cannot cause a
/// vendor file to be mistaken for a local one.
pub fn detached_sig_target(toml_path: &Path, vendor_root: &Path, signatures_dir: &Path) -> PathBuf {
    let normalized = normalize_path_with_canonical_parent(toml_path);
    let root = fs::canonicalize(vendor_root).unwrap_or_else(|_| vendor_root.to_path_buf());
    if normalized.starts_with(&root) {
        if let Some(name) = located_sig_name(&normalized) {
            return signatures_dir.join(name);
        }
    }
    sig_path_for(toml_path)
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
/// silently skipped as missing, and propagates non-`NotFound` metadata errors (e.g. `EACCES`)
/// fail-closed instead of falling back to a lower-priority signature location.
pub fn resolve_detached_sig_file_with_vendor_root(
    toml_path: &Path,
    sig_dirs: &[PathBuf],
    vendor_root: Option<&Path>,
) -> Result<PathBuf> {
    let local = sig_path_for(toml_path);
    let find_in_sig_dirs = || -> Result<Option<PathBuf>> {
        let Some(name) = located_sig_name(toml_path) else {
            return Ok(None);
        };
        for dir in sig_dirs {
            let candidate = dir.join(&name);
            if path_entry_exists(&candidate)? {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    };

    if vendor_root.is_some_and(|vr| is_under_vendor_root(toml_path, vr)) {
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

pub fn verify_file_signature(toml_path: &Path, trusted_keys: &[TrustedKey]) -> Result<String> {
    let payload =
        fs::read(toml_path).with_context(|| format!("Failed reading {}", toml_path.display()))?;
    verify_payload_signature(toml_path, &payload, trusted_keys)
}

/// Verifies the detached signature next to `toml_path` (or in `sig_dirs`) against `payload`:
/// the exact bytes the caller parses. Verifying a second read of the file would leave a window
/// in which the content that was parsed differs from the content that was signed.
pub fn verify_payload_signature(
    toml_path: &Path,
    payload: &[u8],
    trusted_keys: &[TrustedKey],
) -> Result<String> {
    verify_payload_signature_with_dirs(toml_path, payload, trusted_keys, &[])
}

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

pub fn verify_payload_signature_with_dirs_and_vendor_root(
    toml_path: &Path,
    payload: &[u8],
    trusted_keys: &[TrustedKey],
    sig_dirs: &[PathBuf],
    vendor_root: Option<&Path>,
) -> Result<String> {
    let sig_file = resolve_detached_sig_file_with_vendor_root(toml_path, sig_dirs, vendor_root)?;
    if !path_entry_exists(&sig_file)? {
        bail!("Missing detached signature file {}", sig_file.display());
    }
    let (file, sig_meta) = open_regular_nofollow(&sig_file, "detached signature")?;
    if sig_meta.len() > MAX_SIG_BYTES {
        bail!(
            "Detached signature {} exceeds maximum allowed size ({} bytes)",
            sig_file.display(),
            MAX_SIG_BYTES
        );
    }
    let raw_sig = read_bounded_string(file, MAX_SIG_BYTES, &sig_file, "Detached signature")?;
    let detached: DetachedSignature = serde_json::from_str(&raw_sig)
        .with_context(|| format!("Malformed JSON in signature {}", sig_file.display()))?;

    if detached.version != 1 {
        bail!(
            "Unsupported signature format version {} in {}",
            detached.version,
            sig_file.display()
        );
    }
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
        anyhow::anyhow!("Invalid Ed25519 signature length in {}", sig_file.display())
    })?;
    let sig = Signature::from_bytes(&sig_arr);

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
            return Ok(tk.key_id.clone());
        }
    }

    bail!(
        "Signature in {} (key_id: {}) is not trusted by any key in trusted-keys.d",
        sig_file.display(),
        detached.key_id
    );
}

pub fn enforce_policy_on_files(
    profile_name: &str,
    files: &[PathBuf],
    policy: SignaturePolicy,
    trusted_key_dirs: &[PathBuf],
) -> Result<VerificationReport> {
    if policy == SignaturePolicy::Off {
        return enforce_policy_on_loaded(profile_name, &[], policy, trusted_key_dirs);
    }
    let loaded = files
        .iter()
        .map(|p| {
            fs::read(p)
                .map(|bytes| (p.clone(), bytes))
                .with_context(|| format!("Failed reading {}", p.display()))
        })
        .collect::<Result<Vec<_>>>()?;
    enforce_policy_on_loaded(profile_name, &loaded, policy, trusted_key_dirs)
}

/// Enforces the signature policy over `(path, bytes)` pairs, where `bytes` are exactly what the
/// caller parsed.
pub fn enforce_policy_on_loaded(
    profile_name: &str,
    files: &[(PathBuf, Vec<u8>)],
    policy: SignaturePolicy,
    trusted_key_dirs: &[PathBuf],
) -> Result<VerificationReport> {
    enforce_policy_on_loaded_with_sig_dirs(profile_name, files, policy, trusted_key_dirs, &[])
}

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

pub fn enforce_policy_on_loaded_with_sig_dirs_and_vendor_root(
    profile_name: &str,
    files: &[(PathBuf, Vec<u8>)],
    policy: SignaturePolicy,
    trusted_key_dirs: &[PathBuf],
    sig_dirs: &[PathBuf],
    vendor_root: Option<&Path>,
) -> Result<VerificationReport> {
    let mut report = VerificationReport {
        profile: profile_name.to_string(),
        verified: false,
        checked_files: files.iter().map(|(p, _)| p.display().to_string()).collect(),
        key_ids: Vec::new(),
        warnings: Vec::new(),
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

    let mut all_ok = true;
    for (file, bytes) in files {
        match verify_payload_signature_with_dirs_and_vendor_root(
            file,
            bytes,
            &trusted_keys,
            sig_dirs,
            vendor_root,
        ) {
            Ok(kid) => {
                if !report.key_ids.contains(&kid) {
                    report.key_ids.push(kid);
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
}
