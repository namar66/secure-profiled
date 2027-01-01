use crate::advisor::{build_wizard_profile, WizardSpec};
use crate::audit_log::AuditActor;
use crate::backends::{AuditStatus, SafeDirectFileTarget, SystemPaths};
use crate::capabilities::SystemCapabilities;
use crate::facts::{default_facts_path, export_host_facts_file, remove_stale_facts_file_with_root};
use crate::polkit::{check_bus_caller_authorized, resolve_bus_caller_actor};
use crate::posture::evaluate_posture_report;
use crate::profile::{Profile, ProfileLoader};
use crate::profile_review::{
    one_way_sysctl_selections_for_profile, one_way_sysctl_targets_for_profile,
    review_custom_profile as review_profile_toml,
};
use crate::repair::{run_repair, RepairOptions};
use crate::signing::{
    check_vendor_profile_not_present as check_vendor_profile_not_present_core,
    detached_sig_target_for_loaded, detached_sig_target_strict, generate_keypair_with_root,
    open_and_read_beneath_opened_root_pinned, open_and_validate_profile_roots,
    open_and_validate_sig_dirs, open_managed_toml_with_context, should_create_sig_parents_checked,
    sig_path_for, sign_loaded_file_into_target_with_previous,
    sign_loaded_file_with_central_sig_dir, targets_central_sig_dir_checked, LoadedSignedFile,
    OpenedProfileRoot, PinnedReadFile, ProfileSearchRoot, SignatureContext,
};
use crate::sys_ops::{LiveSystemOps, SystemOps};
use crate::transaction::TransactionManager;
use crate::AppConfig;
use anyhow::Result;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use tracing::warn;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{fdo, interface, Connection};

pub const OBJECT_PATH: &str = "/io/github/namar66/SecureProfile1";

pub const POLKIT_ACTION_READ: &str = "io.github.namar66.SecureProfile1.read";
pub const POLKIT_ACTION_AUDIT: &str = "io.github.namar66.SecureProfile1.audit";
pub const POLKIT_ACTION_WIZARD: &str = "io.github.namar66.SecureProfile1.wizard";
pub const POLKIT_ACTION_APPLY: &str = "io.github.namar66.SecureProfile1.apply";
pub const POLKIT_ACTION_CONFIRM: &str = "io.github.namar66.SecureProfile1.confirm";
pub const POLKIT_ACTION_ROLLBACK: &str = "io.github.namar66.SecureProfile1.rollback";
pub const POLKIT_ACTION_SIGN: &str = "io.github.namar66.SecureProfile1.sign";
pub const POLKIT_ACTION_MANAGE_KEYS: &str = "io.github.namar66.SecureProfile1.manage-keys";

const MANUAL_DRIFT_CHECK_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(15);
const MANUAL_REPAIR_SCAN_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(15);
const READ_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(10);

fn check_vendor_profile_not_present(
    profiles_dir: &Path,
    profile_name: &str,
) -> Result<(), fdo::Error> {
    check_vendor_profile_not_present_core(profiles_dir, profile_name).map_err(|e| {
        let msg = format!("{e:#}");
        if msg.contains("belongs to a vendor profile") {
            fdo::Error::InvalidArgs(msg)
        } else {
            fdo::Error::Failed(msg)
        }
    })
}

fn check_key_parent_confined(
    path: &Path,
    expected_dir: &Path,
    label: &str,
    allow_missing_dir: bool,
) -> Result<(), fdo::Error> {
    check_key_parent_confined_with(path, expected_dir, label, allow_missing_dir, &|path| {
        std::fs::canonicalize(path)
    })
}

fn check_key_parent_confined_with(
    path: &Path,
    expected_dir: &Path,
    label: &str,
    allow_missing_dir: bool,
    canonicalize: &dyn Fn(&Path) -> std::io::Result<PathBuf>,
) -> Result<(), fdo::Error> {
    if path
        .as_os_str()
        .as_bytes()
        .split(|byte| *byte == b'/')
        .any(|component| component == b"." || component == b"..")
    {
        return Err(fdo::Error::AccessDenied(format!(
            "{} path over D-Bus must not contain '.' or '..' components",
            label
        )));
    }
    let Some(parent) = path.parent() else {
        return Err(fdo::Error::AccessDenied(format!(
            "{} path over D-Bus must reside inside {}",
            label,
            expected_dir.display()
        )));
    };
    if parent != expected_dir {
        return Err(fdo::Error::AccessDenied(format!(
            "{} path over D-Bus must reside inside {}",
            label,
            expected_dir.display()
        )));
    }

    match canonicalize(parent) {
        Ok(_) => Ok(()),
        Err(error) if allow_missing_dir && error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(fdo::Error::AccessDenied(format!(
            "{} path over D-Bus must reside inside {} and resolve without errors: {}",
            label,
            expected_dir.display(),
            error
        ))),
    }
}

pub struct SecureProfileService {
    conn: Arc<std::sync::OnceLock<Connection>>,
    session_bus: bool,
    cfg: AppConfig,
    loader: ProfileLoader,
    tx_manager: Arc<RwLock<TransactionManager>>,
    mutation_lock: Arc<Mutex<()>>,
    last_drift_fingerprint: Arc<Mutex<Option<String>>>,
    last_manual_drift_check: Arc<Mutex<Option<std::time::Instant>>>,
    last_repair_scan: Arc<Mutex<Option<(std::time::Instant, String)>>>,
    last_capabilities_cache: Arc<Mutex<Option<(std::time::Instant, String)>>>,
    last_posture_cache: Arc<Mutex<Option<(std::time::Instant, String)>>>,
}

impl SecureProfileService {
    pub fn new(
        conn: Arc<std::sync::OnceLock<Connection>>,
        session_bus: bool,
        cfg: AppConfig,
        loader: ProfileLoader,
        tx_manager: Arc<RwLock<TransactionManager>>,
    ) -> Self {
        Self {
            conn,
            session_bus,
            cfg,
            loader,
            tx_manager,
            mutation_lock: Arc::new(Mutex::new(())),
            last_drift_fingerprint: Arc::new(Mutex::new(None)),
            last_manual_drift_check: Arc::new(Mutex::new(None)),
            last_repair_scan: Arc::new(Mutex::new(None)),
            last_capabilities_cache: Arc::new(Mutex::new(None)),
            last_posture_cache: Arc::new(Mutex::new(None)),
        }
    }

    async fn invalidate_read_caches(&self) {
        *self.last_capabilities_cache.lock().await = None;
        *self.last_posture_cache.lock().await = None;
        *self.last_repair_scan.lock().await = None;
    }

    fn ensure_persistent_mutation_allowed(&self) -> Result<(), fdo::Error> {
        let result = if self.session_bus {
            self.cfg.validate_session_bus_paths()
        } else {
            self.cfg.validate_dry_run_paths()
        };
        result.map_err(|e| fdo::Error::AccessDenied(e.to_string()))
    }

    fn ensure_dry_run_output_allowed(
        &self,
        label: &str,
        path: &std::path::Path,
    ) -> fdo::Result<()> {
        if self.session_bus || self.cfg.dry_run_mode {
            self.cfg
                .validate_dry_run_output_path(path)
                .map_err(|e| fdo::Error::AccessDenied(format!("{}: {}", label, e)))?;
        }
        Ok(())
    }

    async fn sync_facts_file(&self) {
        let path_result = if self.session_bus {
            self.cfg.validate_session_bus_paths()
        } else {
            self.cfg.validate_dry_run_paths()
        };
        if let Err(e) = path_result {
            warn!("Skipping facts update in dry-run mode: {}", e);
            return;
        }
        let facts_out = default_facts_path(&self.cfg.run_root);
        if self.cfg.facts_export {
            let mgr = self.tx_manager.read().await;
            export_host_facts_file(&self.cfg, &mgr, &facts_out)
                .await
                .ok();
        } else {
            remove_stale_facts_file_with_root(&facts_out, self.cfg.dry_run_root_opt());
        }
    }

    fn bus_conn(&self) -> Result<&Connection, fdo::Error> {
        self.conn
            .get()
            .ok_or_else(|| fdo::Error::Failed("D-Bus connection not yet initialized".to_string()))
    }

    async fn caller_actor(&self, hdr: &Header<'_>) -> Result<AuditActor, fdo::Error> {
        if let Some(conn) = self.conn.get() {
            Ok(resolve_bus_caller_actor(conn, hdr.sender().map(|s| s.as_str()), "dbus").await)
        } else if self.session_bus {
            Ok(AuditActor::current_process_async("session-bus").await)
        } else {
            Err(fdo::Error::Failed(
                "D-Bus connection not yet initialized".to_string(),
            ))
        }
    }

    async fn emit_tx_event(&self, event: &str) {
        let Some(conn) = self.conn.get() else {
            return;
        };
        if let Ok(iface_ref) = conn.object_server().interface::<_, Self>(OBJECT_PATH).await {
            let emitter = iface_ref.signal_emitter();
            Self::transaction_event(emitter, event).await.ok();
        }
    }

    pub async fn check_runtime_drift_once(&self) -> Result<()> {
        let mgr = self.tx_manager.read().await;
        let st = mgr.load_state()?;
        // Do not emit drift alerts while an unconfirmed runtime transaction is in progress
        if st.pending_transaction.is_some() {
            return Ok(());
        }
        // Snapshot the exact state generation so a re-apply of the same profile during a slow
        // audit discards stale drift findings instead of emitting a false alert.
        let pre_sha = st.profile_sha256.clone();
        let pre_last_tx = st
            .last_transaction
            .as_ref()
            .map(|t| t.transaction_id.clone());
        let Some(active) = st.active_profile else {
            return Ok(());
        };
        let (profile, _, _) = match self.loader.load_resolved(&active) {
            Ok(loaded) => loaded,
            Err(e) => {
                drop(mgr);
                self.sync_facts_file().await;
                return Err(e);
            }
        };
        let items = mgr.audit(&profile).await?;
        let post_st = mgr.load_state()?;
        drop(mgr);
        let post_last_tx = post_st
            .last_transaction
            .as_ref()
            .map(|t| t.transaction_id.clone());
        if post_st.pending_transaction.is_some()
            || post_st.active_profile.as_deref() != Some(active.as_str())
            || post_st.profile_sha256 != pre_sha
            || post_last_tx != pre_last_tx
        {
            return Ok(());
        }
        let drifted: Vec<_> = items
            .into_iter()
            .filter(|i| i.status == AuditStatus::Drift)
            .collect();

        if drifted.is_empty() {
            let mut prev = self.last_drift_fingerprint.lock().await;
            let was_drifted = prev.is_some();
            if was_drifted {
                *prev = None;
            }
            drop(prev);
            if was_drifted {
                self.invalidate_read_caches().await;
                self.emit_tx_event("drift_cleared").await;
                self.sync_facts_file().await;
            }
            return Ok(());
        }

        let mut keys: Vec<String> = drifted
            .iter()
            .map(|d| format!("{}:{}={}", d.subsystem, d.key, d.actual))
            .collect();
        keys.sort();
        let fingerprint = format!("{}|{}", active, keys.join(";"));

        {
            let mut prev = self.last_drift_fingerprint.lock().await;
            if prev.as_deref() == Some(fingerprint.as_str()) {
                return Ok(());
            }
            *prev = Some(fingerprint);
        }

        self.invalidate_read_caches().await;

        let drift_count = u32::try_from(drifted.len()).unwrap_or(u32::MAX);
        self.tx_manager.read().await.audit_logger().append(
            &AuditActor::system("drift-monitor"),
            "drift_detected",
            &active,
            None,
            "drift",
            Some(format!(
                "{} control(s) drifted: {}",
                drift_count,
                keys.join(", ")
            )),
        );
        warn!(
            profile = %active,
            drift_count,
            "Runtime configuration drift detected"
        );
        if let Some(conn) = self.conn.get() {
            if let Ok(iface_ref) = conn.object_server().interface::<_, Self>(OBJECT_PATH).await {
                let emitter = iface_ref.signal_emitter();
                Self::drift_detected(emitter, drift_count).await.ok();
            }
        }
        self.sync_facts_file().await;
        Ok(())
    }
    async fn list_profiles_with_interaction(
        &self,
        hdr: Header<'_>,
        allow_user_interaction: bool,
    ) -> fdo::Result<Vec<String>> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(
                self.bus_conn()?,
                sender,
                POLKIT_ACTION_READ,
                allow_user_interaction,
            )
            .await
            .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        self.loader
            .list_profiles()
            .map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn get_capabilities_with_interaction(
        &self,
        hdr: Header<'_>,
        allow_user_interaction: bool,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(
                self.bus_conn()?,
                sender,
                POLKIT_ACTION_READ,
                allow_user_interaction,
            )
            .await
            .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let mut cache = self.last_capabilities_cache.lock().await;
        if let Some((ts, ref cached_json)) = *cache {
            if ts.elapsed() < READ_CACHE_TTL {
                return Ok(cached_json.clone());
            }
        }
        let caps = SystemCapabilities::probe(&self.cfg).await;
        let rendered =
            serde_json::to_string_pretty(&caps).map_err(|e| fdo::Error::Failed(e.to_string()))?;
        *cache = Some((std::time::Instant::now(), rendered.clone()));
        Ok(rendered)
    }

    async fn get_status_with_interaction(
        &self,
        hdr: Header<'_>,
        allow_user_interaction: bool,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(
                self.bus_conn()?,
                sender,
                POLKIT_ACTION_READ,
                allow_user_interaction,
            )
            .await
            .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let mgr = self.tx_manager.read().await;
        let mut state = mgr
            .load_state()
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        state.signature_policy = Some(self.cfg.signature_policy);
        serde_json::to_string_pretty(&state).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn get_posture_with_interaction(
        &self,
        hdr: Header<'_>,
        allow_user_interaction: bool,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(
                self.bus_conn()?,
                sender,
                POLKIT_ACTION_READ,
                allow_user_interaction,
            )
            .await
            .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let mut cache = self.last_posture_cache.lock().await;
        if let Some((ts, ref cached_json)) = *cache {
            if ts.elapsed() < READ_CACHE_TTL {
                return Ok(cached_json.clone());
            }
        }
        let active_name = {
            let mgr = self.tx_manager.read().await;
            mgr.load_state().ok().and_then(|s| s.active_profile)
        };
        let active_profile = active_name
            .as_deref()
            .and_then(|name| self.loader.load_resolved(name).ok().map(|(p, _, _)| p));
        let paths = SystemPaths::live(
            self.cfg.state_dir.clone(),
            self.cfg.run_root.clone(),
            self.cfg.etc_root.clone(),
            self.cfg.dry_run_root.clone(),
            self.cfg.dry_run_mode,
        );
        let report = evaluate_posture_report(&paths, active_profile.as_ref())
            .await
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        let rendered =
            serde_json::to_string_pretty(&report).map_err(|e| fdo::Error::Failed(e.to_string()))?;
        *cache = Some((std::time::Instant::now(), rendered.clone()));
        Ok(rendered)
    }

    fn sign_profile_core(
        &self,
        profile_or_path: &str,
        priv_p: &Path,
    ) -> Result<(PathBuf, LoadedSignedFile), fdo::Error> {
        let candidate = PathBuf::from(profile_or_path);
        let loaded = if candidate.is_absolute() {
            open_managed_toml_with_context(
                &candidate,
                &self.cfg.etc_profiles_dir,
                &self.cfg.profiles_dir,
            )
            .map_err(|e| fdo::Error::AccessDenied(format!("{e:#}")))?
        } else {
            let ctx = SignatureContext::profile(profile_or_path)
                .map_err(|e| fdo::Error::Failed(format!("{e:#}")))?;
            let opened_roots = open_and_validate_profile_roots(&[
                ProfileSearchRoot::etc(&self.cfg.etc_profiles_dir),
                ProfileSearchRoot::vendor(&self.cfg.profiles_dir),
            ])
            .map_err(|e| fdo::Error::Failed(format!("{e:#}")))?;
            let rel = PathBuf::from(format!("{}.toml", profile_or_path));
            let mut found: Option<(&OpenedProfileRoot, PinnedReadFile)> = None;
            for root in &opened_roots {
                if let Some(pinned_read) = open_and_read_beneath_opened_root_pinned(root, &rel)
                    .map_err(|e| fdo::Error::Failed(format!("{e:#}")))?
                {
                    found = Some((root, pinned_read));
                    break;
                }
            }
            let Some((found_root, pinned_read)) = found else {
                return Err(fdo::Error::Failed(format!(
                    "Profile '{}' not found in search directories",
                    profile_or_path
                )));
            };
            LoadedSignedFile::from_opened_root_with_parent(
                found_root,
                pinned_read.leaf_parent_fd,
                pinned_read.leaf_dev,
                pinned_read.leaf_ino,
                rel,
                pinned_read.path,
                pinned_read.bytes,
                ctx,
            )
        };

        let target_sig = detached_sig_target_for_loaded(
            &loaded,
            &self.cfg.profiles_dir,
            &self.cfg.signatures_dir,
        )
        .map_err(|e| fdo::Error::Failed(format!("{e:#}")))?;
        let create_sig_parents =
            should_create_sig_parents_checked(&target_sig, &self.cfg.signatures_dir)
                .map_err(|e| fdo::Error::Failed(format!("{e:#}")))?;
        self.ensure_dry_run_output_allowed("Signature", &target_sig)?;
        // F-02 / R5-B: fail-closed central classification & pinned central FD enforcement.
        let uses_central_sig_dir =
            targets_central_sig_dir_checked(&target_sig, &self.cfg.signatures_dir)
                .map_err(|e| fdo::Error::Failed(format!("{e:#}")))?;
        let opened_sig_dirs = if self.cfg.dry_run_root_opt().is_none() && uses_central_sig_dir {
            open_and_validate_sig_dirs(std::slice::from_ref(&self.cfg.signatures_dir))
                .map_err(|e| fdo::Error::Failed(format!("{e:#}")))?
        } else {
            Vec::new()
        };
        let sig_path = sign_loaded_file_with_central_sig_dir(
            &loaded,
            priv_p,
            &target_sig,
            opened_sig_dirs.first(),
            Some(&self.cfg.signatures_dir),
            self.cfg.dry_run_root_opt(),
            create_sig_parents,
        )
        .map_err(|e| fdo::Error::Failed(format!("{e:#}")))?;
        Ok((sig_path, loaded))
    }

    async fn best_effort_caller_actor(&self, hdr: &Header<'_>) -> AuditActor {
        match self.caller_actor(hdr).await {
            Ok(actor) => actor,
            Err(_) => AuditActor {
                user: hdr
                    .sender()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "unknown".to_string()),
                uid: u32::MAX,
                source: if self.session_bus {
                    "session-bus".to_string()
                } else {
                    "dbus".to_string()
                },
            },
        }
    }

    async fn save_custom_profile_core(
        &self,
        actor: AuditActor,
        profile_name: String,
        toml_content: String,
        sign_after_save: bool,
        one_way_acknowledged: bool,
    ) -> fdo::Result<String> {
        let audit_early_fail = |mgr: &TransactionManager, detail: String| {
            mgr.audit_logger().append(
                &actor,
                "wizard_save",
                &profile_name,
                None,
                "failed",
                Some(detail),
            );
        };
        if toml_content.len() > 256 * 1024 {
            let msg = "Profile TOML exceeds maximum allowed size (256 KiB)".to_string();
            audit_early_fail(&*self.tx_manager.read().await, msg.clone());
            return Err(fdo::Error::InvalidArgs(msg));
        }
        if let Err(e) = ProfileLoader::validate_profile_name(&profile_name) {
            let msg = format!("{e:#}");
            audit_early_fail(&*self.tx_manager.read().await, msg.clone());
            return Err(fdo::Error::InvalidArgs(msg));
        }
        let parsed: Profile = match toml::from_str(&toml_content) {
            Ok(p) => p,
            Err(e) => {
                let msg = format!("Invalid profile TOML: {:#}", e);
                audit_early_fail(&*self.tx_manager.read().await, msg.clone());
                return Err(fdo::Error::InvalidArgs(msg));
            }
        };
        if parsed.meta.name != profile_name {
            let msg = format!(
                "Profile meta.name '{}' must match target profile name '{}'",
                parsed.meta.name, profile_name
            );
            audit_early_fail(&*self.tx_manager.read().await, msg.clone());
            return Err(fdo::Error::InvalidArgs(msg));
        }
        // Validate the merged candidate profile (including inherited parent settings) before disk write
        if let Err(e) = self
            .loader
            .validate_candidate_profile(&profile_name, &toml_content)
        {
            let msg = format!("Candidate profile failed validation: {:#}", e);
            audit_early_fail(&*self.tx_manager.read().await, msg.clone());
            return Err(fdo::Error::InvalidArgs(msg));
        }
        let one_way_selections = one_way_sysctl_selections_for_profile(&parsed);
        if !one_way_selections.is_empty() && !one_way_acknowledged {
            let values = one_way_selections
                .iter()
                .map(|selection| format!("{}={}", selection.key, selection.value))
                .collect::<Vec<_>>()
                .join(", ");
            let msg = format!(
                "Profile contains one-way sysctl values ({values}); explicit one-way acknowledgment is required"
            );
            audit_early_fail(&*self.tx_manager.read().await, msg.clone());
            return Err(fdo::Error::InvalidArgs(msg));
        }

        // A profile in /etc shadows a vendor profile of the same name. Refuse that so a
        // `sign`-authorized caller cannot silently replace a curated baseline (fail-closed on
        // vendor metadata errors AND dangling vendor ancestors/symlinks).
        if let Err(err) = check_vendor_profile_not_present(&self.cfg.profiles_dir, &profile_name) {
            audit_early_fail(&*self.tx_manager.read().await, err.to_string());
            return Err(err);
        }

        let target_path = self
            .cfg
            .etc_profiles_dir
            .join(format!("{}.toml", profile_name));
        if let Err(err) = self.ensure_dry_run_output_allowed("Profile", &target_path) {
            audit_early_fail(&*self.tx_manager.read().await, err.to_string());
            return Err(err);
        }
        let mut signed_note = String::new();

        {
            let _mut_guard = self.mutation_lock.lock().await;
            let mgr = self.tx_manager.read().await;
            let state = mgr.load_state().map_err(|e| {
                let msg = format!(
                    "Refusing to save profile because transaction state cannot be verified: {:#}",
                    e
                );
                audit_early_fail(&mgr, msg.clone());
                fdo::Error::Failed(msg)
            })?;
            // Overwriting any layer of the active or pending profile's inheritance chain
            // would change what is currently enforced, not just a stored file.
            // R6: fail closed if any configured root or chain layer cannot be verified.
            let mut protected: Vec<String> = Vec::new();
            if let Some(active) = state.active_profile.as_deref() {
                let chain = self.loader.inheritance_chain_checked(active).map_err(|e| {
                    let msg = format!(
                        "Refusing to save profile '{}' because active profile '{}' inheritance chain cannot be verified: {:#}",
                        profile_name, active, e
                    );
                    audit_early_fail(&mgr, msg.clone());
                    fdo::Error::Failed(msg)
                })?;
                protected.extend(chain);
            }
            if let Some(pending) = state.pending_transaction.as_ref() {
                let chain = self
                    .loader
                    .inheritance_chain_checked(&pending.target_profile)
                    .map_err(|e| {
                        let msg = format!(
                            "Refusing to save profile '{}' because pending profile '{}' inheritance chain cannot be verified: {:#}",
                            profile_name, pending.target_profile, e
                        );
                        audit_early_fail(&mgr, msg.clone());
                        fdo::Error::Failed(msg)
                    })?;
                protected.extend(chain);
            }
            if protected.iter().any(|n| n == &profile_name) {
                let msg = format!(
                    "Refusing to overwrite profile '{}': it is the active or pending profile or one of its parents; save under a new name",
                    profile_name
                );
                audit_early_fail(&mgr, msg.clone());
                return Err(fdo::Error::Failed(msg));
            }

            // N1: resolve signature target, signing key, and dry-run signature allowance BEFORE
            // writing the profile so no post-write error can bypass `safe_target.rollback_if_unchanged(...)`.
            let priv_p = self.cfg.etc_root.join("secure-profiled/signing.key");
            let precomputed_sig = if sign_after_save {
                crate::signing::load_signing_key(&priv_p).map_err(|e| {
                    let msg = format!(
                        "Refusing to save profile with sign_after_save=true because signing key cannot be loaded: {:#}",
                        e
                    );
                    audit_early_fail(&mgr, msg.clone());
                    fdo::Error::Failed(msg)
                })?;
                let target_sig = detached_sig_target_strict(
                    &target_path,
                    &self.cfg.profiles_dir,
                    &self.cfg.signatures_dir,
                )
                .map_err(|e| {
                    let msg = format!("{e:#}");
                    audit_early_fail(&mgr, msg.clone());
                    fdo::Error::Failed(msg)
                })?;
                if let Err(err) = self.ensure_dry_run_output_allowed("Signature", &target_sig) {
                    audit_early_fail(&mgr, err.to_string());
                    return Err(err);
                }
                let create_sig_parents =
                    should_create_sig_parents_checked(&target_sig, &self.cfg.signatures_dir)
                        .map_err(|e| {
                            let msg = format!("{e:#}");
                            audit_early_fail(&mgr, msg.clone());
                            fdo::Error::Failed(msg)
                        })?;
                Some((target_sig, create_sig_parents))
            } else {
                None
            };

            // R9: use descriptor-pinned, 4 MiB-bounded backup read and atomic write/rollback.
            let safe_target = SafeDirectFileTarget::open(&target_path, self.cfg.dry_run_root_opt())
                .map_err(|e| {
                    let msg = format!(
                        "Failed preparing safe write target '{}': {:#}",
                        target_path.display(),
                        e
                    );
                    audit_early_fail(&mgr, msg.clone());
                    fdo::Error::Failed(msg)
                })?;
            let previous_snapshot = safe_target.read_existing().map_err(|e| {
                let msg = format!(
                    "Failed reading existing profile '{}': {:#}",
                    target_path.display(),
                    e
                );
                audit_early_fail(&mgr, msg.clone());
                fdo::Error::Failed(msg)
            })?;
            // F-01 / F-03: prepare and snapshot the signature target BEFORE mutating the profile
            // so profile + signature share one joint rollback transaction (using the same pinned
            // parent FD for local sidecars in both live and dry-run modes).
            let prepared_sig_tx = match precomputed_sig {
                Some((target_sig, create_sig_parents)) => {
                    let sig_target = if target_sig == sig_path_for(&target_path) {
                        safe_target.sibling_target(target_sig.clone())
                    } else if create_sig_parents {
                        SafeDirectFileTarget::open(&target_sig, self.cfg.dry_run_root_opt())
                    } else {
                        SafeDirectFileTarget::open_existing_parent(
                            &target_sig,
                            self.cfg.dry_run_root_opt(),
                        )
                    }
                    .map_err(|e| {
                        let msg = format!(
                            "Failed preparing safe signature target '{}': {:#}",
                            target_sig.display(),
                            e
                        );
                        audit_early_fail(&mgr, msg.clone());
                        fdo::Error::Failed(msg)
                    })?;
                    let previous_sig = sig_target.read_existing().map_err(|e| {
                        let msg = format!(
                            "Failed reading existing signature '{}': {:#}",
                            target_sig.display(),
                            e
                        );
                        audit_early_fail(&mgr, msg.clone());
                        fdo::Error::Failed(msg)
                    })?;
                    Some((target_sig, sig_target, previous_sig))
                }
                None => None,
            };
            let write_mode = previous_snapshot
                .as_ref()
                .map(|prev| prev.mode & 0o777)
                .unwrap_or(0o644);
            let written_profile_id = safe_target
                .atomic_write_with_rollback_tracked(
                    toml_content.as_bytes(),
                    write_mode,
                    None,
                    previous_snapshot.as_ref(),
                )
                .map_err(|e| {
                    let msg = format!("{e:#}");
                    mgr.audit_logger().append(
                        &actor,
                        "wizard_save",
                        &profile_name,
                        None,
                        "failed",
                        Some(format!("Profile write failed: {}", msg)),
                    );
                    fdo::Error::Failed(msg)
                })?;

            if !self.cfg.dry_run_mode {
                LiveSystemOps::default().restorecon(&target_path).await;
            }

            if let Some((target_sig, sig_target, previous_sig)) = prepared_sig_tx {
                let loaded = safe_target.read_existing().and_then(|snap_opt| {
                    let Some(snap) = snap_opt else {
                        anyhow::bail!(
                            "Written profile '{}' disappeared before signing",
                            target_path.display()
                        );
                    };
                    if (snap.dev, snap.ino) != written_profile_id {
                        anyhow::bail!(
                            "On-disk leaf identity (dev/ino) at '{}' changed before signing",
                            target_path.display()
                        );
                    }
                    if snap.content != toml_content.as_bytes() {
                        anyhow::bail!(
                            "On-disk content at '{}' changed before signing",
                            target_path.display()
                        );
                    }
                    SignatureContext::profile(&profile_name).map(|context| {
                        LoadedSignedFile::new(
                            target_path.clone(),
                            toml_content.as_bytes().to_vec(),
                            context,
                        )
                    })
                });
                let sig_path = match loaded.and_then(|l| {
                    #[cfg(test)]
                    if let Some(action) = dbus_test_hooks::take_sig_replace(&profile_name) {
                        action(&target_sig);
                    }
                    #[cfg(test)]
                    {
                        if let Some(double_fault) =
                            dbus_test_hooks::take_fail_next_sig_sync(&profile_name)
                        {
                            if double_fault {
                                return crate::signing::sign_loaded_file_into_target_with_hooks(
                                    &l,
                                    &priv_p,
                                    &sig_target,
                                    &target_sig,
                                    previous_sig.as_ref(),
                                    |_| {
                                        anyhow::bail!(
                                            "injected D-Bus post-rename signature sync error"
                                        )
                                    },
                                    |_| {
                                        anyhow::bail!(
                                            "injected D-Bus signature rollback sync error"
                                        )
                                    },
                                )
                                .map(|(p, _)| p);
                            }
                            return crate::signing::sign_loaded_file_into_target_with_sync_hook(
                                &l,
                                &priv_p,
                                &sig_target,
                                &target_sig,
                                previous_sig.as_ref(),
                                |_| {
                                    anyhow::bail!("injected D-Bus post-rename signature sync error")
                                },
                            )
                            .map(|(p, _)| p);
                        }
                    }
                    sign_loaded_file_into_target_with_previous(
                        &l,
                        &priv_p,
                        &sig_target,
                        &target_sig,
                        previous_sig.as_ref(),
                    )
                    .map(|(p, _)| p)
                }) {
                    Ok(p) => p,
                    Err(e) => {
                        let sig_rollback_failed = e.chain().any(|cause| {
                            cause
                                .downcast_ref::<crate::backends::PostRenameRollbackFailed>()
                                .is_some()
                        });
                        let sig_pre_rename_conflict = e.chain().any(|cause| {
                            cause
                                .downcast_ref::<crate::backends::PreRenameLeafConflict>()
                                .is_some()
                        });
                        let revert_err = safe_target
                            .rollback_if_unchanged(
                                previous_snapshot.as_ref(),
                                Some(written_profile_id),
                            )
                            .err();
                        let (audit_detail, err_msg) = match (
                            sig_rollback_failed,
                            sig_pre_rename_conflict,
                            revert_err,
                        ) {
                            (false, false, None) => (
                                format!(
                                    "Signing failed after profile write (profile reverted; signature state may differ — manual inspection required): {:#}",
                                    e
                                ),
                                format!(
                                    "Signing failed; profile write reverted (verify signature state): {:#}",
                                    e
                                ),
                            ),
                            (false, true, None) => (
                                format!(
                                    "Signing failed due to concurrent signature conflict before rename (profile reverted; signature was NOT overwritten and may differ from previous snapshot — manual inspection required): {:#}",
                                    e
                                ),
                                format!(
                                    "Signing failed due to concurrent signature conflict (profile {} reverted; signature changed externally and was not reverted — manual inspection required): {:#}",
                                    target_path.display(),
                                    e
                                ),
                            ),
                            (true, _, None) => (
                                format!(
                                    "Signing failed AND signature rollback failed (profile reverted, signature state may be inconsistent — manual inspection required): {:#}",
                                    e
                                ),
                                format!(
                                    "Signing failed AND signature rollback failed (profile {} reverted, signature state may be inconsistent — manual inspection required): {:#}",
                                    target_path.display(),
                                    e
                                ),
                            ),
                            (_, _, Some(re)) => (
                                format!(
                                    "Signing failed after save AND profile revert failed (manual inspection required): {:#}; revert error: {:#}",
                                    e, re
                                ),
                                format!(
                                    "Signing failed ({:#}) AND reverting {} failed (manual inspection required): {:#}",
                                    e,
                                    target_path.display(),
                                    re
                                ),
                            ),
                        };
                        mgr.audit_logger().append(
                            &actor,
                            "wizard_save",
                            &profile_name,
                            None,
                            "failed",
                            Some(audit_detail),
                        );
                        return Err(fdo::Error::Failed(err_msg));
                    }
                };
                if !self.cfg.dry_run_mode {
                    LiveSystemOps::default().restorecon(&sig_path).await;
                }
                signed_note = format!(" (signed -> {})", sig_path.display());
            } else {
                let stale_sig = sig_path_for(&target_path);
                // F-03 / audit: check with `symlink_metadata` (not `exists()` which follows
                // symlinks and misses dangling `.sig` symlinks) and NEVER log a `"success"` audit
                // if removing a stale signature fails!
                let stale_present = match std::fs::symlink_metadata(&stale_sig) {
                    Ok(_) => true,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                    Err(e) => {
                        let msg = format!(
                            "Saved unsigned profile {}, but checking stale signature {} failed (manual inspection required): {}",
                            target_path.display(),
                            stale_sig.display(),
                            e
                        );
                        mgr.audit_logger().append(
                            &actor,
                            "wizard_save",
                            &profile_name,
                            None,
                            "failed",
                            Some(msg.clone()),
                        );
                        return Err(fdo::Error::Failed(msg));
                    }
                };
                if stale_present {
                    if let Err(e) = crate::dry_run::remove_file_with_root(
                        self.cfg.dry_run_root_opt(),
                        &stale_sig,
                    ) {
                        if !e.chain().any(|cause| {
                            cause
                                .downcast_ref::<std::io::Error>()
                                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                        }) {
                            let msg = format!(
                                "Saved unsigned profile {}, but removing stale signature {} failed (manual inspection required): {:#}",
                                target_path.display(),
                                stale_sig.display(),
                                e
                            );
                            warn!(path = %stale_sig.display(), "{}", msg);
                            mgr.audit_logger().append(
                                &actor,
                                "wizard_save",
                                &profile_name,
                                None,
                                "failed",
                                Some(msg.clone()),
                            );
                            return Err(fdo::Error::Failed(msg));
                        }
                    }
                }
            }

            mgr.audit_logger().append(
                &actor,
                "wizard_save",
                &profile_name,
                None,
                "success",
                Some(format!("Saved {}{}", target_path.display(), signed_note)),
            );
        }

        self.invalidate_read_caches().await;
        self.emit_tx_event("profile_saved").await;
        Ok(target_path.to_string_lossy().to_string())
    }
}

#[interface(name = "io.github.namar66.SecureProfile1.Manager")]
impl SecureProfileService {
    #[zbus(property(emits_changed_signal = "false"))]
    async fn active_profile(&self) -> String {
        let mgr = self.tx_manager.read().await;
        mgr.load_state()
            .ok()
            .and_then(|s| s.active_profile)
            .unwrap_or_default()
    }

    #[zbus(property(emits_changed_signal = "false"))]
    async fn pending_transaction_id(&self) -> String {
        let mgr = self.tx_manager.read().await;
        mgr.load_state()
            .ok()
            .and_then(|s| s.pending_transaction)
            .map(|p| p.transaction_id)
            .unwrap_or_default()
    }

    #[zbus(signal)]
    async fn drift_detected(emitter: &SignalEmitter<'_>, drift_count: u32) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn transaction_event(emitter: &SignalEmitter<'_>, event: &str) -> zbus::Result<()>;

    pub async fn get_sysctl_catalog(&self, #[zbus(header)] hdr: Header<'_>) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_READ, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let catalog = crate::sysctl_catalog::sysctl_catalog();
        serde_json::to_string_pretty(&catalog).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    pub async fn list_profiles(&self, #[zbus(header)] hdr: Header<'_>) -> fdo::Result<Vec<String>> {
        self.list_profiles_with_interaction(hdr, false).await
    }

    pub async fn list_profiles_interactive(
        &self,
        #[zbus(header)] hdr: Header<'_>,
    ) -> fdo::Result<Vec<String>> {
        self.list_profiles_with_interaction(hdr, true).await
    }

    pub async fn get_capabilities(&self, #[zbus(header)] hdr: Header<'_>) -> fdo::Result<String> {
        self.get_capabilities_with_interaction(hdr, false).await
    }

    pub async fn get_capabilities_interactive(
        &self,
        #[zbus(header)] hdr: Header<'_>,
    ) -> fdo::Result<String> {
        self.get_capabilities_with_interaction(hdr, true).await
    }

    pub async fn get_status(&self, #[zbus(header)] hdr: Header<'_>) -> fdo::Result<String> {
        self.get_status_with_interaction(hdr, false).await
    }

    pub async fn get_status_interactive(
        &self,
        #[zbus(header)] hdr: Header<'_>,
    ) -> fdo::Result<String> {
        self.get_status_with_interaction(hdr, true).await
    }

    pub async fn get_history(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        since_secs: u64,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_AUDIT, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let mgr = self.tx_manager.read().await;
        let since_opt = if since_secs > 0 {
            Some(since_secs)
        } else {
            None
        };
        let entries = mgr
            .read_audit_history(since_opt)
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        serde_json::to_string_pretty(&entries).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    pub async fn get_posture(&self, #[zbus(header)] hdr: Header<'_>) -> fdo::Result<String> {
        self.get_posture_with_interaction(hdr, true).await
    }

    pub async fn get_posture_quiet(&self, #[zbus(header)] hdr: Header<'_>) -> fdo::Result<String> {
        self.get_posture_with_interaction(hdr, false).await
    }

    pub async fn diff(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_name: String,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_READ, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let (profile, _, _) = self
            .loader
            .load_resolved(&profile_name)
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        let mgr = self.tx_manager.read().await;
        let items = mgr
            .diff(&profile)
            .await
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        serde_json::to_string_pretty(&items).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    pub async fn repair_scan(&self, #[zbus(header)] hdr: Header<'_>) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_AUDIT, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let mut cache = self.last_repair_scan.lock().await;
        if let Some((ts, ref cached_json)) = *cache {
            if ts.elapsed() < MANUAL_REPAIR_SCAN_COOLDOWN {
                return Ok(cached_json.clone());
            }
        }
        let mgr = self.tx_manager.read().await;
        let paths = SystemPaths::live(
            self.cfg.state_dir.clone(),
            self.cfg.run_root.clone(),
            self.cfg.etc_root.clone(),
            self.cfg.dry_run_root.clone(),
            self.cfg.dry_run_mode,
        );
        let report = run_repair(&self.cfg, &mgr, &paths, &RepairOptions::default())
            .await
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        let rendered =
            serde_json::to_string_pretty(&report).map_err(|e| fdo::Error::Failed(e.to_string()))?;
        *cache = Some((std::time::Instant::now(), rendered.clone()));
        Ok(rendered)
    }

    pub async fn audit(&self, #[zbus(header)] hdr: Header<'_>) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_AUDIT, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let mgr = self.tx_manager.read().await;
        let state = mgr
            .load_state()
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        let Some(active) = state.active_profile else {
            return Err(fdo::Error::Failed("No active profile to audit".to_string()));
        };
        let (profile, _, _) = self
            .loader
            .load_resolved(&active)
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        let items = mgr
            .audit(&profile)
            .await
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        serde_json::to_string_pretty(&items).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    pub async fn trigger_drift_check(&self, #[zbus(header)] hdr: Header<'_>) -> fdo::Result<u32> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_AUDIT, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        {
            let last = self.last_manual_drift_check.lock().await;
            if let Some(prev) = *last {
                if prev.elapsed() < MANUAL_DRIFT_CHECK_COOLDOWN {
                    let has_drift = self.last_drift_fingerprint.lock().await.is_some();
                    return Ok(u32::from(has_drift));
                }
            }
        }
        self.check_runtime_drift_once()
            .await
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        *self.last_manual_drift_check.lock().await = Some(std::time::Instant::now());
        let has_drift = self.last_drift_fingerprint.lock().await.is_some();
        Ok(u32::from(has_drift))
    }

    pub async fn generate_keypair(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        private_key_path: String,
        public_key_path: String,
    ) -> fdo::Result<String> {
        self.ensure_persistent_mutation_allowed()?;
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_MANAGE_KEYS, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let default_priv_dir = self.cfg.etc_root.join("secure-profiled");
        let priv_p = if private_key_path.is_empty() {
            default_priv_dir.join("signing.key")
        } else {
            let p = PathBuf::from(private_key_path);
            check_key_parent_confined(&p, default_priv_dir.as_path(), "Private key", true)?;
            p
        };
        let pub_p = if public_key_path.is_empty() {
            self.cfg.trusted_keys_dir.join("local-admin.pub")
        } else {
            let p = PathBuf::from(public_key_path);
            check_key_parent_confined(&p, self.cfg.trusted_keys_dir.as_path(), "Public key", true)?;
            p
        };
        self.ensure_dry_run_output_allowed("Private key", &priv_p)?;
        self.ensure_dry_run_output_allowed("Public key", &pub_p)?;
        let actor = self.caller_actor(&hdr).await?;
        let fp = {
            let _mut_guard = self.mutation_lock.lock().await;
            let fp = generate_keypair_with_root(&priv_p, &pub_p, self.cfg.dry_run_root_opt())
                .map_err(|e| fdo::Error::Failed(e.to_string()))?;
            self.tx_manager.read().await.audit_logger().append(
                &actor,
                "keygen",
                "<keys>",
                None,
                "success",
                Some(format!("Generated keypair {}", fp)),
            );
            fp
        };
        self.invalidate_read_caches().await;
        Ok(fp)
    }

    pub async fn sign_profile(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_or_path: String,
        private_key_path: String,
    ) -> fdo::Result<String> {
        self.ensure_persistent_mutation_allowed()?;
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            if let Err(e) =
                check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_SIGN, true)
                    .await
            {
                let actor = self.best_effort_caller_actor(&hdr).await;
                self.tx_manager.read().await.audit_logger().append(
                    &actor,
                    "sign",
                    &profile_or_path,
                    None,
                    "denied",
                    Some(format!("Polkit authorization denied: {:#}", e)),
                );
                return Err(fdo::Error::AccessDenied(format!("{e:#}")));
            }
        }
        let default_priv_dir = self.cfg.etc_root.join("secure-profiled");
        let priv_p = if private_key_path.is_empty() {
            default_priv_dir.join("signing.key")
        } else {
            let p = PathBuf::from(private_key_path);
            if let Err(err) =
                check_key_parent_confined(&p, default_priv_dir.as_path(), "Private key", false)
            {
                let actor = self.best_effort_caller_actor(&hdr).await;
                self.tx_manager.read().await.audit_logger().append(
                    &actor,
                    "sign",
                    &profile_or_path,
                    None,
                    "failed",
                    Some(format!("Signing key path rejected: {}", err)),
                );
                return Err(err);
            }
            p
        };
        let actor = self.caller_actor(&hdr).await?;
        let sig_path = {
            let _mut_guard = self.mutation_lock.lock().await;
            let (sig_path, loaded) = match self.sign_profile_core(&profile_or_path, &priv_p) {
                Ok(ok) => ok,
                Err(err) => {
                    self.tx_manager.read().await.audit_logger().append(
                        &actor,
                        "sign",
                        &profile_or_path,
                        None,
                        "failed",
                        Some(format!("Signing failed: {}", err)),
                    );
                    return Err(err);
                }
            };
            if !self.cfg.dry_run_mode {
                LiveSystemOps::default().restorecon(&sig_path).await;
            }
            self.tx_manager.read().await.audit_logger().append(
                &actor,
                "sign",
                &loaded.context.target_profile,
                None,
                "success",
                Some(format!(
                    "Signed ({}) -> {}",
                    loaded.context,
                    sig_path.display()
                )),
            );
            sig_path
        };
        self.invalidate_read_caches().await;
        Ok(sig_path.to_string_lossy().to_string())
    }

    pub async fn suggest_wizard_profile(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        spec_json: String,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_WIZARD, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let spec: WizardSpec = serde_json::from_str(&spec_json)
            .map_err(|e| fdo::Error::InvalidArgs(format!("Invalid wizard spec JSON: {}", e)))?;
        if spec.test_cmd.is_some() {
            return Err(fdo::Error::InvalidArgs(
                "test_cmd is not accepted over D-Bus; use 'secureprofilectl --offline wizard'"
                    .to_string(),
            ));
        }
        if spec.probe_units && !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_APPLY, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let paths = SystemPaths::live(
            self.cfg.state_dir.clone(),
            self.cfg.run_root.clone(),
            self.cfg.etc_root.clone(),
            self.cfg.dry_run_root.clone(),
            self.cfg.dry_run_mode,
        );
        let res = {
            let _mut_guard = if spec.probe_units {
                Some(self.mutation_lock.lock().await)
            } else {
                None
            };
            build_wizard_profile(&self.cfg, &paths, &spec).await
        };
        if spec.probe_units {
            self.invalidate_read_caches().await;
        }
        let report = res.map_err(|e| fdo::Error::Failed(e.to_string()))?;
        serde_json::to_string_pretty(&report).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    pub async fn review_profile(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_name: String,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_APPLY, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let (profile, _, _) = self
            .loader
            .load_resolved(&profile_name)
            .map_err(|e| fdo::Error::InvalidArgs(format!("Failed to load profile: {e}")))?;
        let selections = one_way_sysctl_targets_for_profile(&profile);
        serde_json::to_string_pretty(&selections).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    pub async fn review_custom_profile(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_name: String,
        toml_content: String,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_WIZARD, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let selections = review_profile_toml(&self.loader, &profile_name, &toml_content)
            .map_err(|e| fdo::Error::InvalidArgs(format!("{e:#}")))?;
        serde_json::to_string_pretty(&selections).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    /// Read-only daemon-side preflight for online `wizard` saves (F-04): validates Polkit
    /// authorization, profile name, vendor shadow, active/pending inheritance-chain protection,
    /// dry-run output allowance, daemon signing key (when `sign_after_save`), and read-only
    /// filesystem safety on the daemon's OWN `etc_profiles_dir` target BEFORE the client performs
    /// `build_wizard_profile()` / `--probe-units` side effects.
    pub async fn preflight_custom_profile_save(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_name: String,
        sign_after_save: bool,
    ) -> fdo::Result<String> {
        self.ensure_persistent_mutation_allowed()?;
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            let required_action = if sign_after_save {
                POLKIT_ACTION_SIGN
            } else {
                POLKIT_ACTION_WIZARD
            };
            if let Err(e) =
                check_bus_caller_authorized(self.bus_conn()?, sender, required_action, true).await
            {
                let actor = self.best_effort_caller_actor(&hdr).await;
                self.tx_manager.read().await.audit_logger().append(
                    &actor,
                    "wizard_preflight",
                    &profile_name,
                    None,
                    "denied",
                    Some(format!("Polkit authorization denied: {:#}", e)),
                );
                return Err(fdo::Error::AccessDenied(format!("{e:#}")));
            }
        }
        ProfileLoader::validate_profile_name(&profile_name)
            .map_err(|e| fdo::Error::InvalidArgs(format!("{e:#}")))?;
        check_vendor_profile_not_present(&self.cfg.profiles_dir, &profile_name)?;
        let target_path = self
            .cfg
            .etc_profiles_dir
            .join(format!("{}.toml", profile_name));
        self.ensure_dry_run_output_allowed("Profile", &target_path)?;

        let mgr = self.tx_manager.read().await;
        let state = mgr.load_state().map_err(|e| {
            fdo::Error::Failed(format!(
                "Refusing to save profile because transaction state cannot be verified: {:#}",
                e
            ))
        })?;
        let mut protected: Vec<String> = Vec::new();
        if let Some(active) = state.active_profile.as_deref() {
            let chain = self.loader.inheritance_chain_checked(active).map_err(|e| {
                fdo::Error::Failed(format!(
                    "Refusing to save profile '{}' because active profile '{}' inheritance chain cannot be verified: {:#}",
                    profile_name, active, e
                ))
            })?;
            protected.extend(chain);
        }
        if let Some(pending) = state.pending_transaction.as_ref() {
            let chain = self
                .loader
                .inheritance_chain_checked(&pending.target_profile)
                .map_err(|e| {
                    fdo::Error::Failed(format!(
                        "Refusing to save profile '{}' because pending profile '{}' inheritance chain cannot be verified: {:#}",
                        profile_name, pending.target_profile, e
                    ))
                })?;
            protected.extend(chain);
        }
        if protected.iter().any(|n| n == &profile_name) {
            return Err(fdo::Error::Failed(format!(
                "Refusing to overwrite profile '{}': it is the active or pending profile or one of its parents; save under a new name",
                profile_name
            )));
        }

        if sign_after_save {
            let priv_p = self.cfg.etc_root.join("secure-profiled/signing.key");
            crate::signing::load_signing_key(&priv_p).map_err(|e| {
                fdo::Error::Failed(format!(
                    "Refusing to save profile with sign_after_save=true because signing key cannot be loaded: {:#}",
                    e
                ))
            })?;
            let target_sig = detached_sig_target_strict(
                &target_path,
                &self.cfg.profiles_dir,
                &self.cfg.signatures_dir,
            )
            .map_err(|e| fdo::Error::Failed(format!("{e:#}")))?;
            self.ensure_dry_run_output_allowed("Signature", &target_sig)?;
            SafeDirectFileTarget::preflight_readonly_or_open_existing(
                &target_sig,
                self.cfg.dry_run_root_opt(),
            )
            .map_err(|e| {
                fdo::Error::Failed(format!(
                    "Daemon signature target '{}' failed filesystem preflight: {:#}",
                    target_sig.display(),
                    e
                ))
            })?;
        }

        SafeDirectFileTarget::preflight_readonly_or_open_existing(
            &target_path,
            self.cfg.dry_run_root_opt(),
        )
        .map_err(|e| {
            fdo::Error::Failed(format!(
                "Daemon profile target '{}' failed filesystem preflight: {:#}",
                target_path.display(),
                e
            ))
        })?;

        Ok(target_path.to_string_lossy().to_string())
    }

    pub async fn save_custom_profile(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_name: String,
        toml_content: String,
        sign_after_save: bool,
    ) -> fdo::Result<String> {
        self.save_custom_profile_impl(hdr, profile_name, toml_content, sign_after_save, false)
            .await
    }

    pub async fn save_custom_profile_with_one_way_acknowledgment(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_name: String,
        toml_content: String,
        sign_after_save: bool,
        one_way_acknowledged: bool,
    ) -> fdo::Result<String> {
        self.save_custom_profile_impl(
            hdr,
            profile_name,
            toml_content,
            sign_after_save,
            one_way_acknowledged,
        )
        .await
    }

    async fn save_custom_profile_impl(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_name: String,
        toml_content: String,
        sign_after_save: bool,
        one_way_acknowledged: bool,
    ) -> fdo::Result<String> {
        self.ensure_persistent_mutation_allowed()?;
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            let required_action = if sign_after_save {
                POLKIT_ACTION_SIGN
            } else {
                POLKIT_ACTION_WIZARD
            };
            if let Err(e) =
                check_bus_caller_authorized(self.bus_conn()?, sender, required_action, true).await
            {
                let actor = self.best_effort_caller_actor(&hdr).await;
                self.tx_manager.read().await.audit_logger().append(
                    &actor,
                    "wizard_save",
                    &profile_name,
                    None,
                    "denied",
                    Some(format!("Polkit authorization denied: {:#}", e)),
                );
                return Err(fdo::Error::AccessDenied(format!("{e:#}")));
            }
        }
        let actor = self.caller_actor(&hdr).await?;
        self.save_custom_profile_core(
            actor,
            profile_name,
            toml_content,
            sign_after_save,
            one_way_acknowledged,
        )
        .await
    }

    pub async fn apply_profile(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_name: String,
        timeout_secs: u64,
    ) -> fdo::Result<String> {
        self.apply_profile_impl(hdr, profile_name, timeout_secs, false)
            .await
    }

    pub async fn apply_profile_with_one_way_acknowledgment(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_name: String,
        timeout_secs: u64,
        one_way_acknowledged: bool,
    ) -> fdo::Result<String> {
        self.apply_profile_impl(hdr, profile_name, timeout_secs, one_way_acknowledged)
            .await
    }

    async fn apply_profile_impl(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_name: String,
        timeout_secs: u64,
        one_way_acknowledged: bool,
    ) -> fdo::Result<String> {
        self.ensure_persistent_mutation_allowed()?;
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_APPLY, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }

        let timeout_opt = if timeout_secs > 0 {
            Some(timeout_secs)
        } else {
            None
        };

        let actor = self.caller_actor(&hdr).await?;
        let result = {
            let _mut_guard = self.mutation_lock.lock().await;
            let (profile, canonical_toml, sha256) = self
                .loader
                .load_resolved(&profile_name)
                .map_err(|e| fdo::Error::Failed(e.to_string()))?;
            let one_way_selections = one_way_sysctl_targets_for_profile(&profile);
            if !one_way_selections.is_empty() && !one_way_acknowledged {
                let values = one_way_selections
                    .iter()
                    .map(|selection| format!("{}={}", selection.key, selection.value))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(fdo::Error::InvalidArgs(format!(
                    "Profile contains one-way sysctl values ({values}); explicit one-way acknowledgment is required"
                )));
            }
            let mgr = self.tx_manager.read().await;
            mgr.begin_apply_with_actor(&profile, &canonical_toml, sha256, timeout_opt, &actor)
                .await
        };

        self.invalidate_read_caches().await;

        let pending = result.map_err(|e| fdo::Error::Failed(e.to_string()))?;
        self.emit_tx_event("applied").await;
        Ok(pending.transaction_id)
    }

    pub async fn confirm(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        expected_tx_id: String,
    ) -> fdo::Result<String> {
        self.ensure_persistent_mutation_allowed()?;
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_CONFIRM, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }

        let expected = if expected_tx_id.is_empty() {
            None
        } else {
            Some(expected_tx_id.as_str())
        };

        let actor = self.caller_actor(&hdr).await?;
        let result = {
            let _mut_guard = self.mutation_lock.lock().await;
            let mgr = self.tx_manager.read().await;
            mgr.confirm_with_actor(expected, &actor).await
        };

        self.invalidate_read_caches().await;
        self.sync_facts_file().await;

        let active = result.map_err(|e| fdo::Error::Failed(e.to_string()))?;
        *self.last_drift_fingerprint.lock().await = None;
        self.emit_tx_event("confirmed").await;
        Ok(active)
    }

    pub async fn rollback(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        expected_tx_id: String,
    ) -> fdo::Result<String> {
        self.ensure_persistent_mutation_allowed()?;
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_ROLLBACK, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }

        let expected = if expected_tx_id.is_empty() {
            None
        } else {
            Some(expected_tx_id.as_str())
        };

        let actor = self.caller_actor(&hdr).await?;
        let result = {
            let _mut_guard = self.mutation_lock.lock().await;
            let mgr = self.tx_manager.read().await;
            mgr.rollback_with_actor(expected, &actor).await
        };

        self.invalidate_read_caches().await;
        self.sync_facts_file().await;

        let tx_id = result.map_err(|e| fdo::Error::Failed(e.to_string()))?;
        *self.last_drift_fingerprint.lock().await = None;
        self.emit_tx_event("rolled_back").await;
        Ok(tx_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn key_parent_validation_allows_existing_matching_directory() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("signing.key");
        check_key_parent_confined(&path, temp.path(), "Private key", false).unwrap();
    }

    #[test]
    fn key_parent_validation_rejects_parent_components() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("child").join("..").join("signing.key");
        let error =
            check_key_parent_confined(&path, temp.path(), "Private key", false).unwrap_err();
        assert!(error.to_string().contains("must not contain '.' or '..'"));
    }

    #[test]
    fn key_parent_validation_fails_closed_on_canonicalize_errors() {
        let expected = Path::new("/managed");
        let path = expected.join("signing.key");
        let canonicalize = |_: &Path| -> std::io::Result<PathBuf> {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "simulated denial",
            ))
        };

        for allow_missing_dir in [false, true] {
            let error = check_key_parent_confined_with(
                &path,
                expected,
                "Private key",
                allow_missing_dir,
                &canonicalize,
            )
            .unwrap_err();
            assert!(error.to_string().contains("resolve without errors"));
            assert!(error.to_string().contains("simulated denial"));
        }
    }

    #[test]
    fn key_parent_validation_allows_missing_dirs_only_for_initial_keygen() {
        let expected = Path::new("/managed");
        let path = expected.join("signing.key");
        let not_found = |_: &Path| -> std::io::Result<PathBuf> {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "simulated missing directory",
            ))
        };
        assert!(
            check_key_parent_confined_with(&path, expected, "Private key", true, &not_found,)
                .is_ok()
        );
        assert!(
            check_key_parent_confined_with(&path, expected, "Private key", false, &not_found,)
                .is_err()
        );
    }

    #[tokio::test]
    async fn f03_dbus_save_custom_profile_post_rename_sig_sync_failure_rolls_back_profile_and_sig()
    {
        use crate::dry_run::DryRunRoot;
        use crate::signing::{generate_keypair, sign_profile_file, SignaturePolicy};
        use crate::{build_loader, build_tx_manager};
        use std::os::unix::fs::PermissionsExt;
        use std::sync::OnceLock;

        let tmp = TempDir::new().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let _dry = DryRunRoot::create(tmp.path()).unwrap();
        let root = tmp.path();

        let vendor_dir = root.join("vendor");
        let etc_root = root.join("etc");
        let sp_etc = etc_root.join("secure-profiled");
        let etc_prof = sp_etc.join("profiles");
        let sigs_dir = sp_etc.join("signatures");
        let trusted_keys = sp_etc.join("trusted-keys.d");
        let vendor_keys = root.join("vendor-keys");
        let state_dir = root.join("state");
        let run_root = root.join("run");
        for d in [
            &vendor_dir,
            &etc_prof,
            &sigs_dir,
            &trusted_keys,
            &vendor_keys,
            &state_dir,
            &run_root,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let priv_key = sp_etc.join("signing.key");
        let pub_key = trusted_keys.join("admin.pub");
        generate_keypair(&priv_key, &pub_key).unwrap();

        let cfg = AppConfig {
            profiles_dir: vendor_dir,
            etc_profiles_dir: etc_prof.clone(),
            signatures_dir: sigs_dir,
            trusted_keys_dir: trusted_keys,
            vendor_trusted_keys_dir: vendor_keys,
            state_dir: state_dir.clone(),
            run_root,
            etc_root,
            dry_run_root: root.to_path_buf(),
            dry_run_mode: true,
            signature_policy: SignaturePolicy::Off,
            ..AppConfig::default()
        };
        let svc = SecureProfileService::new(
            Arc::new(OnceLock::new()),
            true,
            cfg.clone(),
            build_loader(&cfg),
            Arc::new(RwLock::new(build_tx_manager(&cfg))),
        );
        let msg = zbus::message::Message::method_call(OBJECT_PATH, "SaveCustomProfile")
            .build(&())
            .unwrap();
        let hdr = msg.header();

        // 1. Pre-existing profile (0640) + pre-existing signature:
        //    Post-rename signature parent sync failure MUST revert BOTH profile AND signature!
        let exist_prof = etc_prof.join("tx-exist.toml");
        let exist_sig = sig_path_for(&exist_prof);
        let orig_toml = "[meta]\nname = \"tx-exist\"\ndescription = \"orig\"\n";
        std::fs::write(&exist_prof, orig_toml).unwrap();
        std::fs::set_permissions(&exist_prof, std::fs::Permissions::from_mode(0o640)).unwrap();
        sign_profile_file(&exist_prof, &priv_key).unwrap();
        let orig_sig_bytes = std::fs::read(&exist_sig).unwrap();

        dbus_test_hooks::arm_fail_next_sig_sync("tx-exist");
        let err_exist = svc
            .save_custom_profile(
                hdr.clone(),
                "tx-exist".to_string(),
                "[meta]\nname = \"tx-exist\"\ndescription = \"mutated\"\n".to_string(),
                true,
            )
            .await
            .expect_err("F-03: post-rename D-Bus signature sync failure must fail");
        assert!(
            format!("{err_exist:#}").contains("profile write reverted"),
            "unexpected error: {err_exist:#}"
        );
        assert_eq!(std::fs::read_to_string(&exist_prof).unwrap(), orig_toml);
        assert_eq!(
            std::fs::metadata(&exist_prof).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(
            std::fs::read(&exist_sig).unwrap(),
            orig_sig_bytes,
            "F-03: previous signature must be cleanly restored on post-rename signature sync failure"
        );

        // 2. Brand-new profile + brand-new signature:
        //    Post-rename signature parent sync failure MUST unlink BOTH profile AND signature!
        let fresh_prof = etc_prof.join("tx-fresh.toml");
        let fresh_sig = sig_path_for(&fresh_prof);
        dbus_test_hooks::arm_fail_next_sig_sync("tx-fresh");
        let err_fresh = svc
            .save_custom_profile(
                hdr.clone(),
                "tx-fresh".to_string(),
                "[meta]\nname = \"tx-fresh\"\ndescription = \"new\"\n".to_string(),
                true,
            )
            .await
            .expect_err("F-03: post-rename D-Bus signature sync failure on new file must fail");
        assert!(format!("{err_fresh:#}").contains("profile write reverted"));
        assert!(!fresh_prof.exists(), "F-03: new profile must be removed");
        assert!(
            !fresh_sig.exists(),
            "F-03: new signature must be removed (no orphan sig)"
        );
        let audit_raw = std::fs::read_to_string(state_dir.join("audit.jsonl")).unwrap();
        assert!(audit_raw.contains("Signing failed after profile write (profile reverted"));
    }

    #[test]
    fn f02_live_dbus_sign_profile_core_skips_unused_broken_sig_dir_but_enforces_used_sig_dir() {
        use crate::signing::{generate_keypair, SignaturePolicy};
        use crate::{build_loader, build_tx_manager};
        use std::os::unix::fs::symlink;
        use std::sync::OnceLock;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let vendor_dir = root.join("vendor");
        let etc_root = root.join("etc");
        let sp_etc = etc_root.join("secure-profiled");
        let etc_prof = sp_etc.join("profiles");
        let real_sigs = root.join("real-sigs");
        let sym_sigs = root.join("sym-sigs");
        let trusted_keys = sp_etc.join("trusted-keys.d");
        let vendor_keys = root.join("vendor-keys");
        let state_dir = root.join("state");
        let run_root = root.join("run");
        for d in [
            &vendor_dir,
            &etc_prof,
            &real_sigs,
            &trusted_keys,
            &vendor_keys,
            &state_dir,
            &run_root,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        symlink(&real_sigs, &sym_sigs).unwrap();
        let priv_key = sp_etc.join("signing.key");
        let pub_key = trusted_keys.join("admin.pub");
        generate_keypair(&priv_key, &pub_key).unwrap();

        let etc_p = etc_prof.join("liveetc.toml");
        std::fs::write(&etc_p, "[meta]\nname = \"liveetc\"\n").unwrap();
        let vend_p = vendor_dir.join("livevend.toml");
        std::fs::write(&vend_p, "[meta]\nname = \"livevend\"\n").unwrap();

        // Live mode (`dry_run_mode: false`, `dry_run_root_opt() == None`) with symlinked `signatures_dir`:
        let cfg = AppConfig {
            profiles_dir: vendor_dir,
            etc_profiles_dir: etc_prof,
            signatures_dir: sym_sigs,
            trusted_keys_dir: trusted_keys,
            vendor_trusted_keys_dir: vendor_keys,
            state_dir,
            run_root,
            etc_root,
            dry_run_mode: false,
            signature_policy: SignaturePolicy::Enforce,
            ..AppConfig::default()
        };
        let svc = SecureProfileService::new(
            Arc::new(OnceLock::new()),
            false,
            cfg.clone(),
            build_loader(&cfg),
            Arc::new(RwLock::new(build_tx_manager(&cfg))),
        );

        // 1. Local /etc sidecar (by path AND by name): unused broken `signatures_dir` MUST NOT block!
        let (sig1, _) = svc
            .sign_profile_core(&etc_p.to_string_lossy(), &priv_key)
            .expect(
            "F-02 live D-Bus: local /etc path signing must ignore unused symlinked signatures_dir",
        );
        assert!(sig1.exists());
        let (sig2, _) = svc.sign_profile_core("liveetc", &priv_key).expect(
            "F-02 live D-Bus: local /etc name signing must ignore unused symlinked signatures_dir",
        );
        assert!(sig2.exists());

        // 2. Vendor profile targeting central `signatures_dir`: MUST fail closed on symlinked `signatures_dir`!
        let vend_err = svc.sign_profile_core("livevend", &priv_key).expect_err(
            "F-02 live D-Bus: vendor central signing must fail closed on symlinked signatures_dir",
        );
        assert!(
            format!("{vend_err:#}").contains("symlink")
                || format!("{vend_err:#}").contains("Failed opening central signature directory"),
            "unexpected error: {vend_err:#}"
        );
    }

    #[tokio::test]
    async fn f03_dbus_double_fault_signature_sync_and_rollback_failure_reports_unreverted_chain() {
        use crate::dry_run::DryRunRoot;
        use crate::signing::{generate_keypair, SignaturePolicy};
        use crate::{build_loader, build_tx_manager};
        use std::os::unix::fs::PermissionsExt;
        use std::sync::OnceLock;

        let tmp = TempDir::new().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let _dry = DryRunRoot::create(tmp.path()).unwrap();
        let root = tmp.path();

        let vendor_dir = root.join("vendor");
        let etc_root = root.join("etc");
        let sp_etc = etc_root.join("secure-profiled");
        let etc_prof = sp_etc.join("profiles");
        let sigs_dir = sp_etc.join("signatures");
        let trusted_keys = sp_etc.join("trusted-keys.d");
        let vendor_keys = root.join("vendor-keys");
        let state_dir = root.join("state");
        let run_root = root.join("run");
        for d in [
            &vendor_dir,
            &etc_prof,
            &sigs_dir,
            &trusted_keys,
            &vendor_keys,
            &state_dir,
            &run_root,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let priv_key = sp_etc.join("signing.key");
        let pub_key = trusted_keys.join("admin.pub");
        generate_keypair(&priv_key, &pub_key).unwrap();

        let cfg = AppConfig {
            profiles_dir: vendor_dir,
            etc_profiles_dir: etc_prof.clone(),
            signatures_dir: sigs_dir,
            trusted_keys_dir: trusted_keys,
            vendor_trusted_keys_dir: vendor_keys,
            state_dir: state_dir.clone(),
            run_root,
            etc_root,
            dry_run_root: root.to_path_buf(),
            dry_run_mode: true,
            signature_policy: SignaturePolicy::Off,
            ..AppConfig::default()
        };
        let svc = SecureProfileService::new(
            Arc::new(OnceLock::new()),
            true,
            cfg.clone(),
            build_loader(&cfg),
            Arc::new(RwLock::new(build_tx_manager(&cfg))),
        );
        let msg = zbus::message::Message::method_call(OBJECT_PATH, "SaveCustomProfile")
            .build(&())
            .unwrap();
        let hdr = msg.header();

        // Double fault: BOTH post-rename signature sync AND signature rollback sync fail!
        // D-Bus client error AND audit.jsonl MUST preserve the full cause chain and MUST NOT
        // claim an unqualified clean `"Signing failed after save (reverted)"`.
        // 1. Brand-new double fault: BOTH post-rename signature sync AND signature rollback sync
        //    fail! Verify full error chain, NO clean reverted claim, AND final on-disk state.
        let df_prof = etc_prof.join("double-fault.toml");
        let df_sig = sig_path_for(&df_prof);
        dbus_test_hooks::arm_fail_next_sig_sync_double_fault("double-fault");
        let err = svc
            .save_custom_profile(
                hdr.clone(),
                "double-fault".to_string(),
                "[meta]\nname = \"double-fault\"\n".to_string(),
                true,
            )
            .await
            .expect_err("F-03 double fault must fail");
        let err_str = format!("{err:#}");
        assert!(
            err_str.contains("signature rollback failed")
                && err_str.contains("manual inspection required"),
            "F-03: double fault must report failed signature rollback explicitly, got: {err_str}"
        );
        assert!(
            err_str.contains("injected D-Bus signature rollback sync error")
                && err_str.contains("injected D-Bus post-rename signature sync error"),
            "F-03: double fault must preserve full error chain, got: {err_str}"
        );
        assert!(
            !err_str.contains("Signing failed; profile write reverted"),
            "F-03: double fault must NEVER falsely claim clean reverted: {err_str}"
        );
        assert!(
            !df_prof.exists(),
            "F-03 double fault: brand-new profile must still be unlinked by profile rollback"
        );
        assert!(
            !df_sig.exists(),
            "F-03 double fault: unlinked signature stays absent even though rollback parent sync failed"
        );

        // 2. Pre-existing profile (0640) + pre-existing signature double fault:
        let df_exist = etc_prof.join("double-fault-exist.toml");
        let df_exist_sig = sig_path_for(&df_exist);
        let orig_body = "[meta]\nname = \"double-fault-exist\"\ndescription = \"orig\"\n";
        std::fs::write(&df_exist, orig_body).unwrap();
        std::fs::set_permissions(&df_exist, std::fs::Permissions::from_mode(0o640)).unwrap();
        crate::signing::sign_profile_file(&df_exist, &priv_key).unwrap();
        let orig_sig = std::fs::read(&df_exist_sig).unwrap();
        dbus_test_hooks::arm_fail_next_sig_sync_double_fault("double-fault-exist");
        let err_exist = svc
            .save_custom_profile(
                hdr,
                "double-fault-exist".to_string(),
                "[meta]\nname = \"double-fault-exist\"\ndescription = \"mutated\"\n".to_string(),
                true,
            )
            .await
            .expect_err("F-03 pre-existing double fault must fail");
        let err_exist_str = format!("{err_exist:#}");
        assert!(
            err_exist_str.contains("signature rollback failed")
                && err_exist_str.contains("manual inspection required")
                && err_exist_str.contains("injected D-Bus signature rollback sync error"),
            "unexpected pre-existing double-fault error: {err_exist_str}"
        );
        assert_eq!(std::fs::read_to_string(&df_exist).unwrap(), orig_body);
        assert_eq!(
            std::fs::metadata(&df_exist).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(std::fs::read(&df_exist_sig).unwrap(), orig_sig);

        let audit_raw = std::fs::read_to_string(state_dir.join("audit.jsonl")).unwrap();
        assert!(
            audit_raw.contains("Signing failed AND signature rollback failed")
                && audit_raw.contains("injected D-Bus signature rollback sync error"),
            "F-03: audit log must record failed signature rollback + full chain: {audit_raw}"
        );
        assert!(
            !audit_raw.contains("Signing failed after save (reverted)"),
            "F-03: audit log must NOT emit unqualified clean reverted on double fault: {audit_raw}"
        );
    }

    #[tokio::test]
    async fn f03c_dbus_joint_save_external_sig_symlink_and_dir_conflict_reports_manual_inspection()
    {
        use crate::dry_run::DryRunRoot;
        use crate::signing::{generate_keypair, sign_profile_file, SignaturePolicy};
        use crate::{build_loader, build_tx_manager};
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::sync::OnceLock;

        let tmp = TempDir::new().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let _dry = DryRunRoot::create(tmp.path()).unwrap();
        let root = tmp.path();

        let vendor_dir = root.join("vendor");
        let etc_root = root.join("etc");
        let sp_etc = etc_root.join("secure-profiled");
        let etc_prof = sp_etc.join("profiles");
        let sigs_dir = sp_etc.join("signatures");
        let trusted_keys = sp_etc.join("trusted-keys.d");
        let vendor_keys = root.join("vendor-keys");
        let state_dir = root.join("state");
        let run_root = root.join("run");
        for d in [
            &vendor_dir,
            &etc_prof,
            &sigs_dir,
            &trusted_keys,
            &vendor_keys,
            &state_dir,
            &run_root,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let priv_key = sp_etc.join("signing.key");
        let pub_key = trusted_keys.join("admin.pub");
        generate_keypair(&priv_key, &pub_key).unwrap();
        let cfg = AppConfig {
            profiles_dir: vendor_dir,
            etc_profiles_dir: etc_prof.clone(),
            signatures_dir: sigs_dir,
            trusted_keys_dir: trusted_keys,
            vendor_trusted_keys_dir: vendor_keys,
            state_dir: state_dir.clone(),
            run_root,
            etc_root,
            dry_run_root: root.to_path_buf(),
            dry_run_mode: true,
            signature_policy: SignaturePolicy::Off,
            ..AppConfig::default()
        };
        let svc = SecureProfileService::new(
            Arc::new(OnceLock::new()),
            true,
            cfg.clone(),
            build_loader(&cfg),
            Arc::new(RwLock::new(build_tx_manager(&cfg))),
        );
        let msg = zbus::message::Message::method_call(OBJECT_PATH, "SaveCustomProfile")
            .build(&())
            .unwrap();
        let hdr = msg.header();

        // 1. External symlink replacement of `.sig` after snapshot in joint dry-run save/sign:
        let outside = root.join("outside-target");
        std::fs::write(&outside, "untouched-outside").unwrap();
        let sym_prof = etc_prof.join("f03c-sym.toml");
        let sym_sig = sig_path_for(&sym_prof);
        let orig_sym_toml = "[meta]\nname = \"f03c-sym\"\ndescription = \"orig\"\n";
        std::fs::write(&sym_prof, orig_sym_toml).unwrap();
        std::fs::set_permissions(&sym_prof, std::fs::Permissions::from_mode(0o640)).unwrap();
        sign_profile_file(&sym_prof, &priv_key).unwrap();
        let outside_c = outside.clone();
        dbus_test_hooks::arm_sig_replace("f03c-sym", move |sig_path| {
            std::fs::remove_file(sig_path).unwrap();
            symlink(&outside_c, sig_path).unwrap();
        });
        let sym_err = svc
            .save_custom_profile(
                hdr.clone(),
                "f03c-sym".to_string(),
                "[meta]\nname = \"f03c-sym\"\ndescription = \"updated\"\n".to_string(),
                true,
            )
            .await
            .expect_err("F-03(c): symlinked sig during joint save/sign must fail");
        let sym_msg = sym_err.to_string();
        assert!(
            sym_msg.contains("concurrent signature conflict")
                && sym_msg.contains("manual inspection required"),
            "F-03(c): D-Bus error must report conflict + manual inspection: {sym_msg}"
        );
        assert_eq!(std::fs::read_to_string(&sym_prof).unwrap(), orig_sym_toml);
        assert_eq!(
            std::fs::metadata(&sym_prof).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert!(std::fs::symlink_metadata(&sym_sig)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            std::fs::read_to_string(&outside).unwrap(),
            "untouched-outside"
        );

        // 2. External non-regular directory replacement of `.sig` after snapshot:
        let dir_prof = etc_prof.join("f03c-dir.toml");
        let dir_sig = sig_path_for(&dir_prof);
        let orig_dir_toml = "[meta]\nname = \"f03c-dir\"\ndescription = \"orig\"\n";
        std::fs::write(&dir_prof, orig_dir_toml).unwrap();
        std::fs::set_permissions(&dir_prof, std::fs::Permissions::from_mode(0o640)).unwrap();
        sign_profile_file(&dir_prof, &priv_key).unwrap();
        dbus_test_hooks::arm_sig_replace("f03c-dir", move |sig_path| {
            std::fs::remove_file(sig_path).unwrap();
            std::fs::create_dir(sig_path).unwrap();
        });
        let dir_err = svc
            .save_custom_profile(
                hdr,
                "f03c-dir".to_string(),
                "[meta]\nname = \"f03c-dir\"\ndescription = \"updated\"\n".to_string(),
                true,
            )
            .await
            .expect_err("F-03(c): directory replacing sig during joint save/sign must fail");
        let dir_msg = dir_err.to_string();
        assert!(
            dir_msg.contains("concurrent signature conflict")
                && dir_msg.contains("manual inspection required"),
            "F-03(c): D-Bus error must report conflict + manual inspection: {dir_msg}"
        );
        assert_eq!(std::fs::read_to_string(&dir_prof).unwrap(), orig_dir_toml);
        assert!(std::fs::symlink_metadata(&dir_sig).unwrap().is_dir());

        let audit_raw = std::fs::read_to_string(state_dir.join("audit.jsonl")).unwrap();
        for name in ["f03c-sym", "f03c-dir"] {
            assert!(
                audit_raw.lines().any(|l| l.contains(name)
                    && l.contains("\"outcome\":\"failed\"")
                    && l.contains("concurrent signature conflict")
                    && l.contains("manual inspection required")),
                "F-03(c): audit log must record typed conflict + manual inspection for {name}: {audit_raw}"
            );
        }
    }

    #[tokio::test]
    async fn f03c_live_joint_save_external_sig_symlink_and_dir_conflict() {
        use crate::signing::{generate_keypair, sig_path_for, sign_profile_file, SignaturePolicy};
        use crate::{build_loader, build_tx_manager};
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::sync::OnceLock;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let vendor_dir = root.join("vendor");
        let etc_root = root.join("etc");
        let sp_etc = etc_root.join("secure-profiled");
        let etc_prof = sp_etc.join("profiles");
        let sigs_dir = sp_etc.join("signatures");
        let trusted_keys = sp_etc.join("trusted-keys.d");
        let vendor_keys = root.join("vendor-keys");
        let state_dir = root.join("state");
        let run_root = root.join("run");
        for d in [
            &vendor_dir,
            &etc_prof,
            &sigs_dir,
            &trusted_keys,
            &vendor_keys,
            &state_dir,
            &run_root,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let priv_key = sp_etc.join("signing.key");
        let pub_key = trusted_keys.join("admin.pub");
        generate_keypair(&priv_key, &pub_key).unwrap();
        // True Live-mode (`dry_run_mode: false` -> `dry_run_root_opt() == None`) service instance!
        let cfg = AppConfig {
            profiles_dir: vendor_dir,
            etc_profiles_dir: etc_prof.clone(),
            signatures_dir: sigs_dir,
            trusted_keys_dir: trusted_keys,
            vendor_trusted_keys_dir: vendor_keys,
            state_dir: state_dir.clone(),
            run_root,
            etc_root,
            dry_run_root: root.to_path_buf(),
            dry_run_mode: false,
            signature_policy: SignaturePolicy::Off,
            ..AppConfig::default()
        };
        assert!(cfg.dry_run_root_opt().is_none());
        // `session_bus: true` skips only wire Polkit while keeping `dry_run_mode: false`
        // (`dry_run_root_opt() == None`) and isolated TempDir paths.
        let svc = SecureProfileService::new(
            Arc::new(OnceLock::new()),
            true,
            cfg.clone(),
            build_loader(&cfg),
            Arc::new(RwLock::new(build_tx_manager(&cfg))),
        );
        let msg = zbus::message::Message::method_call(OBJECT_PATH, "SaveCustomProfile")
            .build(&())
            .unwrap();
        let hdr = msg.header();
        let outside = root.join("live-outside");
        std::fs::write(&outside, "live-untouched").unwrap();

        for (name, replace_with_dir) in [("live-sym", false), ("live-dir", true)] {
            let prof = etc_prof.join(format!("{name}.toml"));
            let sig = sig_path_for(&prof);
            let orig = format!("[meta]\nname = \"{name}\"\ndescription = \"orig\"\n");
            let updated = format!("[meta]\nname = \"{name}\"\ndescription = \"updated\"\n");
            std::fs::write(&prof, &orig).unwrap();
            std::fs::set_permissions(&prof, std::fs::Permissions::from_mode(0o640)).unwrap();
            sign_profile_file(&prof, &priv_key).unwrap();

            let outside_c = outside.clone();
            dbus_test_hooks::arm_sig_replace(name, move |sig_path| {
                std::fs::remove_file(sig_path).unwrap();
                if replace_with_dir {
                    std::fs::create_dir(sig_path).unwrap();
                } else {
                    symlink(&outside_c, sig_path).unwrap();
                }
            });

            // Exercises the full public `save_custom_profile` -> `save_custom_profile_impl` ->
            // `save_custom_profile_core` joint write -> sign -> PreRenameLeafConflict ->
            // rollback -> audit -> fdo::Error path in live mode!
            let err = svc
                .save_custom_profile(hdr.clone(), name.to_string(), updated, true)
                .await
                .expect_err("F-03(c): live service joint save external sig replacement must fail");
            let msg = err.to_string();
            assert!(
                msg.contains("concurrent signature conflict")
                    && msg.contains("manual inspection required"),
                "F-03(c): live service error must report conflict + manual inspection: {msg}"
            );
            assert_eq!(std::fs::read_to_string(&prof).unwrap(), orig);
            assert_eq!(
                std::fs::metadata(&prof).unwrap().permissions().mode() & 0o777,
                0o640
            );
            if replace_with_dir {
                assert!(std::fs::symlink_metadata(&sig).unwrap().is_dir());
            } else {
                assert!(std::fs::symlink_metadata(&sig)
                    .unwrap()
                    .file_type()
                    .is_symlink());
                assert_eq!(std::fs::read_to_string(&outside).unwrap(), "live-untouched");
            }
        }

        let audit_raw = std::fs::read_to_string(state_dir.join("audit.jsonl")).unwrap();
        for name in ["live-sym", "live-dir"] {
            assert!(
                audit_raw.lines().any(|l| l.contains(name)
                    && l.contains("\"outcome\":\"failed\"")
                    && l.contains("concurrent signature conflict")
                    && l.contains("manual inspection required")),
                "F-03(c): live service audit must record typed conflict + manual inspection for {name}: {audit_raw}"
            );
        }
    }
}

#[cfg(test)]
mod dbus_test_hooks {
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::{Mutex, OnceLock};

    type ReplaceAction = Box<dyn FnOnce(&Path) + Send>;

    // Keyed by profile_name so parallel tokio tests never steal each other's fault injection!
    fn slots() -> &'static Mutex<HashMap<String, bool>> {
        static SLOTS: OnceLock<Mutex<HashMap<String, bool>>> = OnceLock::new();
        SLOTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn replace_slots() -> &'static Mutex<HashMap<String, ReplaceAction>> {
        static SLOTS: OnceLock<Mutex<HashMap<String, ReplaceAction>>> = OnceLock::new();
        SLOTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(crate) fn arm_sig_replace<F: FnOnce(&Path) + Send + 'static>(profile_name: &str, f: F) {
        replace_slots()
            .lock()
            .unwrap()
            .insert(profile_name.to_string(), Box::new(f));
    }

    pub(crate) fn take_sig_replace(profile_name: &str) -> Option<ReplaceAction> {
        replace_slots().lock().unwrap().remove(profile_name)
    }

    pub(crate) fn arm_fail_next_sig_sync(profile_name: &str) {
        slots()
            .lock()
            .unwrap()
            .insert(profile_name.to_string(), false);
    }

    pub(crate) fn arm_fail_next_sig_sync_double_fault(profile_name: &str) {
        slots()
            .lock()
            .unwrap()
            .insert(profile_name.to_string(), true);
    }

    pub(crate) fn take_fail_next_sig_sync(profile_name: &str) -> Option<bool> {
        slots().lock().unwrap().remove(profile_name)
    }
}
