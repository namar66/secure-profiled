use anyhow::Result;
use clap::Parser;
use secure_profiled::audit_log::AuditActor;
use secure_profiled::backends::{AuditStatus, SystemPaths};
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::polkit::{check_bus_caller_authorized, resolve_bus_caller_actor};
use secure_profiled::posture::evaluate_posture_report;
use secure_profiled::profile::ProfileLoader;
use secure_profiled::signing::{
    canonical_toml_within, detached_sig_target, generate_keypair, sign_profile_to_sig_path,
    SignaturePolicy,
};
use secure_profiled::transaction::TransactionManager;
use secure_profiled::{build_loader, build_tx_manager, AppConfig};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, RwLock};
use tracing::{error, info, warn};
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{connection, fdo, interface, Connection};

const OBJECT_PATH: &str = "/io/github/namar66/SecureProfile1";

pub const POLKIT_ACTION_READ: &str = "io.github.namar66.SecureProfile1.read";
pub const POLKIT_ACTION_APPLY: &str = "io.github.namar66.SecureProfile1.apply";
pub const POLKIT_ACTION_CONFIRM: &str = "io.github.namar66.SecureProfile1.confirm";
pub const POLKIT_ACTION_ROLLBACK: &str = "io.github.namar66.SecureProfile1.rollback";
pub const POLKIT_ACTION_SIGN: &str = "io.github.namar66.SecureProfile1.sign";
pub const POLKIT_ACTION_MANAGE_KEYS: &str = "io.github.namar66.SecureProfile1.manage-keys";

#[derive(Parser, Debug)]
#[command(
    name = "secure-profiled",
    version,
    about = "Security profile orchestrator D-Bus daemon (io.github.namar66.SecureProfile1)",
    long_about = "System D-Bus service managing transactional security profiles with Polkit authorization, post-apply connectivity health checks, runtime drift monitoring, and transient systemd rollback timers."
)]
struct Args {
    #[arg(long, default_value = "/usr/lib/secure-profiled/profiles")]
    profiles_dir: PathBuf,

    #[arg(long, default_value = "/etc/secure-profiled/profiles")]
    etc_profiles_dir: PathBuf,

    #[arg(long, default_value = "/etc/secure-profiled/signatures")]
    signatures_dir: PathBuf,

    #[arg(long, default_value = "/etc/secure-profiled/trusted-keys.d")]
    trusted_keys_dir: PathBuf,

    #[arg(long, default_value = "/usr/share/secure-profiled/trusted-keys.d")]
    vendor_trusted_keys_dir: PathBuf,

    #[arg(long, default_value = "off")]
    signature_policy: SignaturePolicy,

    #[arg(long, default_value = "/var/lib/secure-profiled")]
    state_dir: PathBuf,

    #[arg(long, default_value = "/run")]
    run_root: PathBuf,

    #[arg(long, default_value = "/etc")]
    etc_root: PathBuf,

    /// Periodic background drift check interval in seconds (0 disables background monitor)
    #[arg(long, default_value_t = 300)]
    drift_interval_secs: u64,

    #[arg(long)]
    session_bus: bool,
}

struct SecureProfileService {
    conn: Arc<std::sync::OnceLock<Connection>>,
    session_bus: bool,
    cfg: AppConfig,
    loader: ProfileLoader,
    tx_manager: Arc<RwLock<TransactionManager>>,
    last_drift_fingerprint: Arc<Mutex<Option<String>>>,
}

impl SecureProfileService {
    fn bus_conn(&self) -> Result<&Connection, fdo::Error> {
        self.conn
            .get()
            .ok_or_else(|| fdo::Error::Failed("D-Bus connection not yet initialized".to_string()))
    }

    async fn emit_state_changed(&self) {
        let Some(conn) = self.conn.get() else {
            return;
        };
        if let Ok(iface_ref) = conn.object_server().interface::<_, Self>(OBJECT_PATH).await {
            let emitter = iface_ref.signal_emitter();
            let iface = iface_ref.get().await;
            iface.active_profile_changed(emitter).await.ok();
            iface.pending_transaction_id_changed(emitter).await.ok();
        }
    }

    async fn emit_tx_event(&self, event: &str, profile_name: &str, tx_id: &str) {
        let Some(conn) = self.conn.get() else {
            return;
        };
        if let Ok(iface_ref) = conn.object_server().interface::<_, Self>(OBJECT_PATH).await {
            let emitter = iface_ref.signal_emitter();
            Self::transaction_event(emitter, event, profile_name, tx_id)
                .await
                .ok();
        }
    }

    async fn check_runtime_drift_once(&self) -> Result<()> {
        let (active_name, has_pending) = {
            let mgr = self.tx_manager.read().await;
            let st = mgr.load_state()?;
            (st.active_profile, st.pending_transaction.is_some())
        };
        // Do not emit drift alerts while an unconfirmed runtime transaction is in progress
        if has_pending {
            return Ok(());
        }
        let Some(active) = active_name else {
            return Ok(());
        };
        let (profile, _, _) = self.loader.load_resolved(&active)?;
        let items = {
            let mgr = self.tx_manager.read().await;
            mgr.audit(&profile).await?
        };
        let drifted: Vec<_> = items
            .into_iter()
            .filter(|i| i.status == AuditStatus::Drift)
            .collect();

        if drifted.is_empty() {
            let mut prev = self.last_drift_fingerprint.lock().await;
            if prev.is_some() {
                *prev = None;
                self.emit_tx_event("drift_cleared", &active, "").await;
            }
            return Ok(());
        }

        let mut keys: Vec<String> = drifted
            .iter()
            .map(|d| format!("{}:{}={}", d.subsystem, d.key, d.actual))
            .collect();
        keys.sort();
        let fingerprint = format!("{}|{}", active, keys.join(";"));

        let mut prev = self.last_drift_fingerprint.lock().await;
        if prev.as_deref() == Some(fingerprint.as_str()) {
            return Ok(());
        }
        *prev = Some(fingerprint);

        let drift_count = u32::try_from(drifted.len()).unwrap_or(u32::MAX);
        let summary_json = serde_json::to_string(&drifted)?;
        self.tx_manager.write().await.audit_logger().append(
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
                Self::drift_detected(emitter, &active, drift_count, &summary_json)
                    .await
                    .ok();
            }
        }
        Ok(())
    }
}

#[interface(name = "io.github.namar66.SecureProfile1.Manager")]
impl SecureProfileService {
    #[zbus(property)]
    async fn active_profile(&self) -> String {
        let mgr = self.tx_manager.read().await;
        mgr.load_state()
            .ok()
            .and_then(|s| s.active_profile)
            .unwrap_or_default()
    }

    #[zbus(property)]
    async fn pending_transaction_id(&self) -> String {
        let mgr = self.tx_manager.read().await;
        mgr.load_state()
            .ok()
            .and_then(|s| s.pending_transaction)
            .map(|p| p.transaction_id)
            .unwrap_or_default()
    }

    #[zbus(signal)]
    async fn drift_detected(
        emitter: &SignalEmitter<'_>,
        profile_name: &str,
        drift_count: u32,
        drift_items_json: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn transaction_event(
        emitter: &SignalEmitter<'_>,
        event: &str,
        profile_name: &str,
        transaction_id: &str,
    ) -> zbus::Result<()>;

    async fn list_profiles(&self) -> fdo::Result<Vec<String>> {
        self.loader
            .list_profiles()
            .map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn get_capabilities(&self) -> fdo::Result<String> {
        let caps = SystemCapabilities::probe(&self.cfg).await;
        serde_json::to_string_pretty(&caps).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn get_status(&self) -> fdo::Result<String> {
        let mgr = self.tx_manager.read().await;
        let mut state = mgr
            .load_state()
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        state.signature_policy = Some(self.cfg.signature_policy);
        serde_json::to_string_pretty(&state).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn get_history(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        since_secs: u64,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_READ, false)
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

    async fn get_posture(&self, #[zbus(header)] hdr: Header<'_>) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_READ, false)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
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
            self.cfg.dry_run_mode,
        );
        let report = evaluate_posture_report(&paths, active_profile.as_ref())
            .await
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        serde_json::to_string_pretty(&report).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn diff(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_name: String,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_READ, false)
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

    async fn audit(&self, #[zbus(header)] hdr: Header<'_>) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_READ, false)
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

    async fn trigger_drift_check(&self, #[zbus(header)] hdr: Header<'_>) -> fdo::Result<u32> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_READ, false)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        self.check_runtime_drift_once()
            .await
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        let has_drift = self.last_drift_fingerprint.lock().await.is_some();
        Ok(u32::from(has_drift))
    }

    async fn generate_keypair(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        private_key_path: String,
        public_key_path: String,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_MANAGE_KEYS, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let default_priv_dir = PathBuf::from("/etc/secure-profiled");
        let priv_p = if private_key_path.is_empty() {
            default_priv_dir.join("signing.key")
        } else {
            let p = PathBuf::from(private_key_path);
            if p.parent() != Some(default_priv_dir.as_path()) {
                return Err(fdo::Error::AccessDenied(
                    "Private key path over D-Bus must reside inside /etc/secure-profiled"
                        .to_string(),
                ));
            }
            p
        };
        let pub_p = if public_key_path.is_empty() {
            self.cfg.trusted_keys_dir.join("local-admin.pub")
        } else {
            let p = PathBuf::from(public_key_path);
            if p.parent() != Some(self.cfg.trusted_keys_dir.as_path()) {
                return Err(fdo::Error::AccessDenied(format!(
                    "Public key path over D-Bus must reside inside {}",
                    self.cfg.trusted_keys_dir.display()
                )));
            }
            p
        };
        let actor =
            resolve_bus_caller_actor(self.bus_conn()?, hdr.sender().map(|s| s.as_str()), "dbus")
                .await;
        let fp =
            generate_keypair(&priv_p, &pub_p).map_err(|e| fdo::Error::Failed(e.to_string()))?;
        self.tx_manager.write().await.audit_logger().append(
            &actor,
            "keygen",
            "<keys>",
            None,
            "success",
            Some(format!("Generated keypair {}", fp)),
        );
        Ok(fp)
    }

    async fn sign_profile(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_or_path: String,
        private_key_path: String,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_SIGN, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let candidate = PathBuf::from(&profile_or_path);
        let toml_path = if candidate.is_absolute() && candidate.exists() {
            let roots = [
                self.cfg.etc_profiles_dir.as_path(),
                self.cfg.profiles_dir.as_path(),
            ];
            canonical_toml_within(&candidate, &roots)
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?
        } else {
            self.loader
                .find_profile_file_public(&profile_or_path)
                .map_err(|e| fdo::Error::Failed(e.to_string()))?
        };
        let default_priv_dir = PathBuf::from("/etc/secure-profiled");
        let priv_p = if private_key_path.is_empty() {
            default_priv_dir.join("signing.key")
        } else {
            let p = PathBuf::from(private_key_path);
            if p.parent() != Some(default_priv_dir.as_path()) {
                return Err(fdo::Error::AccessDenied(
                    "Private key path over D-Bus must reside inside /etc/secure-profiled"
                        .to_string(),
                ));
            }
            p
        };
        let actor =
            resolve_bus_caller_actor(self.bus_conn()?, hdr.sender().map(|s| s.as_str()), "dbus")
                .await;
        let target_sig =
            detached_sig_target(&toml_path, &self.cfg.profiles_dir, &self.cfg.signatures_dir);
        let sig_path = sign_profile_to_sig_path(&toml_path, &priv_p, &target_sig)
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        self.tx_manager.write().await.audit_logger().append(
            &actor,
            "sign",
            &profile_or_path,
            None,
            "success",
            Some(format!("Signed -> {}", sig_path.display())),
        );
        Ok(sig_path.to_string_lossy().to_string())
    }

    async fn apply_profile(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_name: String,
        timeout_secs: u64,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(self.bus_conn()?, sender, POLKIT_ACTION_APPLY, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }

        let (profile, canonical_toml, sha256) = self
            .loader
            .load_resolved(&profile_name)
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;

        let timeout_opt = if timeout_secs > 0 {
            Some(timeout_secs)
        } else {
            None
        };

        let actor =
            resolve_bus_caller_actor(self.bus_conn()?, hdr.sender().map(|s| s.as_str()), "dbus")
                .await;
        let result = {
            let mgr = self.tx_manager.write().await;
            mgr.begin_apply_with_actor(&profile, &canonical_toml, sha256, timeout_opt, &actor)
                .await
        };

        self.emit_state_changed().await;

        let pending = result.map_err(|e| fdo::Error::Failed(e.to_string()))?;
        self.emit_tx_event("applied", &profile_name, &pending.transaction_id)
            .await;
        Ok(pending.transaction_id)
    }

    async fn confirm(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        expected_tx_id: String,
    ) -> fdo::Result<String> {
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

        let actor =
            resolve_bus_caller_actor(self.bus_conn()?, hdr.sender().map(|s| s.as_str()), "dbus")
                .await;
        let result = {
            let mgr = self.tx_manager.write().await;
            mgr.confirm_with_actor(expected, &actor).await
        };

        *self.last_drift_fingerprint.lock().await = None;
        self.emit_state_changed().await;

        let active = result.map_err(|e| fdo::Error::Failed(e.to_string()))?;
        self.emit_tx_event("confirmed", &active, &expected_tx_id)
            .await;
        Ok(active)
    }

    async fn rollback(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        expected_tx_id: String,
    ) -> fdo::Result<String> {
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

        let actor =
            resolve_bus_caller_actor(self.bus_conn()?, hdr.sender().map(|s| s.as_str()), "dbus")
                .await;
        let result = {
            let mgr = self.tx_manager.write().await;
            mgr.rollback_with_actor(expected, &actor).await
        };

        *self.last_drift_fingerprint.lock().await = None;
        self.emit_state_changed().await;

        let tx_id = result.map_err(|e| fdo::Error::Failed(e.to_string()))?;
        self.emit_tx_event("rolled_back", "", &tx_id).await;
        Ok(tx_id)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let cfg = AppConfig {
        profiles_dir: args.profiles_dir,
        etc_profiles_dir: args.etc_profiles_dir,
        signatures_dir: args.signatures_dir,
        trusted_keys_dir: args.trusted_keys_dir,
        vendor_trusted_keys_dir: args.vendor_trusted_keys_dir,
        signature_policy: args.signature_policy,
        state_dir: args.state_dir,
        run_root: args.run_root,
        etc_root: args.etc_root,
        dry_run_mode: args.session_bus,
        enable_watchdog: !args.session_bus,
    };

    if cfg.signature_policy == SignaturePolicy::Off {
        warn!(
            "Profile signature verification is currently 'off'. For production deployments, generate keys with `secureprofilectl keygen`, sign profiles, and run `secure-profiled --signature-policy enforce`."
        );
    }

    let loader = build_loader(&cfg);
    let tx_manager = Arc::new(RwLock::new(build_tx_manager(&cfg)));

    {
        let mgr = tx_manager.write().await;
        match mgr.load_state() {
            Ok(state) => {
                if let Some(pending) = state.pending_transaction {
                    warn!(
                        "Found unconfirmed transaction '{}' on startup, rolling back",
                        pending.transaction_id
                    );
                    let startup_actor = AuditActor::system("daemon-startup");
                    if let Err(e) = mgr
                        .rollback_with_actor(Some(&pending.transaction_id), &startup_actor)
                        .await
                    {
                        error!("Startup rollback failed: {}", e);
                    }
                }
            }
            Err(e) => {
                error!("Failed loading state on daemon startup: {}", e);
            }
        }
    }

    let builder = if args.session_bus {
        info!("Starting secure-profiled on D-Bus SESSION bus (dry-run mode)");
        connection::Builder::session()?
    } else {
        info!("Starting secure-profiled on D-Bus SYSTEM bus");
        connection::Builder::system()?
    };

    let conn_cell = Arc::new(std::sync::OnceLock::new());
    let probe_cfg = cfg.clone();

    let service = SecureProfileService {
        conn: conn_cell.clone(),
        session_bus: args.session_bus,
        cfg,
        loader,
        tx_manager,
        last_drift_fingerprint: Arc::new(Mutex::new(None)),
    };

    // Startup order for D-Bus activation:
    //   1. Register `/io/github/namar66/SecureProfile1` via `serve_at()`,
    //   2. Publish `conn` in `conn_cell` (so `bus_conn()` is ready for Polkit checks),
    //   3. Request the well-known bus name so queued activation calls never race `conn_cell`.
    let conn = builder.serve_at(OBJECT_PATH, service)?.build().await?;
    conn_cell
        .set(conn.clone())
        .map_err(|_| anyhow::anyhow!("D-Bus connection cell already initialized"))?;
    conn.request_name("io.github.namar66.SecureProfile1")
        .await?;

    tokio::spawn(async move {
        let capabilities = SystemCapabilities::probe(&probe_cfg).await;
        info!(
            kernel = %capabilities.kernel_release,
            selinux = %capabilities.selinux.status,
            polkit = capabilities.polkit.available,
            firewalld = capabilities.firewalld.available,
            resolved = capabilities.resolved.available,
            sysctl_supported = capabilities.sysctl.supported_keys.len(),
            sysctl_unsupported = capabilities.sysctl.unsupported_keys.len(),
            "Startup preflight probe completed"
        );
        for w in &capabilities.warnings {
            warn!("Preflight: {}", w);
        }
    });

    if args.drift_interval_secs > 0 {
        let monitor_conn = conn.clone();
        let interval = Duration::from_secs(args.drift_interval_secs);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Ok(iface_ref) = monitor_conn
                    .object_server()
                    .interface::<_, SecureProfileService>(OBJECT_PATH)
                    .await
                {
                    let svc = iface_ref.get().await;
                    if let Err(e) = svc.check_runtime_drift_once().await {
                        warn!("Background drift check failed: {}", e);
                    }
                }
            }
        });
    }

    info!(
        drift_interval_secs = args.drift_interval_secs,
        "Daemon ready and listening on io.github.namar66.SecureProfile1"
    );
    std::future::pending::<()>().await;
    Ok(())
}
