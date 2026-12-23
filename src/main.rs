use anyhow::Result;
use clap::{ArgAction, Parser};
use secure_profiled::audit_log::AuditActor;
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::dbus_service::{SecureProfileService, OBJECT_PATH};
use secure_profiled::facts::{
    default_facts_path, export_host_facts_file, remove_stale_facts_file_with_root,
};
use secure_profiled::signing::SignaturePolicy;
use secure_profiled::{
    build_loader, build_tx_manager, default_facts_export, default_facts_group,
    default_facts_mode_str, default_signature_policy, parse_facts_mode, validate_facts_group_name,
    AppConfig,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{error, info, warn};
use zbus::connection;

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

    #[arg(long, default_value_t = default_signature_policy())]
    signature_policy: SignaturePolicy,

    /// Enable automatic export of /run/secure-profiled/facts.json (true/false)
    #[arg(long, default_value_t = default_facts_export(), action = ArgAction::Set)]
    facts_export: bool,

    /// Octal permissions for exported facts.json (default: 0640; e.g. 0640, 0600, 0644)
    #[arg(long, default_value_t = default_facts_mode_str())]
    facts_mode: String,

    /// Optional group owner for exported facts.json (e.g. osquery)
    #[arg(long)]
    facts_group: Option<String>,

    #[arg(long, default_value = "/var/lib/secure-profiled")]
    state_dir: PathBuf,

    #[arg(long, default_value = "/run")]
    run_root: PathBuf,

    #[arg(long, default_value = "/etc")]
    etc_root: PathBuf,

    #[arg(long, help = "Private 0700 root for all session-bus dry-run paths")]
    dry_run_root: Option<PathBuf>,

    /// Periodic background drift check interval in seconds (0 disables background monitor)
    #[arg(long, default_value_t = 300)]
    drift_interval_secs: u64,

    #[arg(long)]
    session_bus: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let facts_mode = parse_facts_mode(&args.facts_mode)?;
    let facts_group = match args.facts_group {
        Some(g) => {
            let trimmed = g.trim();
            if trimmed.is_empty() {
                None
            } else {
                validate_facts_group_name(trimmed)?;
                Some(trimmed.to_string())
            }
        }
        None => default_facts_group(),
    };

    let cfg = AppConfig {
        profiles_dir: args.profiles_dir,
        etc_profiles_dir: args.etc_profiles_dir,
        signatures_dir: args.signatures_dir,
        trusted_keys_dir: args.trusted_keys_dir,
        vendor_trusted_keys_dir: args.vendor_trusted_keys_dir,
        signature_policy: args.signature_policy,
        facts_export: args.facts_export,
        facts_mode,
        facts_group,
        state_dir: args.state_dir,
        run_root: args.run_root,
        etc_root: args.etc_root,
        dry_run_root: args
            .dry_run_root
            .unwrap_or_else(secure_profiled::dry_run::default_dry_run_root),
        dry_run_mode: args.session_bus,
        enable_watchdog: !args.session_bus,
    };
    cfg.validate_dry_run_paths()?;

    if cfg.signature_policy == SignaturePolicy::Off {
        warn!(
            "Profile signature verification is currently 'off'. For production deployments, generate keys with `secureprofilectl keygen`, sign profiles, and run `secure-profiled --signature-policy enforce`."
        );
    }

    let loader = build_loader(&cfg);
    let tx_manager = Arc::new(RwLock::new(build_tx_manager(&cfg)));

    if args.session_bus {
        info!("Skipping startup transaction rollback in --session-bus dry-run mode");
    } else {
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
        connection::Builder::session()
    } else {
        info!("Starting secure-profiled on D-Bus SYSTEM bus");
        connection::Builder::system()
    };

    let conn_cell = Arc::new(std::sync::OnceLock::new());
    let probe_cfg = cfg.clone();
    let facts_tx_mgr = tx_manager.clone();

    let service =
        SecureProfileService::new(conn_cell.clone(), args.session_bus, cfg, loader, tx_manager);

    let conn = builder.serve_at(OBJECT_PATH, service).build().await?;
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
        let facts_out = default_facts_path(&probe_cfg.run_root);
        if probe_cfg.facts_export {
            let mgr = facts_tx_mgr.read().await;
            if let Err(e) = export_host_facts_file(&probe_cfg, &mgr, &facts_out).await {
                warn!(
                    "Failed exporting initial host facts to {}: {}",
                    facts_out.display(),
                    e
                );
            }
        } else {
            remove_stale_facts_file_with_root(&facts_out, probe_cfg.dry_run_root_opt());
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
