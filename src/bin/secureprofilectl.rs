use anyhow::{bail, Result};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{generate, Shell};
use secure_profiled::backends::{AuditItem, AuditStatus, DiffItem, SystemPaths};
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::posture::{evaluate_posture_report, PostureItem, PostureReport, PostureStatus};
use secure_profiled::signing::{generate_keypair, sign_profile_file, SignaturePolicy};
use secure_profiled::transaction::ActiveState;
use secure_profiled::{build_loader, build_tx_manager, AppConfig};
use std::io::IsTerminal;
use std::path::PathBuf;
use zbus::{proxy, Connection};

#[proxy(
    interface = "io.github.namar66.SecureProfile1.Manager",
    default_service = "io.github.namar66.SecureProfile1",
    default_path = "/io/github/namar66/SecureProfile1"
)]
trait SecureProfileManager {
    fn list_profiles(&self) -> zbus::Result<Vec<String>>;
    fn get_capabilities(&self) -> zbus::Result<String>;
    fn get_status(&self) -> zbus::Result<String>;
    fn diff(&self, profile_name: &str) -> zbus::Result<String>;
    fn audit(&self) -> zbus::Result<String>;
    fn apply_profile(&self, profile_name: &str, timeout_secs: u64) -> zbus::Result<String>;
    fn confirm(&self, expected_tx_id: &str) -> zbus::Result<String>;
    fn rollback(&self, expected_tx_id: &str) -> zbus::Result<String>;
    fn generate_keypair(&self, private_key_path: &str, public_key_path: &str) -> zbus::Result<String>;
    fn sign_profile(&self, profile_or_path: &str, private_key_path: &str) -> zbus::Result<String>;
}

#[derive(Parser)]
#[command(
    name = "secureprofilectl",
    version,
    about = "Declarative security profile CLI for secure-profiled",
    long_about = "Inspect host security capabilities, preview profile changes, and apply or roll back declarative system hardening profiles using a two-phase transaction (runtime -> confirm / dead-man-switch rollback).",
    after_help = "Examples:
  secureprofilectl doctor
  secureprofilectl posture --only-vulnerable
  secureprofilectl diff desktop-gaming
  secureprofilectl apply desktop-gaming --timeout 30
  secureprofilectl confirm"
)]
struct Cli {
    /// Bypass the D-Bus daemon and operate directly on local state and configuration files
    #[arg(long, global = true)]
    offline: bool,

    /// Do not arm the transient systemd dead-man-switch rollback timer during apply
    #[arg(long, global = true)]
    no_watchdog: bool,

    /// Connect to the user D-Bus session bus in non-destructive dry-run mode
    #[arg(long, global = true)]
    session_bus: bool,

    /// Vendor/system read-only profile directory
    #[arg(long, global = true, default_value = "/usr/lib/secure-profiled/profiles")]
    profiles_dir: PathBuf,

    /// Administrator profile and overrides.d directory
    #[arg(long, global = true, default_value = "/etc/secure-profiled/profiles")]
    etc_profiles_dir: PathBuf,

    /// Administrator trusted public keys directory (*.pub)
    #[arg(long, global = true, default_value = "/etc/secure-profiled/trusted-keys.d")]
    trusted_keys_dir: PathBuf,

    /// Vendor read-only trusted public keys directory (*.pub)
    #[arg(long, global = true, default_value = "/usr/share/secure-profiled/trusted-keys.d")]
    vendor_trusted_keys_dir: PathBuf,

    /// Detached Ed25519 signature policy (off, warn, enforce)
    #[arg(long, global = true, default_value = "off")]
    signature_policy: SignaturePolicy,

    /// Persistent transaction state and snapshot directory
    #[arg(long, global = true, default_value = "/var/lib/secure-profiled")]
    state_dir: PathBuf,

    /// Runtime root directory for volatile pending drop-ins
    #[arg(long, global = true, default_value = "/run")]
    run_root: PathBuf,

    /// Persistent configuration root directory
    #[arg(long, global = true, default_value = "/etc")]
    etc_root: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum ColorMode {
    Auto,
    Always,
    Never,
}

impl ColorMode {
    fn enabled(self) -> bool {
        match self {
            ColorMode::Always => true,
            ColorMode::Never => false,
            ColorMode::Auto => {
                std::env::var_os("NO_COLOR").is_none()
                    && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true)
                    && std::io::stdout().is_terminal()
            }
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// List available security profiles
    List,
    /// Show active profile and pending transactions
    Status,
    /// Inspect host capabilities (firewalld, systemd-resolved, polkit, SELinux, kernel sysctls)
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Preview live system changes against a target profile
    Diff {
        profile: String,
        #[arg(long)]
        json: bool,
    },
    /// Audit live system state against the active profile
    Audit {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        quiet: bool,
    },
    /// Evaluate live system exposure against built-in hardened baseline (SECURED / EXPECTED / VULNERABLE)
    Posture {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        only_vulnerable: bool,
        /// Colorize terminal output (auto, always, never)
        #[arg(long, value_enum, default_value_t = ColorMode::Auto)]
        color: ColorMode,
    },
    /// Apply a security profile (defaults to profile's rollback_timeout if --timeout is omitted)
    Apply {
        profile: String,
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Confirm the currently pending profile transaction
    Confirm {
        #[arg(long, default_value = "")]
        transaction: String,
    },
    /// Immediately roll back the pending transaction
    Rollback {
        #[arg(long, default_value = "")]
        transaction: String,
    },
    /// Offline schema and allowlist linter for profile TOML files
    Lint { profile: String },
    /// Generate an Ed25519 signing keypair for profile authentication
    Keygen {
        /// Output path for the private signing key (chmod 0600)
        #[arg(long, default_value = "/etc/secure-profiled/signing.key")]
        private_key: PathBuf,
        /// Output path for the trusted public key (.pub)
        #[arg(long, default_value = "/etc/secure-profiled/trusted-keys.d/local-admin.pub")]
        public_key: PathBuf,
    },
    /// Sign a profile TOML file with an Ed25519 private key, writing a detached .toml.sig
    Sign {
        /// Profile name (resolved from profile search dirs) or explicit path to a .toml file
        profile: String,
        #[arg(long, default_value = "/etc/secure-profiled/signing.key")]
        private_key: PathBuf,
    },
    /// Verify detached Ed25519 signatures across a profile and its inheritance/override chain
    Verify {
        profile: String,
        #[arg(long)]
        json: bool,
    },
    /// Generate shell tab-completion scripts (bash, zsh, fish) with dynamic profile names
    Completions {
        /// Target shell (bash, zsh, fish)
        #[arg(value_enum)]
        shell: Shell,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg = AppConfig {
        profiles_dir: cli.profiles_dir,
        etc_profiles_dir: cli.etc_profiles_dir,
        trusted_keys_dir: cli.trusted_keys_dir,
        vendor_trusted_keys_dir: cli.vendor_trusted_keys_dir,
        signature_policy: cli.signature_policy,
        state_dir: cli.state_dir,
        run_root: cli.run_root,
        etc_root: cli.etc_root,
        dry_run_mode: cli.session_bus,
        enable_watchdog: !cli.no_watchdog && !cli.session_bus,
    };

    if let Commands::Keygen {
        private_key,
        public_key,
    } = &cli.command
    {
        let fp = if cli.offline {
            generate_keypair(private_key, public_key)?
        } else {
            let conn = if cli.session_bus {
                Connection::session().await?
            } else {
                Connection::system().await?
            };
            let proxy = SecureProfileManagerProxy::new(&conn).await?;
            proxy
                .generate_keypair(
                    &private_key.to_string_lossy(),
                    &public_key.to_string_lossy(),
                )
                .await?
        };
        println!("Generated Ed25519 signing keypair (key_id: {})", fp);
        println!("  - private key : {}", private_key.display());
        println!("  - public key  : {}", public_key.display());
        return Ok(());
    }

    if let Commands::Sign {
        profile,
        private_key,
    } = &cli.command
    {
        if cli.offline {
            let candidate = PathBuf::from(profile);
            let toml_path = if candidate.exists() {
                candidate
            } else {
                let loader = build_loader(&cfg);
                loader.find_profile_file_public(profile)?
            };
            let sig_path = sign_profile_file(&toml_path, private_key)?;
            println!("Signed {} -> {}", toml_path.display(), sig_path.display());
        } else {
            let conn = if cli.session_bus {
                Connection::session().await?
            } else {
                Connection::system().await?
            };
            let candidate = PathBuf::from(profile);
            let target_arg = if candidate.exists() {
                std::fs::canonicalize(&candidate)
                    .unwrap_or(candidate)
                    .to_string_lossy()
                    .to_string()
            } else {
                profile.clone()
            };
            let proxy = SecureProfileManagerProxy::new(&conn).await?;
            let sig_path = proxy
                .sign_profile(&target_arg, &private_key.to_string_lossy())
                .await?;
            println!("Signed '{}' -> {}", profile, sig_path);
        }
        return Ok(());
    }

    if let Commands::Completions { shell } = &cli.command {
        print_completions(*shell);
        return Ok(());
    }

    if let Commands::Verify { profile, json } = &cli.command {
        let loader = build_loader(&cfg);
        let rep = loader.verify_profile_signatures(profile)?;
        if *json {
            println!("{}", serde_json::to_string_pretty(&rep)?);
        } else {
            println!(
                "OK: Verified Ed25519 signatures for '{}' ({} file(s), key_ids: {})",
                rep.profile,
                rep.checked_files.len(),
                rep.key_ids.join(", ")
            );
        }
        return Ok(());
    }

    if let Commands::Lint { profile } = &cli.command {
        let loader = build_loader(&cfg);
        let (resolved, _, sha256) = loader.load_resolved(profile)?;
        println!(
            "OK: Profile '{}' passed schema & allowlist validation (sha256: {})",
            resolved.meta.name, sha256
        );
        println!("  - sysctl keys: {}", resolved.kernel.sysctl.len());
        println!("  - target units: {:?}", resolved.services.hardening.targets);
        return Ok(());
    }

    if let Commands::Doctor { json } = &cli.command {
        return run_doctor(&cfg, cli.offline, *json).await;
    }

    if let Commands::Posture {
        json,
        only_vulnerable,
        color,
    } = &cli.command
    {
        return run_posture(&cfg, cli.offline, *json, *only_vulnerable, *color).await;
    }

    if cli.offline {
        return run_offline(cli.command, &cfg).await;
    }

    let conn = if cli.session_bus {
        Connection::session().await?
    } else {
        Connection::system().await?
    };
    let proxy = SecureProfileManagerProxy::new(&conn).await?;

    match cli.command {
        Commands::List => {
            for p in proxy.list_profiles().await? {
                println!("{}", p);
            }
        }
        Commands::Status => {
            println!("{}", proxy.get_status().await?);
        }
        Commands::Diff { profile, json } => {
            let raw = proxy.diff(&profile).await?;
            print_diff(&profile, &raw, json)?;
        }
        Commands::Audit { json, quiet } => {
            let raw = proxy.audit().await?;
            print_audit(&raw, json, quiet)?;
        }
        Commands::Apply { profile, timeout } => {
            let tx_id = proxy.apply_profile(&profile, timeout.unwrap_or(0)).await?;
            println!("Applied runtime profile '{}' (transaction: {})", profile, tx_id);
            println!(
                "Run 'secureprofilectl confirm' before the rollback timer expires to persist to /etc."
            );
        }
        Commands::Confirm { transaction } => {
            let active = proxy.confirm(&transaction).await?;
            println!("Confirmed. Active profile '{}' persisted to /etc.", active);
        }
        Commands::Rollback { transaction } => {
            let tx_id = proxy.rollback(&transaction).await?;
            println!("Rolled back transaction: {}", tx_id);
        }
        Commands::Lint { .. } | Commands::Doctor { .. } | Commands::Posture { .. } | Commands::Keygen { .. } | Commands::Sign { .. } | Commands::Verify { .. } | Commands::Completions { .. } => {
            unreachable!()
        }
    }

    Ok(())
}

async fn run_doctor(cfg: &AppConfig, offline: bool, as_json: bool) -> Result<()> {
    let caps = if offline {
        SystemCapabilities::probe(cfg).await
    } else {
        let conn = if cfg.dry_run_mode {
            Connection::session().await
        } else {
            Connection::system().await
        };
        match conn {
            Ok(c) => match SecureProfileManagerProxy::new(&c).await {
                Ok(proxy) => match proxy.get_capabilities().await {
                    Ok(raw) => serde_json::from_str::<SystemCapabilities>(&raw)?,
                    Err(_) => SystemCapabilities::probe(cfg).await,
                },
                Err(_) => SystemCapabilities::probe(cfg).await,
            },
            Err(_) => {
                eprintln!(
                    "Warning: secure-profiled D-Bus daemon is unreachable; running local capability probe."
                );
                SystemCapabilities::probe(cfg).await
            }
        }
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&caps)?);
        return Ok(());
    }

    println!("System Preflight & Capabilities Report");
    println!("------------------------------------------------------------------------");
    println!("Kernel release    : {}", caps.kernel_release);
    println!(
        "SELinux           : {} (restorecon: {})",
        caps.selinux.status,
        if caps.selinux.restorecon_available {
            "available"
        } else {
            "missing"
        }
    );
    println!(
        "Polkit            : {} [{}] ({})",
        if caps.polkit.available { "OK" } else { "MISSING" },
        caps.polkit.active_state,
        caps.polkit.detail
    );
    println!(
        "firewalld         : {} [{}] ({})",
        if caps.firewalld.available {
            "OK"
        } else {
            "UNAVAILABLE"
        },
        caps.firewalld.active_state,
        caps.firewalld.detail
    );
    println!(
        "systemd-resolved  : {} [{}] ({})",
        if caps.resolved.available {
            "OK"
        } else {
            "UNAVAILABLE"
        },
        caps.resolved.active_state,
        caps.resolved.detail
    );
    println!(
        "sysctl (/proc/sys): writable={}, supported={}, unsupported={}, locked={}",
        caps.sysctl.proc_sys_writable,
        caps.sysctl.supported_keys.len(),
        caps.sysctl.unsupported_keys.len(),
        caps.sysctl.locked_keys.len()
    );

    if !caps.sysctl.unsupported_keys.is_empty() {
        println!(
            "  Unsupported keys: {}",
            caps.sysctl.unsupported_keys.join(", ")
        );
    }
    for locked in &caps.sysctl.locked_keys {
        println!(
            "  Locked key      : {} = {} ({})",
            locked.key, locked.value, locked.note
        );
    }

    println!("------------------------------------------------------------------------");
    if caps.warnings.is_empty() {
        println!("Status: READY (all subsystems and kernel controls available)");
    } else {
        println!("Warnings ({}):", caps.warnings.len());
        for w in &caps.warnings {
            println!("  - {}", w);
        }
    }

    Ok(())
}

async fn query_daemon_active_profile(session_bus: bool) -> std::result::Result<Option<String>, String> {
    let conn = if session_bus {
        Connection::session().await
    } else {
        Connection::system().await
    }
    .map_err(|e| e.to_string())?;

    let proxy = SecureProfileManagerProxy::new(&conn)
        .await
        .map_err(|e| e.to_string())?;
    let raw = proxy.get_status().await.map_err(|e| e.to_string())?;
    let state: ActiveState = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    Ok(state.active_profile)
}

async fn run_posture(
    cfg: &AppConfig,
    offline: bool,
    as_json: bool,
    only_vulnerable: bool,
    color: ColorMode,
) -> Result<()> {
    let active_name = if offline {
        let mgr = build_tx_manager(cfg);
        mgr.load_state()?.active_profile
    } else {
        match query_daemon_active_profile(cfg.dry_run_mode).await {
            Ok(name) => name,
            Err(err) => {
                let mgr = build_tx_manager(cfg);
                match mgr.load_state() {
                    Ok(st) => {
                        eprintln!(
                            "Warning: secure-profiled D-Bus daemon is unreachable ({}); using local state file.",
                            err
                        );
                        st.active_profile
                    }
                    Err(_) => {
                        eprintln!(
                            "Warning: secure-profiled D-Bus daemon is unreachable ({}); active profile unknown (profile trade-offs will be shown as VULNERABLE).",
                            err
                        );
                        None
                    }
                }
            }
        }
    };

    let loader = build_loader(cfg);
    let active_profile = active_name
        .as_deref()
        .and_then(|name| loader.load_resolved(name).ok().map(|(p, _, _)| p));

    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_mode,
    );

    let mut report = evaluate_posture_report(&paths, active_profile.as_ref()).await?;
    if only_vulnerable {
        report.items.retain(|i| i.status == PostureStatus::Vulnerable);
    }

    print_posture(&report, as_json, color.enabled())
}

fn subsystem_heading(subsystem: &str) -> (&'static str, &'static str) {
    match subsystem {
        "sysctl" => ("sysctl", "Kernel & Network Parameters (/proc/sys)"),
        "resolved" => ("resolved", "DNS & Name Resolution (systemd-resolved)"),
        "firewalld" => ("firewalld", "Host Firewall Policy (firewalld)"),
        "ports" => ("ports", "Listening Network Sockets (/proc/net)"),
        "selinux" => ("selinux", "Mandatory Access Control (SELinux)"),
        _ => ("other", "Other Controls"),
    }
}

fn score_color<'a>(score: u8, green: &'a str, yellow: &'a str, red: &'a str) -> &'a str {
    if score >= 85 {
        green
    } else if score >= 60 {
        yellow
    } else {
        red
    }
}

fn print_posture(
    report: &PostureReport,
    as_json: bool,
    use_color: bool,
) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }

    let (bold, dim, green, cyan, red, yellow, reset) = if use_color {
        (
            "[1m",
            "[2m",
            "[1;32m",
            "[1;36m",
            "[1;31m",
            "[33m",
            "[0m",
        )
    } else {
        ("", "", "", "", "", "", "")
    };

    let items = &report.items;
    let summary = &report.summary;

    let profile_label = report.active_profile.as_deref().unwrap_or("<none>");
    println!(
        "{}Security Posture Report{} (active profile: {}{}{})",
        bold, reset, cyan, profile_label, reset
    );
    println!(
        "{}========================================================================{}",
        dim, reset
    );

    let mut ordered_subsystems: Vec<String> = Vec::new();
    for preferred in ["sysctl", "resolved", "firewalld", "ports", "selinux"] {
        if items.iter().any(|i| i.subsystem == preferred) {
            ordered_subsystems.push(preferred.to_string());
        }
    }
    for item in items {
        if !ordered_subsystems.contains(&item.subsystem) {
            ordered_subsystems.push(item.subsystem.clone());
        }
    }

    for (idx, sub) in ordered_subsystems.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        let (tag, title) = subsystem_heading(sub);
        let sub_items: Vec<&PostureItem> =
            items.iter().filter(|i| &i.subsystem == sub).collect();
        let sub_vuln = sub_items
            .iter()
            .filter(|i| i.status == PostureStatus::Vulnerable)
            .count();

        let count_hint = if sub_vuln > 0 {
            format!("{} ({} vulnerable){}", red, sub_vuln, reset)
        } else {
            format!("{} (ok){}", green, reset)
        };
        println!(
            "{}▸ [{}] {}{}{}",
            bold, tag, title, reset, count_hint
        );
        println!(
            "{}  ----------------------------------------------------------------------{}",
            dim, reset
        );

        for item in sub_items {
            let (badge_color, badge_text) = match item.status {
                PostureStatus::Secured => (green, "SECURED   "),
                PostureStatus::Expected => (cyan, "EXPECTED  "),
                PostureStatus::Vulnerable => (red, "VULNERABLE"),
                PostureStatus::Unsupported => (yellow, "N/A       "),
            };
            println!(
                "  [{}{}{}] {} = '{}'{} (baseline: {}){}",
                badge_color,
                badge_text,
                reset,
                item.key,
                item.actual,
                dim,
                item.recommended,
                reset
            );
            if item.status != PostureStatus::Secured {
                println!("               {}-> {}{}", dim, item.detail, reset);
            }
        }
    }

    let b_col = score_color(summary.baseline_score, green, yellow, red);
    let p_col = score_color(summary.profile_score, green, yellow, red);
    println!(
        "{}========================================================================{}",
        dim, reset
    );
    println!(
        "{}Summary:{} {}{} secured{}, {}{} expected{} (profile trade-off), {}{} vulnerable{}",
        bold,
        reset,
        green,
        summary.secured,
        reset,
        cyan,
        summary.expected,
        reset,
        if summary.vulnerable > 0 { red } else { green },
        summary.vulnerable,
        reset
    );
    println!(
        "{}Score:{}   baseline {}{}/100{}, profile compliance {}{}/100{}",
        bold,
        reset,
        b_col,
        summary.baseline_score,
        reset,
        p_col,
        summary.profile_score,
        reset
    );

    Ok(())
}

async fn run_offline(cmd: Commands, cfg: &AppConfig) -> Result<()> {
    let loader = build_loader(cfg);
    let mgr = build_tx_manager(cfg);

    match cmd {
        Commands::List => {
            for p in loader.list_profiles()? {
                println!("{}", p);
            }
        }
        Commands::Status => {
            println!("{}", serde_json::to_string_pretty(&mgr.load_state()?)?);
        }
        Commands::Diff { profile, json } => {
            let (prof, _, _) = loader.load_resolved(&profile)?;
            let items = mgr.diff(&prof).await?;
            print_diff(&profile, &serde_json::to_string_pretty(&items)?, json)?;
        }
        Commands::Audit { json, quiet } => {
            let state = mgr.load_state()?;
            let Some(active) = state.active_profile else {
                bail!("No active profile to audit");
            };
            let (prof, _, _) = loader.load_resolved(&active)?;
            let items = mgr.audit(&prof).await?;
            print_audit(&serde_json::to_string_pretty(&items)?, json, quiet)?;
        }
        Commands::Apply { profile, timeout } => {
            let (prof, canonical, sha256) = loader.load_resolved(&profile)?;
            let pending = mgr.begin_apply(&prof, &canonical, sha256, timeout).await?;
            println!("Applied offline runtime profile '{}' (tx: {})", profile, pending.transaction_id);
        }
        Commands::Confirm { transaction } => {
            let expected = if transaction.is_empty() {
                None
            } else {
                Some(transaction.as_str())
            };
            let active = mgr.confirm(expected).await?;
            println!("Confirmed offline. Active profile: {}", active);
        }
        Commands::Rollback { transaction } => {
            let expected = if transaction.is_empty() {
                None
            } else {
                Some(transaction.as_str())
            };
            let tx_id = mgr.rollback(expected).await?;
            println!("Rolled back offline transaction: {}", tx_id);
        }
        Commands::Lint { .. } | Commands::Doctor { .. } | Commands::Posture { .. } | Commands::Keygen { .. } | Commands::Sign { .. } | Commands::Verify { .. } | Commands::Completions { .. } => {
            unreachable!()
        }
    }
    Ok(())
}

fn print_diff(profile: &str, raw_json: &str, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", raw_json);
        return Ok(());
    }
    let items: Vec<DiffItem> = serde_json::from_str(raw_json)?;
    if items.is_empty() {
        println!("No changes required for profile '{}'.", profile);
    } else {
        for item in items {
            let warn = item
                .shadowed_by
                .map(|f| format!(" [WARNING: shadowed by {}]", f))
                .unwrap_or_default();
            println!(
                "[{}] {}: {} -> {}{}",
                item.subsystem, item.key, item.current, item.target, warn
            );
        }
    }
    Ok(())
}

fn print_audit(raw_json: &str, as_json: bool, quiet: bool) -> Result<()> {
    let items: Vec<AuditItem> = serde_json::from_str(raw_json)?;
    let drift_count = items.iter().filter(|i| i.status == AuditStatus::Drift).count();
    let pass_count = items.iter().filter(|i| i.status == AuditStatus::Pass).count();

    if as_json {
        println!("{}", raw_json);
    } else if !quiet {
        for item in &items {
            let mark = match item.status {
                AuditStatus::Pass => "PASS",
                AuditStatus::Drift => "DRIFT",
                AuditStatus::Unsupported => "UNSUPPORTED",
            };
            let note = item
                .note
                .as_ref()
                .map(|n| format!(" ({})", n))
                .unwrap_or_default();
            println!(
                "[{}] [{}] {}: expected='{}', actual='{}'{}",
                mark, item.subsystem, item.key, item.expected, item.actual, note
            );
        }
        println!(
            "Audit summary: {}/{} compliant ({} drift)",
            pass_count,
            items.len(),
            drift_count
        );
    }

    if drift_count > 0 {
        std::process::exit(1);
    }
    Ok(())
}

fn print_completions(shell: Shell) {
    let mut cmd = Cli::command();
    let mut buf = Vec::new();
    generate(shell, &mut cmd, "secureprofilectl", &mut buf);
    let base_script = String::from_utf8_lossy(&buf);

    match shell {
        Shell::Bash => {
            // Enhance generated bash completion so subcommands taking <PROFILE> complete live profile names
            let enhanced = base_script.replace(
                "complete -F _secureprofilectl -o nosort -o bashdefault -o default secureprofilectl",
                r#"_secureprofilectl_dynamic_profiles() {
    local cur prev subcmd=""
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev=""
    if [[ ${COMP_CWORD} -gt 0 ]]; then
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    fi
    for ((i=1; i<COMP_CWORD; i++)); do
        case "${COMP_WORDS[i]}" in
            apply|diff|lint|sign|verify)
                subcmd="${COMP_WORDS[i]}"
                break
                ;;
        esac
    done
    if [[ -n "${subcmd}" && "${cur}" != -* && "${prev}" != "--private-key" && "${prev}" != "--timeout" ]]; then
        local profiles
        profiles="$(secureprofilectl list 2>/dev/null)"
        if [[ -n "${profiles}" ]]; then
            COMPREPLY=( $(compgen -W "${profiles}" -- "${cur}") )
            return 0
        fi
    fi
    _secureprofilectl "$@"
}
complete -F _secureprofilectl_dynamic_profiles -o nosort -o bashdefault -o default secureprofilectl"#,
            );
            print!("{}", enhanced);
        }
        Shell::Zsh => {
            print!("{}", base_script);
            println!(
                "\n# Dynamic profile name completion helper\n\
                 _secureprofilectl_profiles() {{\n  \
                   local -a profiles\n  \
                   profiles=(${{(f)\"$(secureprofilectl list 2>/dev/null)\"}})\n  \
                   _describe 'profile' profiles\n\
                 }}\n\
                 compdef '_arguments \"1:command:(list status doctor diff audit posture apply confirm rollback lint keygen sign verify completions)\" \"2:profile:_secureprofilectl_profiles\"' secureprofilectl"
            );
        }
        Shell::Fish => {
            print!("{}", base_script);
            println!(
                "\n# Dynamic profile name completion for subcommands taking <PROFILE>\n\
                 for __sp_sub in apply diff lint sign verify\n  \
                   complete -c secureprofilectl -n \"__fish_seen_subcommand_from $__sp_sub\" -f -a \"(secureprofilectl list 2>/dev/null)\"\n\
                 end"
            );
        }
        _ => {
            print!("{}", base_script);
        }
    }
}
