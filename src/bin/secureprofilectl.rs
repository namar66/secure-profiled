use anyhow::{bail, Context, Result};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{generate, Shell};
use secure_profiled::advisor::{
    analyze_unit, build_wizard_profile, detect_installed_wizard_units, suggest_profile,
    AdvisorRole, AdvisorStrictness, ProbeOutcome, UnitProbeOptions, WizardSpec,
};
use secure_profiled::audit_log::{parse_since_duration, AuditActor, AuditLogEntry, AuditLogger};
use secure_profiled::backends::{AuditItem, AuditStatus, DiffItem, SystemPaths};
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::facts::{
    collect_host_facts, default_facts_path, export_host_facts_file, remove_stale_facts_file,
};
use secure_profiled::oscap::{import_oscap_arf_file, OscapImportOptions};
use secure_profiled::posture::{
    evaluate_posture_report, PostureItem, PostureReport, PostureStatus,
};
use secure_profiled::repair::{
    partition_unverified_audit_items, run_repair, CheckHealth, RepairOptions, RepairReport,
};
use secure_profiled::signing::{
    detached_sig_target, generate_keypair, sign_profile_to_sig_path, SignaturePolicy,
};
use secure_profiled::transaction::ActiveState;
use secure_profiled::{
    build_loader, build_tx_manager, default_facts_export, default_facts_group,
    default_facts_mode_str, default_signature_policy, parse_facts_mode, validate_facts_group_name,
    AppConfig,
};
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
    fn get_history(&self, since_secs: u64) -> zbus::Result<String>;
    fn diff(&self, profile_name: &str) -> zbus::Result<String>;
    fn repair_scan(&self) -> zbus::Result<String>;
    fn audit(&self) -> zbus::Result<String>;
    fn apply_profile(&self, profile_name: &str, timeout_secs: u64) -> zbus::Result<String>;
    fn confirm(&self, expected_tx_id: &str) -> zbus::Result<String>;
    fn rollback(&self, expected_tx_id: &str) -> zbus::Result<String>;
    fn generate_keypair(
        &self,
        private_key_path: &str,
        public_key_path: &str,
    ) -> zbus::Result<String>;
    fn sign_profile(&self, profile_or_path: &str, private_key_path: &str) -> zbus::Result<String>;
    fn suggest_wizard_profile(&self, spec_json: &str) -> zbus::Result<String>;
    fn save_custom_profile(
        &self,
        profile_name: &str,
        toml_content: &str,
        sign_after_save: bool,
    ) -> zbus::Result<String>;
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
    #[arg(
        long,
        global = true,
        default_value = "/usr/lib/secure-profiled/profiles"
    )]
    profiles_dir: PathBuf,

    /// Administrator profile and overrides.d directory
    #[arg(long, global = true, default_value = "/etc/secure-profiled/profiles")]
    etc_profiles_dir: PathBuf,

    /// Detached signatures directory for vendor/system profiles
    #[arg(long, global = true, default_value = "/etc/secure-profiled/signatures")]
    signatures_dir: PathBuf,

    /// Administrator trusted public keys directory (*.pub)
    #[arg(
        long,
        global = true,
        default_value = "/etc/secure-profiled/trusted-keys.d"
    )]
    trusted_keys_dir: PathBuf,

    /// Vendor read-only trusted public keys directory (*.pub)
    #[arg(
        long,
        global = true,
        default_value = "/usr/share/secure-profiled/trusted-keys.d"
    )]
    vendor_trusted_keys_dir: PathBuf,

    /// Detached Ed25519 signature policy (off, warn, enforce)
    #[arg(long, global = true, default_value_t = default_signature_policy())]
    signature_policy: SignaturePolicy,

    /// Enable automatic export of /run/secure-profiled/facts.json (true/false)
    #[arg(long, global = true, default_value_t = default_facts_export(), action = clap::ArgAction::Set)]
    facts_export: bool,

    /// Octal permissions for exported facts.json (default: 0640; e.g. 0640, 0600, 0644)
    #[arg(long, global = true, default_value_t = default_facts_mode_str())]
    facts_mode: String,

    /// Optional group owner for exported facts.json (e.g. osquery)
    #[arg(long, global = true)]
    facts_group: Option<String>,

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
    /// List curated sysctl parameters with categories, descriptions, and valid choices
    SysctlCatalog {
        /// Optional category filter (kernel, network, fs, vm, advanced)
        #[arg(long)]
        category: Option<String>,
        /// Output catalog as JSON
        #[arg(long)]
        json: bool,
    },
    /// List available security profiles
    List,
    /// Show active profile and pending transactions
    Status,
    /// Show recovery state and details/reason of the last transaction or rollback
    RecoveryStatus {
        #[arg(long)]
        json: bool,
    },
    /// Diagnose state consistency and safely repair orphaned artifacts or state files
    Repair {
        /// Clean up safe artifacts (stale .tmp files, orphaned watchdogs/dirty markers, missing audit.jsonl)
        #[arg(long)]
        fix_safe: bool,
        /// Reconstruct state.json from /etc managed drop-ins after verifying profile signatures
        #[arg(long)]
        rebuild_state: bool,
        /// Reconstruct firewalld-owned.json manifest from active profile and live firewalld zone
        #[arg(long)]
        rebuild_firewalld_manifest: bool,
        /// Clear recovery_required flag after verifying profile signatures and live audit compliance
        #[arg(long)]
        exit_recovery: bool,
        /// Allow --rebuild-state to overwrite an already valid state.json
        #[arg(long)]
        force: bool,
        /// Output structured JSON repair report
        #[arg(long)]
        json: bool,
    },
    /// View structured audit history of profile operations (who, when, what changed)
    History {
        /// Filter entries to a recent time window (e.g. 30m, 24h, 7d, 2w)
        #[arg(long)]
        since: Option<String>,
        /// Output audit history as JSON
        #[arg(long)]
        json: bool,
    },
    /// Collect a diagnostic .tar.gz archive (doctor, status, audit, posture, history, journal)
    SupportBundle {
        /// Output path for the generated .tar.gz archive
        #[arg(long)]
        output: Option<PathBuf>,
        /// Redact usernames, /home paths, hostname, IP addresses, and sensitive log lines
        #[arg(long)]
        redact: bool,
    },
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
    /// Export static JSON security facts for FleetDM / osquery integration
    ExportFacts {
        /// Destination JSON path (default: /run/secure-profiled/facts.json)
        #[arg(long)]
        output: Option<PathBuf>,
        /// Print facts JSON to stdout instead of writing a file
        #[arg(long)]
        stdout: bool,
        /// Skip writing when facts_export is disabled (used by systemd timer)
        #[arg(long)]
        if_enabled: bool,
    },
    /// Apply a security profile (defaults to profile's rollback_timeout if --timeout is omitted)
    Apply {
        profile: String,
        #[arg(long)]
        timeout: Option<u64>,
        /// Idempotent orchestrator mode: skip if already active with 0 drift, otherwise apply, run health checks, and confirm immediately
        #[arg(long)]
        auto_confirm: bool,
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
        #[arg(
            long,
            default_value = "/etc/secure-profiled/trusted-keys.d/local-admin.pub"
        )]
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
    /// Analyze a systemd service via systemd-analyze security and suggest sandbox overrides
    AnalyzeUnit {
        /// Target systemd service unit (e.g. nginx.service)
        unit: String,
        /// Hardening strictness level (balanced, strict)
        #[arg(long, value_enum, default_value_t = AdvisorStrictness::Balanced)]
        strictness: AdvisorStrictness,
        /// Test suggested directives live in /run and revert any directive that breaks the unit
        #[arg(long)]
        probe: bool,
        /// Optional health-check shell command to run after restarting the unit during --probe
        #[arg(long)]
        test_cmd: Option<String>,
        /// Output report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Import failed (or all) rules from an OpenSCAP ARF / XCCDF XML report into a TOML profile
    ImportOscap {
        /// Path to OpenSCAP ARF or XCCDF TestResult XML report
        report: PathBuf,
        /// Name for the generated profile
        #[arg(long, default_value = "oscap-imported")]
        name: String,
        /// Parent profile to inherit from (use empty string for standalone)
        #[arg(long, default_value = "base")]
        inherits: String,
        /// Include passed rules in addition to failed rules
        #[arg(long)]
        include_passed: bool,
        /// Keep settings even if already defined by the parent profile
        #[arg(long)]
        no_dedup: bool,
        /// Specific <TestResult id="..."> to import when the ARF report contains multiple runs
        #[arg(long)]
        test_result_id: Option<String>,
        /// Optional output path to write the generated .toml profile
        #[arg(long)]
        out: Option<PathBuf>,
        /// Output structured JSON import report
        #[arg(long)]
        json: bool,
    },
    /// Generate a host-tailored profile template from live sockets, DNS, and kernel capabilities
    SuggestProfile {
        /// Name for the generated profile
        name: String,
        /// Target host role (server, workstation)
        #[arg(long, value_enum, default_value_t = AdvisorRole::Server)]
        role: AdvisorRole,
        /// Parent profile to inherit from
        #[arg(long, default_value = "base")]
        inherits: String,
        /// Optional output path to write the generated .toml file
        #[arg(long)]
        out: Option<PathBuf>,
        /// Output report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Interactive (or --non-interactive) step-by-step wizard to create, probe, save, and sign a custom profile
    Wizard {
        /// Profile name (prompted interactively if omitted)
        #[arg(long)]
        name: Option<String>,
        /// Optional profile description
        #[arg(long)]
        description: Option<String>,
        /// Target host role (server, workstation)
        #[arg(long, value_enum)]
        role: Option<AdvisorRole>,
        /// Parent profile to inherit from (e.g. base, cis-workstation-l1, cis-server-l1)
        #[arg(long)]
        inherits: Option<String>,
        /// Override firewalld default_zone (e.g. drop, public, home)
        #[arg(long)]
        zone: Option<String>,
        /// Comma-separated list of firewalld services to open (e.g. ssh,http,https)
        #[arg(long)]
        services: Option<String>,
        /// Enable container/Podman/Flatpak user namespaces & loose rp_filter
        #[arg(long)]
        containers: Option<bool>,
        /// Enable passive UEFI Secure Boot check ([meta] check_secure_boot)
        #[arg(long)]
        secure_boot: Option<bool>,
        /// Comma-separated systemd service units to harden (e.g. nginx.service,cups.service)
        #[arg(long)]
        units: Option<String>,
        /// Hardening strictness for selected units (balanced, strict)
        #[arg(long, value_enum, default_value_t = AdvisorStrictness::Balanced)]
        strictness: AdvisorStrictness,
        /// Run live /run sandbox probing on selected units before saving
        #[arg(long)]
        probe_units: bool,
        /// Optional health-check command to run when --probe-units is enabled
        #[arg(long)]
        test_cmd: Option<String>,
        /// Sign the created profile with /etc/secure-profiled/signing.key after saving
        #[arg(long)]
        sign: bool,
        /// Custom output file path (defaults to /etc/secure-profiled/profiles/<name>.toml)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Run without interactive stdin prompts using provided flags and host-detected defaults
        #[arg(long)]
        non_interactive: bool,
        /// Output wizard report as JSON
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
    let facts_mode = parse_facts_mode(&cli.facts_mode)?;
    let facts_group = match cli.facts_group {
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
        profiles_dir: cli.profiles_dir,
        etc_profiles_dir: cli.etc_profiles_dir,
        signatures_dir: cli.signatures_dir,
        trusted_keys_dir: cli.trusted_keys_dir,
        vendor_trusted_keys_dir: cli.vendor_trusted_keys_dir,
        signature_policy: cli.signature_policy,
        facts_export: cli.facts_export,
        facts_mode,
        facts_group,
        state_dir: cli.state_dir,
        run_root: cli.run_root,
        etc_root: cli.etc_root,
        dry_run_mode: cli.session_bus,
        enable_watchdog: !cli.no_watchdog && !cli.session_bus,
    };
    cfg.validate_dry_run_paths()?;

    if let Commands::Keygen {
        private_key,
        public_key,
    } = &cli.command
    {
        if cfg.dry_run_mode {
            secure_profiled::validate_dry_run_output_path(private_key)?;
            secure_profiled::validate_dry_run_output_path(public_key)?;
        }
        let fp = if cli.offline {
            let res = generate_keypair(private_key, public_key)?;
            AuditLogger::new(cfg.state_dir.clone()).append(
                &AuditActor::current_process("offline-cli"),
                "keygen",
                "<keys>",
                None,
                "success",
                Some(format!("Generated keypair {}", res)),
            );
            res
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
            let explicit_path =
                (profile.contains('/') || profile.ends_with(".toml")) && candidate.is_file();
            let toml_path = if explicit_path {
                candidate
            } else {
                let loader = build_loader(&cfg);
                loader.find_profile_file_public(profile)?
            };
            let target_sig =
                detached_sig_target(&toml_path, &cfg.profiles_dir, &cfg.signatures_dir);
            if cfg.dry_run_mode {
                secure_profiled::validate_dry_run_output_path(&target_sig)?;
            }
            let sig_path = sign_profile_to_sig_path(&toml_path, private_key, &target_sig)?;
            AuditLogger::new(cfg.state_dir.clone()).append(
                &AuditActor::current_process("offline-cli"),
                "sign",
                profile,
                None,
                "success",
                Some(format!("Signed -> {}", sig_path.display())),
            );
            println!("Signed {} -> {}", toml_path.display(), sig_path.display());
        } else {
            let conn = if cli.session_bus {
                Connection::session().await?
            } else {
                Connection::system().await?
            };
            let candidate = PathBuf::from(profile);
            let explicit_path =
                (profile.contains('/') || profile.ends_with(".toml")) && candidate.is_file();
            let target_arg = if explicit_path {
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

    if let Commands::AnalyzeUnit {
        unit,
        strictness,
        probe,
        test_cmd,
        json,
    } = &cli.command
    {
        let paths = SystemPaths::live(
            cfg.state_dir.clone(),
            cfg.run_root.clone(),
            cfg.etc_root.clone(),
            cfg.dry_run_mode,
        );
        let opts = UnitProbeOptions {
            run_probe: *probe,
            settle_millis: 1000,
            test_cmd: test_cmd.clone(),
        };
        let report = analyze_unit(&paths, unit, *strictness, &opts).await?;
        if *json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            let est_tag = if report.exposure_is_estimated {
                " [estimated]"
            } else {
                ""
            };
            println!(
                "Unit Security Analysis: {} (exposure: {:.1}/10.0{}, strictness: {:?}, probe: {}, leave_untouched: {})",
                report.unit,
                report.overall_exposure,
                est_tag,
                report.strictness,
                report.probe_executed,
                report.recommend_leave_untouched
            );
            println!("------------------------------------------------------------------------");
            for w in &report.warnings {
                println!("WARNING: {}", w);
            }
            for s in &report.suggestions {
                let status_tag = match s.probe_status {
                    Some(ProbeOutcome::Passed) => " [PROBE: PASS]",
                    Some(ProbeOutcome::FailedReverted) => " [PROBE: FAILED -> REVERTED]",
                    Some(ProbeOutcome::Skipped) => " [PROBE: SKIPPED]",
                    None => "",
                };
                println!(
                    "  - {} = {:?}{} ({})",
                    s.directive, s.suggested_value, status_tag, s.reason
                );
            }
            println!("------------------------------------------------------------------------");
            println!("{}", report.rendered_toml_override);
        }
        return Ok(());
    }

    if let Commands::ImportOscap {
        report,
        name,
        inherits,
        include_passed,
        no_dedup,
        test_result_id,
        out,
        json,
    } = &cli.command
    {
        let inherits_opt = if inherits.trim().is_empty() {
            None
        } else {
            Some(inherits.trim().to_string())
        };
        let opts = OscapImportOptions {
            profile_name: name.clone(),
            inherits: inherits_opt,
            include_passed: *include_passed,
            deduplicate_inherited: !*no_dedup,
            test_result_id: test_result_id.clone(),
        };
        let imp = import_oscap_arf_file(&cfg, report, &opts)?;
        if let Some(out_path) = out {
            if cfg.dry_run_mode {
                secure_profiled::validate_dry_run_output_path(out_path)?;
            }
            if let Ok(meta) = std::fs::symlink_metadata(out_path) {
                if meta.file_type().is_symlink() {
                    bail!(
                        "Refusing to write imported profile to symlink '{}'",
                        out_path.display()
                    );
                }
            }
            secure_profiled::backends::atomic_write_synced(out_path, &imp.rendered_profile_toml)?;
        }
        if *json {
            println!("{}", serde_json::to_string_pretty(&imp)?);
        } else {
            println!(
                "OpenSCAP Import Report: '{}' (source: {}, inherits: {})",
                imp.profile_name,
                imp.source_file,
                imp.inherits.as_deref().unwrap_or("<none>")
            );
            println!(
                "Results parsed : {} total ({} failed, {} passed) -> {} mapped, {} unmapped",
                imp.total_rule_results,
                imp.evaluated_failures,
                imp.evaluated_passes,
                imp.mapped_controls.len(),
                imp.unmapped_rules.len()
            );
            if !imp.mapped_controls.is_empty() {
                println!("Mapped controls:");
                for m in &imp.mapped_controls {
                    println!(
                        "  - [{}] {} -> {} ({})",
                        m.oscap_result, m.rule_id, m.subsystem, m.setting
                    );
                }
            }
            for w in &imp.warnings {
                eprintln!("Warning: {}", w);
            }
            if let Some(out_path) = out {
                println!("Saved imported profile TOML to {}", out_path.display());
            } else {
                println!("--- Generated Profile TOML ---");
                print!("{}", imp.rendered_profile_toml);
            }
        }
        return Ok(());
    }

    if let Commands::SuggestProfile {
        name,
        role,
        inherits,
        out,
        json,
    } = &cli.command
    {
        let paths = SystemPaths::live(
            cfg.state_dir.clone(),
            cfg.run_root.clone(),
            cfg.etc_root.clone(),
            cfg.dry_run_mode,
        );
        let report = suggest_profile(&cfg, &paths, name, *role, inherits).await?;
        if let Some(out_path) = out {
            if cfg.dry_run_mode {
                secure_profiled::validate_dry_run_output_path(out_path)?;
            }
            if let Ok(meta) = std::fs::symlink_metadata(out_path) {
                if meta.file_type().is_symlink() {
                    bail!(
                        "Refusing to write suggested profile to symlink '{}'",
                        out_path.display()
                    );
                }
            }
            secure_profiled::backends::atomic_write_synced(
                out_path,
                &report.rendered_profile_toml,
            )?;
            eprintln!("Wrote suggested profile to {}", out_path.display());
        }
        if *json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            for w in &report.warnings {
                eprintln!("WARNING: {}", w);
            }
            for n in &report.notes {
                eprintln!("INFO: {}", n);
            }
            println!("{}", report.rendered_profile_toml);
        }
        return Ok(());
    }

    if let Commands::Wizard {
        name,
        description,
        role,
        inherits,
        zone,
        services,
        containers,
        secure_boot,
        units,
        strictness,
        probe_units,
        test_cmd,
        sign,
        out,
        non_interactive,
        json,
    } = &cli.command
    {
        return run_wizard(
            &cfg,
            cli.offline,
            WizardCliArgs {
                name: name.clone(),
                description: description.clone(),
                role: *role,
                inherits: inherits.clone(),
                zone: zone.clone(),
                services: services.clone(),
                containers: *containers,
                secure_boot: *secure_boot,
                units: units.clone(),
                strictness: *strictness,
                probe_units: *probe_units,
                test_cmd: test_cmd.clone(),
                sign: *sign,
                out: out.clone(),
                non_interactive: *non_interactive,
                json: *json,
            },
        )
        .await;
    }

    if let Commands::SysctlCatalog { category, json } = &cli.command {
        use secure_profiled::sysctl_catalog::{sysctl_catalog_filtered, SysctlCategory};
        let cat = match category.as_deref() {
            None => None,
            Some("kernel") => Some(SysctlCategory::Kernel),
            Some("network") => Some(SysctlCategory::Network),
            Some("fs") => Some(SysctlCategory::Fs),
            Some("vm") => Some(SysctlCategory::Vm),
            Some("advanced") => Some(SysctlCategory::Advanced),
            Some(other) => bail!(
                "Unknown category '{}' (expected: kernel, network, fs, vm, advanced)",
                other
            ),
        };
        let entries = sysctl_catalog_filtered(cat);
        if *json {
            println!("{}", serde_json::to_string_pretty(&entries)?);
        } else {
            for e in entries {
                let lock = if e.one_way_lock {
                    " [ONE-WAY LOCK]"
                } else {
                    ""
                };
                println!(
                    "[{:?}] {} (rec: {}){}",
                    e.category, e.key, e.recommended, lock
                );
                println!("    {}", e.description);
                for ch in &e.choices {
                    println!("      - {} : {}", ch.value, ch.label);
                }
                if let Some(n) = &e.note {
                    println!("      Note: {}", n);
                }
            }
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
        println!(
            "  - target units: {:?}",
            resolved.services.hardening.targets
        );
        if !resolved.services.hardening.optional_targets.is_empty() {
            println!(
                "  - optional target units: {:?}",
                resolved.services.hardening.optional_targets
            );
        }
        return Ok(());
    }

    if let Commands::SupportBundle { output, redact } = &cli.command {
        return run_support_bundle(&cfg, cli.offline, output.clone(), *redact).await;
    }

    if let Commands::Doctor { json } = &cli.command {
        return run_doctor(&cfg, cli.offline, *json).await;
    }

    if let Commands::ExportFacts {
        output,
        stdout,
        if_enabled,
    } = &cli.command
    {
        let out_path = output
            .clone()
            .unwrap_or_else(|| default_facts_path(&cfg.run_root));
        if *if_enabled && !cfg.facts_export {
            if !*stdout {
                if cfg.dry_run_mode {
                    secure_profiled::validate_dry_run_output_path(&out_path)?;
                }
                remove_stale_facts_file(&out_path);
            }
            return Ok(());
        }
        let mgr = build_tx_manager(&cfg);
        if *stdout {
            let facts = collect_host_facts(&cfg, &mgr).await?;
            println!("{}", serde_json::to_string_pretty(&facts)?);
        } else {
            if let Err(e) = export_host_facts_file(&cfg, &mgr, &out_path).await {
                if e.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::PermissionDenied)
                }) {
                    bail!(
                        "Permission denied writing {}: run with sudo ('sudo secureprofilectl export-facts'), pass '--stdout', or specify '--output <path>'",
                        out_path.display()
                    );
                }
                return Err(e);
            }
            println!("Exported host security facts to {}", out_path.display());
        }
        return Ok(());
    }

    if let Commands::Repair {
        fix_safe,
        rebuild_state,
        rebuild_firewalld_manifest,
        exit_recovery,
        force,
        json,
    } = &cli.command
    {
        let opts = RepairOptions {
            fix_safe: *fix_safe,
            rebuild_state: *rebuild_state,
            rebuild_firewalld_manifest: *rebuild_firewalld_manifest,
            exit_recovery: *exit_recovery,
            force: *force,
        };
        if opts.has_mutations()
            && !cli.offline
            && !(cli.session_bus
                && cfg.etc_root != std::path::Path::new("/etc")
                && cfg.state_dir != std::path::Path::new("/var/lib/secure-profiled"))
        {
            bail!(
                "Mutating repair flags (--fix-safe, --rebuild-state, --rebuild-firewalld-manifest, --exit-recovery) must be run locally with root privileges via 'sudo secureprofilectl --offline repair ...'"
            );
        }
        if !opts.has_mutations() && !cli.offline {
            let conn_res = if cli.session_bus {
                Connection::session().await
            } else {
                Connection::system().await
            };
            if let Ok(conn) = conn_res {
                if let Ok(proxy) = SecureProfileManagerProxy::new(&conn).await {
                    match proxy.repair_scan().await {
                        Ok(raw) => {
                            let report: RepairReport = serde_json::from_str(&raw)?;
                            print_repair_report(&report, *json)?;
                            return Ok(());
                        }
                        Err(e) if !is_dbus_unreachable_error(&e) => {
                            return Err(e.into());
                        }
                        Err(e) => {
                            eprintln!(
                                "Warning: secure-profiled D-Bus daemon is unreachable ({}); running local repair scan.",
                                e
                            );
                        }
                    }
                }
            }
        }
        let mgr = build_tx_manager(&cfg);
        let paths = SystemPaths::live(
            cfg.state_dir.clone(),
            cfg.run_root.clone(),
            cfg.etc_root.clone(),
            cfg.dry_run_mode,
        );
        let report = run_repair(&cfg, &mgr, &paths, &opts).await?;
        print_repair_report(&report, *json)?;
        return Ok(());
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
        Commands::RecoveryStatus { json } => {
            let raw = proxy.get_status().await?;
            let state: ActiveState = serde_json::from_str(&raw)?;
            print_recovery_status(&state, json)?;
        }
        Commands::Repair { .. } => unreachable!(),
        Commands::History { since, json } => {
            let since_secs = match since {
                Some(ref spec) => parse_since_duration(spec)?,
                None => 0,
            };
            let raw = proxy.get_history(since_secs).await?;
            let entries: Vec<AuditLogEntry> = serde_json::from_str(&raw)?;
            print_history(&entries, json)?;
        }
        Commands::Diff { profile, json } => {
            let raw = proxy.diff(&profile).await?;
            print_diff(&profile, &raw, json)?;
        }
        Commands::Audit { json, quiet } => {
            let raw = proxy.audit().await?;
            print_audit(&raw, json, quiet)?;
        }
        Commands::Apply {
            profile,
            timeout,
            auto_confirm,
        } => {
            let status_raw = proxy.get_status().await?;
            let daemon_state: ActiveState = serde_json::from_str(&status_raw)?;
            let daemon_pol = daemon_state
                .signature_policy
                .unwrap_or(SignaturePolicy::Off);
            let pol_rank = |p: SignaturePolicy| match p {
                SignaturePolicy::Off => 0,
                SignaturePolicy::Warn => 1,
                SignaturePolicy::Enforce => 2,
            };
            if pol_rank(cfg.signature_policy) > pol_rank(daemon_pol) {
                bail!(
                    "Refusing online apply: CLI requested --signature-policy {:?}, but running secure-profiled daemon is configured with {:?}. Restart secure-profiled with --signature-policy enforce or run with --offline.",
                    cfg.signature_policy,
                    daemon_pol
                );
            }
            if auto_confirm
                && daemon_state.pending_transaction.is_none()
                && !daemon_state.recovery_required
                && daemon_state.active_profile.as_deref() == Some(profile.as_str())
            {
                if let Ok(audit_raw) = proxy.audit().await {
                    if let Ok(items) = serde_json::from_str::<Vec<AuditItem>>(&audit_raw) {
                        let (drifted, unsupported) = partition_unverified_audit_items(&items);
                        if drifted.is_empty() && unsupported.is_empty() {
                            println!(
                                "Profile '{}' is already active and compliant (0 drift); no changes applied.",
                                profile
                            );
                            return Ok(());
                        }
                        if drifted.is_empty() && !unsupported.is_empty() {
                            eprintln!(
                                "Note: active profile '{}' has unverified/unsupported control(s) ({}); not skipping --auto-confirm.",
                                profile,
                                unsupported.join(", ")
                            );
                        }
                    }
                }
            }
            let tx_id = proxy.apply_profile(&profile, timeout.unwrap_or(0)).await?;
            if auto_confirm {
                let post_state = match proxy.get_status().await {
                    Ok(raw) => match serde_json::from_str::<ActiveState>(&raw) {
                        Ok(state) => state,
                        Err(status_err) => {
                            if let Err(rb_err) = proxy.rollback(&tx_id).await {
                                bail!(
                                    "Auto-confirm status parsing failed ({}) AND rollback of tx '{}' failed ({})",
                                    status_err, tx_id, rb_err
                                );
                            }
                            bail!(
                                "Auto-confirm status parsing failed ({}); rolled back tx '{}'",
                                status_err,
                                tx_id
                            );
                        }
                    },
                    Err(status_err) => {
                        if let Err(rb_err) = proxy.rollback(&tx_id).await {
                            bail!(
                                "Auto-confirm status check failed ({}) AND rollback of tx '{}' failed ({})",
                                status_err, tx_id, rb_err
                            );
                        }
                        bail!(
                            "Auto-confirm status check failed ({}); rolled back tx '{}'",
                            status_err,
                            tx_id
                        );
                    }
                };
                if post_state.pending_reboot || !post_state.pending_reboot_reasons.is_empty() {
                    let reasons = if post_state.pending_reboot_reasons.is_empty() {
                        "pending reboot".to_string()
                    } else {
                        post_state.pending_reboot_reasons.join("; ")
                    };
                    bail!(
                        "Refusing --auto-confirm because one-way kernel locks or reboot-pending changes were applied ({}) (tx '{}'). Confirm or roll back manually.",
                        reasons, tx_id
                    );
                }
                match proxy.confirm(&tx_id).await {
                    Ok(active) => {
                        println!(
                            "Applied and auto-confirmed profile '{}' (transaction: {}) -> persisted to /etc.",
                            active, tx_id
                        );
                    }
                    Err(confirm_err) => {
                        if let Err(rb_err) = proxy.rollback(&tx_id).await {
                            bail!(
                                "Auto-confirm failed ({}) AND rollback of tx '{}' failed ({})",
                                confirm_err,
                                tx_id,
                                rb_err
                            );
                        }
                        bail!(
                            "Auto-confirm failed ({}); rolled back tx '{}'",
                            confirm_err,
                            tx_id
                        );
                    }
                }
            } else {
                println!(
                    "Applied runtime profile '{}' (transaction: {})",
                    profile, tx_id
                );
                println!(
                    "Run 'secureprofilectl confirm' before the rollback timer expires to persist to /etc."
                );
            }
        }
        Commands::Confirm { transaction } => {
            let active = proxy.confirm(&transaction).await?;
            println!("Confirmed. Active profile '{}' persisted to /etc.", active);
        }
        Commands::Rollback { transaction } => {
            let tx_id = proxy.rollback(&transaction).await?;
            println!("Rolled back transaction: {}", tx_id);
        }
        Commands::Lint { .. }
        | Commands::Doctor { .. }
        | Commands::ExportFacts { .. }
        | Commands::SupportBundle { .. }
        | Commands::Posture { .. }
        | Commands::Keygen { .. }
        | Commands::Sign { .. }
        | Commands::Verify { .. }
        | Commands::AnalyzeUnit { .. }
        | Commands::ImportOscap { .. }
        | Commands::SuggestProfile { .. }
        | Commands::Wizard { .. }
        | Commands::SysctlCatalog { .. }
        | Commands::Completions { .. } => {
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
                    Err(e) if !is_dbus_unreachable_error(&e) => {
                        return Err(e.into());
                    }
                    Err(e) => {
                        eprintln!(
                            "Warning: secure-profiled D-Bus daemon is unreachable ({}); running local capability probe.",
                            e
                        );
                        SystemCapabilities::probe(cfg).await
                    }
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
    let sb_label = match caps.boot.secure_boot {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "n/a",
    };
    let iommu_label = match caps.boot.iommu_enabled {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "n/a",
    };
    println!(
        "Boot / Firmware   : {} (SecureBoot: {}, TPM: {}, lockdown: {}, IOMMU: {}, CPU mitigations: {})",
        if caps.boot.uefi { "UEFI" } else { "BIOS/non-EFI" },
        sb_label,
        if caps.boot.tpm_present { "present" } else { "absent" },
        caps.boot.lockdown_mode.as_deref().unwrap_or("n/a"),
        iommu_label,
        if caps.boot.cpu_vulnerabilities_total == 0 {
            "n/a".to_string()
        } else if caps.boot.vulnerable_cpu_mitigations.is_empty() {
            format!("{}/{} ok", caps.boot.cpu_vulnerabilities_total, caps.boot.cpu_vulnerabilities_total)
        } else {
            format!("{} vulnerable", caps.boot.vulnerable_cpu_mitigations.len())
        }
    );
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
        if caps.polkit.available {
            "OK"
        } else {
            "MISSING"
        },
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

async fn query_daemon_active_profile(
    session_bus: bool,
) -> std::result::Result<Option<String>, String> {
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
        report
            .items
            .retain(|i| i.status == PostureStatus::Vulnerable);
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
        "firmware" => ("firmware", "Firmware & UEFI Boot Security"),
        "boot" => ("boot", "Kernel Boot & CPU Mitigations"),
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

fn print_posture(report: &PostureReport, as_json: bool, use_color: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }

    let (bold, dim, green, cyan, red, yellow, reset) = if use_color {
        (
            "[1m", "[2m", "[1;32m", "[1;36m", "[1;31m", "[33m", "[0m",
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
    for preferred in [
        "sysctl",
        "resolved",
        "firewalld",
        "ports",
        "selinux",
        "firmware",
        "boot",
    ] {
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
        let sub_items: Vec<&PostureItem> = items.iter().filter(|i| &i.subsystem == sub).collect();
        let sub_vuln = sub_items
            .iter()
            .filter(|i| i.status == PostureStatus::Vulnerable)
            .count();

        let count_hint = if sub_vuln > 0 {
            format!("{} ({} vulnerable){}", red, sub_vuln, reset)
        } else {
            format!("{} (ok){}", green, reset)
        };
        println!("{}▸ [{}] {}{}{}", bold, tag, title, reset, count_hint);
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
                badge_color, badge_text, reset, item.key, item.actual, dim, item.recommended, reset
            );
            if item.status != PostureStatus::Secured {
                println!("               {}-> {}{}", dim, item.detail, reset);
            }
        }
    }

    let b_str = summary
        .baseline_score
        .map(|s| format!("{}{}/100{}", score_color(s, green, yellow, red), s, reset))
        .unwrap_or_else(|| format!("{}N/A{}", dim, reset));
    let p_str = summary
        .profile_score
        .map(|s| format!("{}{}/100{}", score_color(s, green, yellow, red), s, reset))
        .unwrap_or_else(|| format!("{}N/A{}", dim, reset));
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
        "{}Score:{}   baseline {}, profile compliance {}",
        bold, reset, b_str, p_str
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
        Commands::RecoveryStatus { json } => {
            let state = mgr.load_state()?;
            print_recovery_status(&state, json)?;
        }
        Commands::Repair { .. } => unreachable!(),
        Commands::History { since, json } => {
            let since_secs = match since {
                Some(ref spec) => Some(parse_since_duration(spec)?),
                None => None,
            };
            let entries = mgr.read_audit_history(since_secs)?;
            print_history(&entries, json)?;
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
        Commands::Apply {
            profile,
            timeout,
            auto_confirm,
        } => {
            let (prof, canonical, sha256) = loader.load_resolved(&profile)?;
            if auto_confirm {
                if let Ok(state) = mgr.load_state() {
                    if state.pending_transaction.is_none()
                        && !state.recovery_required
                        && state.active_profile.as_deref() == Some(profile.as_str())
                    {
                        if let Ok(items) = mgr.audit(&prof).await {
                            let (drifted, unsupported) = partition_unverified_audit_items(&items);
                            if drifted.is_empty() && unsupported.is_empty() {
                                let facts_out = default_facts_path(&cfg.run_root);
                                if cfg.facts_export {
                                    if let Err(e) =
                                        export_host_facts_file(cfg, &mgr, &facts_out).await
                                    {
                                        eprintln!(
                                            "Warning: failed exporting facts file {}: {}",
                                            facts_out.display(),
                                            e
                                        );
                                    }
                                } else {
                                    remove_stale_facts_file(&facts_out);
                                }
                                println!(
                                    "Profile '{}' is already active and compliant (0 drift); no changes applied.",
                                    profile
                                );
                                return Ok(());
                            }
                            if drifted.is_empty() && !unsupported.is_empty() {
                                eprintln!(
                                    "Note: active profile '{}' has unverified/unsupported control(s) ({}); not skipping --auto-confirm.",
                                    profile,
                                    unsupported.join(", ")
                                );
                            }
                        }
                    }
                }
            }
            let actor = AuditActor::current_process("offline-cli");
            let pending = mgr
                .begin_apply_with_actor(&prof, &canonical, sha256, timeout, &actor)
                .await?;
            if auto_confirm {
                let post_state = mgr.load_state()?;
                if post_state.pending_reboot || !post_state.pending_reboot_reasons.is_empty() {
                    let reasons = if post_state.pending_reboot_reasons.is_empty() {
                        "pending reboot".to_string()
                    } else {
                        post_state.pending_reboot_reasons.join("; ")
                    };
                    eprintln!(
                        "Warning: transaction '{}' includes one-way/reboot-pending changes ({}); run 'secureprofilectl confirm --transaction {}' manually to persist.",
                        pending.transaction_id, reasons, pending.transaction_id
                    );
                    bail!(
                        "Refusing --auto-confirm because one-way kernel locks or reboot-pending changes were applied (tx '{}'). Confirm or roll back manually.",
                        pending.transaction_id
                    );
                }
                let active = match mgr
                    .confirm_with_actor(Some(&pending.transaction_id), &actor)
                    .await
                {
                    Ok(name) => name,
                    Err(confirm_err) => {
                        if let Err(rb_err) = mgr
                            .rollback_with_actor(Some(&pending.transaction_id), &actor)
                            .await
                        {
                            bail!(
                                "Auto-confirm failed ({}) AND rollback of tx '{}' failed ({})",
                                confirm_err,
                                pending.transaction_id,
                                rb_err
                            );
                        }
                        bail!(
                            "Auto-confirm failed ({}); rolled back tx '{}'",
                            confirm_err,
                            pending.transaction_id
                        );
                    }
                };
                let facts_out = default_facts_path(&cfg.run_root);
                if cfg.facts_export {
                    if let Err(e) = export_host_facts_file(cfg, &mgr, &facts_out).await {
                        eprintln!(
                            "Warning: failed updating host facts at {}: {}",
                            facts_out.display(),
                            e
                        );
                    }
                } else {
                    remove_stale_facts_file(&facts_out);
                }
                println!(
                    "Applied and auto-confirmed offline profile '{}' (tx: {}) -> persisted to /etc.",
                    active, pending.transaction_id
                );
            } else {
                println!(
                    "Applied offline runtime profile '{}' (tx: {})",
                    profile, pending.transaction_id
                );
            }
        }
        Commands::Confirm { transaction } => {
            let expected = if transaction.is_empty() {
                None
            } else {
                Some(transaction.as_str())
            };
            let actor = AuditActor::current_process("offline-cli");
            let active = mgr.confirm_with_actor(expected, &actor).await?;
            let facts_out = default_facts_path(&cfg.run_root);
            if cfg.facts_export {
                if let Err(e) = export_host_facts_file(cfg, &mgr, &facts_out).await {
                    eprintln!(
                        "Warning: failed exporting facts file {}: {}",
                        facts_out.display(),
                        e
                    );
                }
            } else {
                remove_stale_facts_file(&facts_out);
            }
            println!("Confirmed offline. Active profile: {}", active);
        }
        Commands::Rollback { transaction } => {
            let expected = if transaction.is_empty() {
                None
            } else {
                Some(transaction.as_str())
            };
            let source = if !cfg.enable_watchdog && !transaction.is_empty() {
                "watchdog-or-offline"
            } else {
                "offline-cli"
            };
            let actor = AuditActor::current_process(source);
            let tx_id = mgr.rollback_with_actor(expected, &actor).await?;
            let facts_out = default_facts_path(&cfg.run_root);
            if cfg.facts_export {
                if let Err(e) = export_host_facts_file(cfg, &mgr, &facts_out).await {
                    eprintln!(
                        "Warning: failed exporting facts file {}: {}",
                        facts_out.display(),
                        e
                    );
                }
            } else {
                remove_stale_facts_file(&facts_out);
            }
            println!("Rolled back offline transaction: {}", tx_id);
        }
        Commands::Lint { .. }
        | Commands::Doctor { .. }
        | Commands::ExportFacts { .. }
        | Commands::SupportBundle { .. }
        | Commands::Posture { .. }
        | Commands::Keygen { .. }
        | Commands::Sign { .. }
        | Commands::Verify { .. }
        | Commands::AnalyzeUnit { .. }
        | Commands::ImportOscap { .. }
        | Commands::SuggestProfile { .. }
        | Commands::Wizard { .. }
        | Commands::SysctlCatalog { .. }
        | Commands::Completions { .. } => {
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
    let drift_count = items
        .iter()
        .filter(|i| i.status == AuditStatus::Drift)
        .count();
    let pass_count = items
        .iter()
        .filter(|i| i.status == AuditStatus::Pass)
        .count();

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
                 compdef '_arguments \"1:command:(list status recovery-status repair history support-bundle doctor diff audit posture export-facts apply confirm rollback lint keygen sign verify analyze-unit import-oscap suggest-profile wizard completions)\" \"2:profile:_secureprofilectl_profiles\"' secureprofilectl"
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

fn print_recovery_status(state: &ActiveState, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(state)?);
        return Ok(());
    }
    println!("Recovery & Transaction Status");
    println!("------------------------------------------------------------------------");
    println!(
        "Active profile   : {}",
        state.active_profile.as_deref().unwrap_or("<none>")
    );
    println!("Recovery required: {}", state.recovery_required);
    if let Some(ref r) = state.recovery_reason {
        println!("Recovery reason  : {}", r);
    }
    if let Some(ref p) = state.pending_transaction {
        println!(
            "Pending tx       : {} (profile: '{}', timeout: {}s)",
            p.transaction_id, p.target_profile, p.timeout_secs
        );
    }
    match &state.last_transaction {
        Some(last) => {
            println!("Last transaction :");
            println!("  TX             : {}", last.transaction_id);
            println!("  Profile        : {}", last.target_profile);
            println!("  Outcome        : {:?}", last.outcome);
            if let Some(ref reason) = last.reason {
                println!("  Reason         : {}", reason);
            }
        }
        None => {
            println!("Last transaction : <none recorded>");
        }
    }
    Ok(())
}

fn is_dbus_unreachable_error(err: &zbus::Error) -> bool {
    if matches!(err, zbus::Error::InputOutput(_)) {
        return true;
    }
    let msg = err.to_string();
    msg.contains("ServiceUnknown")
        || msg.contains("NameHasNoOwner")
        || msg.contains("NoServer")
        || msg.contains("Connection refused")
}

fn print_repair_report(report: &RepairReport, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }
    for action in &report.actions_taken {
        println!("[FIXED] {}", action);
    }
    for finding in &report.findings {
        let tag = match finding.status {
            CheckHealth::Ok => "[OK]",
            CheckHealth::Warn | CheckHealth::Missing | CheckHealth::Orphaned => "[WARN]",
            CheckHealth::Error => "[ERR]",
        };
        println!("{} {}", tag, finding.message);
    }
    if !report.suggested_actions.is_empty() {
        println!();
        println!("Suggested actions:");
        for sug in &report.suggested_actions {
            println!("  {}", sug);
        }
    }
    Ok(())
}

fn print_history(entries: &[AuditLogEntry], as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(entries)?);
        return Ok(());
    }
    if entries.is_empty() {
        println!("No audit history entries recorded.");
        return Ok(());
    }
    println!(
        "{:<22} {:<14} {:<12} {:<15} {:<20} {:<10} DETAIL",
        "TIMESTAMP (UTC)", "USER (UID)", "SOURCE", "ACTION", "PROFILE", "OUTCOME"
    );
    println!("--------------------------------------------------------------------------------------------------------------");
    for e in entries {
        let user_col = format!("{} ({})", e.user, "REDACTED");
        let detail_col = e.detail.as_deref().unwrap_or("-");
        println!(
            "{:<22} {:<14} {:<12} {:<15} {:<20} {:<10} {}",
            e.timestamp_iso, user_col, e.source, e.action, e.profile, e.outcome, detail_col
        );
    }
    Ok(())
}

struct RedactConfig {
    usernames: Vec<String>,
    hostnames: Vec<String>,
    boot_id: Option<String>,
}

impl RedactConfig {
    fn from_host() -> Self {
        let mut usernames: Vec<String> = Vec::new();
        if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
            for line in passwd.lines() {
                let mut cols = line.split(':');
                let Some(name) = cols.next() else { continue };
                let _pw = cols.next();
                let Some(uid_str) = cols.next() else { continue };
                if let Ok(uid) = uid_str.parse::<u32>() {
                    if uid >= 1000
                        && name != "nobody"
                        && name.len() >= 2
                        && !usernames.iter().any(|u| u == name)
                    {
                        usernames.push(name.to_string());
                    }
                }
            }
        }
        for env_key in ["SUDO_USER", "USER", "LOGNAME"] {
            if let Ok(val) = std::env::var(env_key) {
                let trimmed = val.trim();
                if trimmed.len() >= 2
                    && trimmed != "root"
                    && trimmed != "nobody"
                    && !usernames.iter().any(|u| u == trimmed)
                {
                    usernames.push(trimmed.to_string());
                }
            }
        }
        // Sort longest-first so shorter names cannot partially shadow longer ones
        usernames.sort_by_key(|a| std::cmp::Reverse(a.len()));

        let mut hostnames: Vec<String> = Vec::new();
        for path in ["/etc/hostname", "/proc/sys/kernel/hostname"] {
            if let Ok(raw) = std::fs::read_to_string(path) {
                let full = raw.trim();
                let mut push_host = |candidate: &str| {
                    if candidate.len() >= 2
                        && candidate != "localhost"
                        && candidate != "localhost.localdomain"
                        && candidate != "(none)"
                        && !hostnames.iter().any(|h| h == candidate)
                    {
                        hostnames.push(candidate.to_string());
                    }
                };
                push_host(full);
                if let Some((short, _)) = full.split_once('.') {
                    push_host(short);
                }
            }
        }
        hostnames.sort_by_key(|h| std::cmp::Reverse(h.len()));

        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());

        Self {
            usernames,
            hostnames,
            boot_id,
        }
    }
}

fn is_word_boundary_byte(b: Option<u8>) -> bool {
    match b {
        None => true,
        Some(c) => !c.is_ascii_alphanumeric() && c != b'_' && c != b'-',
    }
}

fn is_json_key_at(input: &str, pos: usize, end: usize) -> bool {
    let bytes = input.as_bytes();
    if pos == 0 || bytes[pos - 1] != b'"' {
        return false;
    }
    input[end..]
        .strip_prefix('"')
        .is_some_and(|after| after.trim_start().starts_with(':'))
}

fn replace_whole_word(
    input: &str,
    needle: &str,
    replacement: &str,
    preserve_json_keys: bool,
) -> String {
    if needle.is_empty() {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut cursor = 0usize;
    while let Some(rel) = input[cursor..].find(needle) {
        let pos = cursor + rel;
        let end = pos + needle.len();
        let prev_b = if pos > 0 { Some(bytes[pos - 1]) } else { None };
        let next_b = bytes.get(end).copied();
        let skip_json_key = preserve_json_keys && is_json_key_at(input, pos, end);
        if !skip_json_key && is_word_boundary_byte(prev_b) && is_word_boundary_byte(next_b) {
            out.push_str(&input[cursor..pos]);
            out.push_str(replacement);
        } else {
            out.push_str(&input[cursor..end]);
        }
        cursor = end;
    }
    out.push_str(&input[cursor..]);
    out
}

#[derive(Clone, Copy)]
enum RedactMode {
    Text,
    Json,
    Log,
}

fn resolve_system_bin(name: &str) -> Option<PathBuf> {
    for dir in ["/usr/bin", "/bin"] {
        let candidate = PathBuf::from(dir).join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn redact_home_paths(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let marker = "/home/";
    while let Some(rel) = input[cursor..].find(marker) {
        let pos = cursor + rel;
        out.push_str(&input[cursor..pos + marker.len()]);
        let after = pos + marker.len();
        let len = input[after..]
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            .count();
        if len > 0 {
            out.push_str("<REDACTED_USER>");
            cursor = after + len;
        } else {
            cursor = after;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_via_sudo_uid(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let marker = "via_sudo_uid=";
    while let Some(rel) = input[cursor..].find(marker) {
        let pos = cursor + rel;
        out.push_str(&input[cursor..pos + marker.len()]);
        let after = pos + marker.len();
        let len = input[after..]
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if len > 0 {
            out.push_str("<REDACTED_UID>");
            cursor = after + len;
        } else {
            cursor = after;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

fn is_ip_token_char(b: u8) -> bool {
    b.is_ascii_hexdigit() || b == b'.' || b == b':' || b == b'%'
}

fn redact_ip_addresses(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_ip_token_char(bytes[i]) {
            let ch = input[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let start = i;
        while i < bytes.len() && is_ip_token_char(bytes[i]) {
            if bytes[i] == b'%' {
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-' | b'.'))
                {
                    i += 1;
                }
                break;
            }
            i += 1;
        }
        let token = &input[start..i];
        // Split trailing punctuation like `:` or `.` (e.g. `192.168.1.10:22` or `192.168.1.10.`)
        let trimmed = token.trim_end_matches(['.', ':']);
        let suffix = &token[trimmed.len()..];

        // Check IPv6 first (may contain `%zone`)
        let core_v6 = trimmed.split('%').next().unwrap_or(trimmed);
        if core_v6.contains(':') {
            if let Ok(ip6) = core_v6.parse::<std::net::Ipv6Addr>() {
                if !ip6.is_loopback() && !ip6.is_unspecified() {
                    out.push_str("<REDACTED_IP>");
                    out.push_str(suffix);
                    continue;
                }
            }
        }
        // Check IPv4 (plain or followed by `:port` inside the same token)
        if let Ok(ip4) = trimmed.parse::<std::net::Ipv4Addr>() {
            if !ip4.is_loopback() && !ip4.is_unspecified() {
                out.push_str("<REDACTED_IP>");
                out.push_str(suffix);
                continue;
            }
        } else if let Some((host_part, port_part)) = trimmed.rsplit_once(':') {
            if !port_part.is_empty() && port_part.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(ip4) = host_part.parse::<std::net::Ipv4Addr>() {
                    if !ip4.is_loopback() && !ip4.is_unspecified() {
                        out.push_str("<REDACTED_IP>:");
                        out.push_str(port_part);
                        out.push_str(suffix);
                        continue;
                    }
                }
            }
        }
        out.push_str(token);
    }
    out
}

fn line_has_sensitive_keyword(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "bearer ",
        "authorization:",
        "private key",
        "api_key",
        "access_token",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn redact_support_text_inner(
    input: &str,
    cfg: &RedactConfig,
    redact_log_lines: bool,
    preserve_json_keys: bool,
) -> String {
    let mut lines_out = Vec::new();
    for line in input.lines() {
        if redact_log_lines && line_has_sensitive_keyword(line) {
            lines_out.push("<REDACTED_LOG_LINE>".to_string());
            continue;
        }
        let mut s = redact_home_paths(line);
        s = redact_via_sudo_uid(&s);
        s = redact_ip_addresses(&s);
        for host in &cfg.hostnames {
            s = replace_whole_word(&s, host, "<REDACTED_HOST>", preserve_json_keys);
        }
        if let Some(boot_id) = &cfg.boot_id {
            s = replace_whole_word(&s, boot_id, "<REDACTED_BOOT_ID>", preserve_json_keys);
        }
        for user in &cfg.usernames {
            s = replace_whole_word(&s, user, "<REDACTED_USER>", preserve_json_keys);
        }
        lines_out.push(s);
    }
    let mut joined = lines_out.join("\n");
    if input.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn redact_support_text(input: &str, cfg: &RedactConfig, redact_log_lines: bool) -> String {
    redact_support_text_inner(input, cfg, redact_log_lines, false)
}

fn is_sensitive_json_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "password"
            | "passwd"
            | "secret"
            | "client_secret"
            | "token"
            | "access_token"
            | "refresh_token"
            | "api_key"
            | "authorization"
            | "private_key"
            | "boot_id"
            | "pending_reboot_boot_id"
            | "credential"
            | "credentials"
    )
}

fn redact_json_value(val: &mut serde_json::Value, cfg: &RedactConfig) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if k == "user" {
                    if let serde_json::Value::String(s) = v {
                        if !s.is_empty() && s != "root" && s != "unknown" && s != "<REDACTED_USER>"
                        {
                            *s = "<REDACTED_USER>".to_string();
                        }
                    } else {
                        redact_json_value(v, cfg);
                    }
                } else if is_sensitive_json_key(k) {
                    if let serde_json::Value::String(s) = v {
                        if !s.is_empty() && s != "<REDACTED>" {
                            *s = "<REDACTED>".to_string();
                        }
                    } else {
                        redact_json_value(v, cfg);
                    }
                } else {
                    redact_json_value(v, cfg);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_value(item, cfg);
            }
        }
        serde_json::Value::String(s) => {
            *s = redact_support_text_inner(s, cfg, false, false);
        }
        _ => {}
    }
}

fn redact_support_json(input: &str, cfg: &RedactConfig) -> String {
    if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(input) {
        redact_json_value(&mut val, cfg);
        if let Ok(mut pretty) = serde_json::to_string_pretty(&val) {
            if input.ends_with('\n') {
                pretty.push('\n');
            }
            return pretty;
        }
    }
    redact_support_text_inner(input, cfg, true, true)
}

async fn run_support_bundle(
    cfg: &AppConfig,
    offline: bool,
    output_opt: Option<PathBuf>,
    redact: bool,
) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::process::Command;

    let redact_cfg = if redact {
        Some(RedactConfig::from_host())
    } else {
        None
    };

    let write_private_file =
        |path: &std::path::Path, bytes: &[u8], mode: RedactMode| -> Result<()> {
            let owned;
            let payload: &[u8] = if let Some(ref rcfg) = redact_cfg {
                let text = String::from_utf8_lossy(bytes);
                let redacted = match mode {
                    RedactMode::Json => redact_support_json(&text, rcfg),
                    RedactMode::Log => redact_support_text(&text, rcfg, true),
                    RedactMode::Text => redact_support_text(&text, rcfg, false),
                };
                owned = redacted.into_bytes();
                &owned
            } else {
                bytes
            };
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .with_context(|| format!("Failed creating private file {}", path.display()))?;
            f.write_all(payload)?;
            f.sync_all()?;
            Ok(())
        };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let ts_tag = secure_profiled::audit_log::format_epoch_iso8601(now).replace(':', "");
    let out_path = output_opt.unwrap_or_else(|| {
        let name = format!("secure-profiled-support-{}.tar.gz", ts_tag);
        if cfg.dry_run_mode {
            PathBuf::from("/tmp").join(name)
        } else {
            PathBuf::from(name)
        }
    });
    if cfg.dry_run_mode {
        secure_profiled::validate_dry_run_output_path(&out_path)?;
    }

    // Atomically create a 0700 staging directory via `mkdtemp` (RAII auto-cleaned on drop)
    let stage_temp = tempfile::Builder::new()
        .prefix("secure-profiled-bundle-")
        .tempdir()
        .with_context(|| "Failed creating secure temporary directory for support bundle")?;
    let stage_parent = stage_temp.path();
    let bundle_dir = stage_parent.join("secure-profiled-support");
    std::fs::create_dir(&bundle_dir)?;
    std::fs::set_permissions(&bundle_dir, std::fs::Permissions::from_mode(0o700))?;

    // 1. Host metadata
    let uname = resolve_system_bin("uname")
        .and_then(|bin| Command::new(bin).arg("-a").output().ok())
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let os_rel = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let boot_id = if redact {
        "<REDACTED>".to_string()
    } else {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap_or_else(|_| "unknown".to_string())
    };
    let pkg_ver = resolve_system_bin("rpm")
        .and_then(|bin| {
            Command::new(bin)
                .args(["-q", "secure-profiled"])
                .output()
                .ok()
        })
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    let meta = format!(
        "Generated : {}\nPackage   : {}\nRedacted  : {}\nKernel    : {}\nBoot ID   : {}\n--- /etc/os-release ---\n{}",
        secure_profiled::audit_log::format_epoch_iso8601(now),
        pkg_ver,
        redact,
        uname,
        boot_id.trim(),
        os_rel
    );
    write_private_file(
        &bundle_dir.join("meta.txt"),
        meta.as_bytes(),
        RedactMode::Text,
    )?;

    // 2. Status & history
    let mgr = build_tx_manager(cfg);
    let mut bundle_warnings: Vec<String> = Vec::new();
    let mut dbus_history_saved = false;
    let mut dbus_audit_saved = false;
    let state = if !offline {
        let conn = if cfg.dry_run_mode {
            Connection::session().await.ok()
        } else {
            Connection::system().await.ok()
        };
        if let Some(c) = conn {
            if let Ok(proxy) = SecureProfileManagerProxy::new(&c).await {
                if let Ok(raw_hist) = proxy.get_history(30 * 86_400).await {
                    let text = if raw_hist.ends_with('\n') {
                        raw_hist
                    } else {
                        format!("{}\n", raw_hist)
                    };
                    if write_private_file(
                        &bundle_dir.join("history-30d.json"),
                        text.as_bytes(),
                        RedactMode::Json,
                    )
                    .is_ok()
                    {
                        dbus_history_saved = true;
                    }
                }
                if let Ok(raw_audit) = proxy.audit().await {
                    let text = if raw_audit.ends_with('\n') {
                        raw_audit
                    } else {
                        format!("{}\n", raw_audit)
                    };
                    if write_private_file(
                        &bundle_dir.join("audit.json"),
                        text.as_bytes(),
                        RedactMode::Json,
                    )
                    .is_ok()
                    {
                        dbus_audit_saved = true;
                    }
                }
                match proxy.get_status().await {
                    Ok(raw) => serde_json::from_str::<ActiveState>(&raw).with_context(|| {
                        "Daemon returned malformed status JSON for support bundle"
                    })?,
                    Err(e) => {
                        bundle_warnings.push(format!("D-Bus GetStatus failed: {}", e));
                        match mgr.load_state() {
                            Ok(st) => st,
                            Err(le) => {
                                bundle_warnings
                                    .push(format!("Local state.json unreadable: {}", le));
                                ActiveState::default()
                            }
                        }
                    }
                }
            } else {
                bundle_warnings.push("Failed creating D-Bus proxy".to_string());
                mgr.load_state().unwrap_or_else(|le| {
                    bundle_warnings.push(format!("Local state.json unreadable: {}", le));
                    ActiveState::default()
                })
            }
        } else {
            bundle_warnings.push("D-Bus daemon unreachable".to_string());
            mgr.load_state().unwrap_or_else(|le| {
                bundle_warnings.push(format!("Local state.json unreadable: {}", le));
                ActiveState::default()
            })
        }
    } else {
        mgr.load_state().unwrap_or_else(|le| {
            bundle_warnings.push(format!("Local state.json unreadable: {}", le));
            ActiveState::default()
        })
    };
    write_private_file(
        &bundle_dir.join("status.json"),
        (serde_json::to_string_pretty(&state)? + "\n").as_bytes(),
        RedactMode::Json,
    )?;

    if !dbus_history_saved {
        match mgr.read_audit_history(Some(30 * 86_400)) {
            Ok(entries) => {
                write_private_file(
                    &bundle_dir.join("history-30d.json"),
                    (serde_json::to_string_pretty(&entries)? + "\n").as_bytes(),
                    RedactMode::Json,
                )?;
            }
            Err(e) => bundle_warnings.push(format!("Failed reading 30d audit history: {}", e)),
        }
    }

    // 3. Capabilities (doctor)
    let caps = SystemCapabilities::probe(cfg).await;
    write_private_file(
        &bundle_dir.join("doctor.json"),
        (serde_json::to_string_pretty(&caps)? + "\n").as_bytes(),
        RedactMode::Json,
    )?;

    // 4. Active profile resolved TOML + audit + posture
    let loader = build_loader(cfg);
    let active_prof = match state.active_profile.as_deref() {
        Some(name) => match loader.load_resolved(name) {
            Ok(loaded) => Some(loaded),
            Err(e) => {
                bundle_warnings.push(format!("Failed loading active profile '{}': {}", name, e));
                None
            }
        },
        None => None,
    };
    if let Some((ref prof, ref canonical, _)) = active_prof {
        write_private_file(
            &bundle_dir.join("active-profile.toml"),
            canonical.as_bytes(),
            RedactMode::Text,
        )?;
        if !dbus_audit_saved {
            match mgr.audit(prof).await {
                Ok(audit_items) => {
                    write_private_file(
                        &bundle_dir.join("audit.json"),
                        (serde_json::to_string_pretty(&audit_items)? + "\n").as_bytes(),
                        RedactMode::Json,
                    )?;
                }
                Err(e) => bundle_warnings.push(format!("Failed running audit: {}", e)),
            }
        }
    }

    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_mode,
    );
    match evaluate_posture_report(&paths, active_prof.as_ref().map(|(p, _, _)| p)).await {
        Ok(posture) => {
            write_private_file(
                &bundle_dir.join("posture.json"),
                (serde_json::to_string_pretty(&posture)? + "\n").as_bytes(),
                RedactMode::Json,
            )?;
        }
        Err(e) => bundle_warnings.push(format!("Failed evaluating posture: {}", e)),
    }

    // 5. Read-only journal excerpt (best effort)
    if let Some(jctl_bin) = resolve_system_bin("journalctl") {
        match Command::new(jctl_bin)
            .args(["-u", "secure-profiled.service", "-n", "200", "--no-pager"])
            .output()
        {
            Ok(j_out) if j_out.status.success() => {
                write_private_file(
                    &bundle_dir.join("journal-secure-profiled.txt"),
                    &j_out.stdout,
                    RedactMode::Log,
                )?;
            }
            Ok(j_out) => {
                bundle_warnings.push(format!("journalctl exited with status {}", j_out.status));
            }
            Err(e) => {
                bundle_warnings.push(format!("Failed invoking journalctl: {}", e));
            }
        }
    } else {
        bundle_warnings.push("Neither /usr/bin/journalctl nor /bin/journalctl found".to_string());
    }

    if !bundle_warnings.is_empty() {
        write_private_file(
            &bundle_dir.join("warnings.txt"),
            (bundle_warnings.join("\n") + "\n").as_bytes(),
            RedactMode::Log,
        )?;
    }

    // Explicit denylist verification: never include private key material
    for entry in std::fs::read_dir(&bundle_dir)? {
        let name = entry?.file_name().to_string_lossy().to_string();
        if name.ends_with(".key") || name.ends_with(".pem") || name.contains("trusted-keys") {
            bail!(
                "Refusing to pack sensitive key material '{}' into support bundle",
                name
            );
        }
    }

    pack_support_bundle_archive(stage_parent, &out_path)?;

    println!("Created support bundle: {}", out_path.display());
    if redact {
        eprintln!(
            "Note: --redact applies best-effort masking; review the archive before sharing externally."
        );
    }
    Ok(())
}

fn ensure_no_unsafe_bundle_symlinks(out_path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    if let Ok(meta) = std::fs::symlink_metadata(out_path) {
        if meta.file_type().is_symlink() {
            bail!(
                "Refusing to write support bundle to symlink '{}'",
                out_path.display()
            );
        }
    }
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            for anc in parent.ancestors() {
                if anc.as_os_str().is_empty() {
                    continue;
                }
                if let Ok(meta) = std::fs::symlink_metadata(anc) {
                    if meta.file_type().is_symlink() && (anc == parent || meta.uid() != 0) {
                        bail!(
                            "Refusing to create support bundle through symlinked directory '{}'",
                            anc.display()
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn pack_support_bundle_archive(
    stage_parent: &std::path::Path,
    out_path: &std::path::Path,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    ensure_no_unsafe_bundle_symlinks(out_path)?;

    let out_parent = match out_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            std::fs::create_dir_all(p)?;
            p.to_path_buf()
        }
        _ => PathBuf::from("."),
    };

    let tmp_archive = tempfile::Builder::new()
        .prefix(".secure-profiled-bundle-")
        .suffix(".tar.gz.tmp")
        .tempfile_in(&out_parent)
        .with_context(|| {
            format!(
                "Failed creating temporary archive in {}",
                out_parent.display()
            )
        })?;
    tmp_archive
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o600))?;

    let tar_bin = resolve_system_bin("tar")
        .ok_or_else(|| anyhow::anyhow!("Neither /usr/bin/tar nor /bin/tar was found"))?;
    let tar_stdout = tmp_archive
        .as_file()
        .try_clone()
        .with_context(|| "Failed duplicating temporary archive file descriptor")?;
    let tar_status = Command::new(&tar_bin)
        .arg("-cz")
        .arg("-C")
        .arg(stage_parent)
        .arg("secure-profiled-support")
        .stdout(std::process::Stdio::from(tar_stdout))
        .status()
        .with_context(|| {
            format!(
                "Failed spawning `{}` to build support bundle",
                tar_bin.display()
            )
        })?;
    if !tar_status.success() {
        bail!("`tar -cz` exited with status {}", tar_status);
    }
    tmp_archive
        .as_file()
        .sync_all()
        .with_context(|| "Failed flushing temporary support bundle archive")?;

    // Re-check right before rename so a symlink swapped in during `tar` is never followed/replaced
    ensure_no_unsafe_bundle_symlinks(out_path)?;

    std::fs::rename(tmp_archive.path(), out_path).with_context(|| {
        format!(
            "Failed moving support bundle archive into {}",
            out_path.display()
        )
    })?;
    Ok(())
}

struct WizardCliArgs {
    name: Option<String>,
    description: Option<String>,
    role: Option<AdvisorRole>,
    inherits: Option<String>,
    zone: Option<String>,
    services: Option<String>,
    containers: Option<bool>,
    secure_boot: Option<bool>,
    units: Option<String>,
    strictness: AdvisorStrictness,
    probe_units: bool,
    test_cmd: Option<String>,
    sign: bool,
    out: Option<PathBuf>,
    non_interactive: bool,
    json: bool,
}

fn prompt_line(prompt: &str, default_val: &str) -> Result<String> {
    use std::io::Write;
    if default_val.is_empty() {
        eprint!("{}: ", prompt);
    } else {
        eprint!("{} [{}]: ", prompt, default_val);
    }
    std::io::stderr().flush()?;
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        Ok(default_val.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn prompt_yes_no(prompt: &str, default_yes: bool) -> Result<bool> {
    let hint = if default_yes { "Y/n" } else { "y/N" };
    let ans = prompt_line(&format!("{} ({})", prompt, hint), "")?;
    if ans.is_empty() {
        return Ok(default_yes);
    }
    match ans.to_ascii_lowercase().as_str() {
        "y" | "yes" | "1" | "true" => Ok(true),
        "n" | "no" | "0" | "false" => Ok(false),
        _ => Ok(default_yes),
    }
}

async fn run_wizard(cfg: &AppConfig, offline: bool, args: WizardCliArgs) -> Result<()> {
    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_mode,
    );
    let loader = build_loader(cfg);
    let available_profiles = loader.list_profiles().unwrap_or_default();
    let caps = SystemCapabilities::probe(cfg).await;
    let installed_units = detect_installed_wizard_units(&cfg.etc_root);

    let detected_desktop = installed_units.iter().any(|u| {
        matches!(
            u.as_str(),
            "cups.service" | "avahi-daemon.service" | "bluetooth.service"
        )
    });
    let default_role = args.role.unwrap_or(if detected_desktop {
        AdvisorRole::Workstation
    } else {
        AdvisorRole::Server
    });

    let interactive = !args.non_interactive && std::io::stdin().is_terminal();

    if interactive {
        eprintln!("=== secure-profiled Interactive Profile Creation Wizard ===");
        eprintln!(
            "Host scan: kernel {}, SELinux={}, SecureBoot={:?}, firewalld={}, resolved={}",
            caps.kernel_release,
            caps.selinux.status,
            caps.boot.secure_boot,
            caps.firewalld.available,
            caps.resolved.available
        );
        if !available_profiles.is_empty() {
            eprintln!(
                "Available parent profiles: {}",
                available_profiles.join(", ")
            );
        }
        eprintln!();
    }

    let default_name = args.name.clone().unwrap_or_else(|| match default_role {
        AdvisorRole::Server => "custom-server".to_string(),
        AdvisorRole::Workstation => "custom-workstation".to_string(),
    });
    let profile_name = if interactive && args.name.is_none() {
        prompt_line("1. Profile name ([a-zA-Z0-9_-])", &default_name)?
    } else {
        default_name
    };
    secure_profiled::profile::ProfileLoader::validate_profile_name(&profile_name)?;

    let role = if interactive && args.role.is_none() {
        let def_str = match default_role {
            AdvisorRole::Server => "server",
            AdvisorRole::Workstation => "workstation",
        };
        let ans = prompt_line("2. Target host role (server/workstation)", def_str)?;
        match ans.trim().to_ascii_lowercase().as_str() {
            "workstation" | "desktop" | "w" => AdvisorRole::Workstation,
            "server" | "s" => AdvisorRole::Server,
            other => bail!(
                "Invalid role '{}': expected 'server' or 'workstation'",
                other
            ),
        }
    } else {
        default_role
    };

    let default_inherits = args.inherits.clone().unwrap_or_else(|| match role {
        AdvisorRole::Server => {
            if available_profiles.iter().any(|p| p == "cis-server-l1") {
                "cis-server-l1".to_string()
            } else {
                "base".to_string()
            }
        }
        AdvisorRole::Workstation => {
            if available_profiles.iter().any(|p| p == "cis-workstation-l1") {
                "cis-workstation-l1".to_string()
            } else {
                "base".to_string()
            }
        }
    });
    let inherits = if interactive && args.inherits.is_none() {
        prompt_line("3. Parent profile to inherit from", &default_inherits)?
    } else {
        default_inherits
    };

    let description = if interactive && args.description.is_none() {
        let def_desc = format!("Custom {:?} profile created by wizard", role);
        let ans = prompt_line("4. Description", &def_desc)?;
        Some(ans)
    } else {
        args.description
    };

    // Baseline host suggestion for zone & open_services defaults
    let baseline = suggest_profile(cfg, &paths, &profile_name, role, &inherits).await?;
    let baseline_prof: secure_profiled::profile::Profile =
        toml::from_str(&baseline.rendered_profile_toml)?;

    let default_zone = args.zone.clone().unwrap_or_else(|| {
        baseline_prof
            .network
            .firewall
            .default_zone
            .clone()
            .unwrap_or_else(|| {
                if role == AdvisorRole::Server {
                    "drop".to_string()
                } else {
                    "public".to_string()
                }
            })
    });
    let firewall_zone = if interactive && args.zone.is_none() {
        Some(prompt_line("5. Default firewalld zone", &default_zone)?)
    } else {
        args.zone
    };

    let default_svcs_csv = args
        .services
        .clone()
        .unwrap_or_else(|| baseline_prof.network.firewall.open_services.join(","));
    let services_csv = if interactive && args.services.is_none() {
        prompt_line(
            "6. Open firewalld services (comma-separated, empty for inherited)",
            &default_svcs_csv,
        )?
    } else {
        default_svcs_csv
    };
    let open_services: Option<Vec<String>> = if services_csv.trim().is_empty() {
        if interactive && args.services.is_none() {
            None
        } else {
            Some(Vec::new())
        }
    } else {
        Some(
            services_csv
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        )
    };

    let default_containers = args.containers.unwrap_or(role == AdvisorRole::Workstation);
    let containers_or_flatpak = if interactive && args.containers.is_none() {
        Some(prompt_yes_no(
            "7. Allow rootless containers (Podman/Docker), Flatpak, or Steam namespaces?",
            default_containers,
        )?)
    } else {
        args.containers
    };

    let default_sb = args
        .secure_boot
        .unwrap_or(role == AdvisorRole::Server && caps.boot.secure_boot == Some(true));
    let check_secure_boot = if interactive && args.secure_boot.is_none() {
        Some(prompt_yes_no(
            "8. Audit UEFI Secure Boot enabled (check_secure_boot)?",
            default_sb,
        )?)
    } else {
        args.secure_boot
    };

    let normalize_unit_item = |raw: &str| -> String {
        let t = raw.trim();
        if t.contains('.') || t.starts_with('@') {
            t.to_string()
        } else {
            format!("{}.service", t)
        }
    };

    let mut harden_units: Vec<String> = if let Some(u_csv) = &args.units {
        u_csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_unit_item)
            .collect()
    } else if interactive && !installed_units.is_empty() {
        let mut active_candidates = Vec::new();
        let mut inactive_candidates = Vec::new();
        for u in &installed_units {
            if paths.ops.is_unit_active(u).await {
                active_candidates.push(u.clone());
            } else {
                inactive_candidates.push(u.clone());
            }
        }
        if !active_candidates.is_empty() {
            eprintln!(
                "Detected active candidate services: {}",
                active_candidates.join(", ")
            );
        }
        if !inactive_candidates.is_empty() {
            eprintln!(
                "Detected inactive candidate services (static analysis only): {}",
                inactive_candidates.join(", ")
            );
        }
        let default_units = if active_candidates.is_empty() {
            "none".to_string()
        } else {
            active_candidates.join(",")
        };
        let ans = prompt_line(
            "9. Services to sandbox (comma-separated, or 'none')",
            &default_units,
        )?;
        if ans.eq_ignore_ascii_case("none") || ans.trim().is_empty() {
            Vec::new()
        } else {
            ans.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(normalize_unit_item)
                .collect()
        }
    } else {
        Vec::new()
    };
    harden_units.sort();
    harden_units.dedup();

    let probe_units = if interactive && !harden_units.is_empty() && !args.probe_units {
        prompt_yes_no(
            "10. Run live /run sandbox probe on selected units to verify compatibility?",
            !cfg.dry_run_mode,
        )?
    } else {
        args.probe_units
    };

    let mut sysctl_overrides: std::collections::BTreeMap<String, i64> =
        std::collections::BTreeMap::new();
    if interactive
        && prompt_yes_no(
            "11. Add custom sysctl overrides from the curated catalog?",
            false,
        )?
    {
        use secure_profiled::sysctl_catalog::{sysctl_catalog_filtered, SysctlCategory};
        loop {
            let cat_raw = prompt_line(
                "    Category (kernel, network, fs, vm, advanced, or empty to finish)",
                "",
            )?;
            let cat = match cat_raw.trim().to_ascii_lowercase().as_str() {
                "" => break,
                "kernel" => SysctlCategory::Kernel,
                "network" => SysctlCategory::Network,
                "fs" => SysctlCategory::Fs,
                "vm" => SysctlCategory::Vm,
                "advanced" => SysctlCategory::Advanced,
                other => {
                    println!("    Unknown category '{}'.", other);
                    continue;
                }
            };
            let entries = sysctl_catalog_filtered(Some(cat));
            for (idx, e) in entries.iter().enumerate() {
                let lock = if e.one_way_lock {
                    " [ONE-WAY LOCK]"
                } else {
                    ""
                };
                println!(
                    "    {:2}. {} (rec: {}){}",
                    idx + 1,
                    e.key,
                    e.recommended,
                    lock
                );
                println!("        {}", e.description);
            }
            let pick_raw = prompt_line(
                "    Select number to configure (or empty to choose another category)",
                "",
            )?;
            if pick_raw.trim().is_empty() {
                continue;
            }
            let Ok(num) = pick_raw.trim().parse::<usize>() else {
                println!("    Invalid number.");
                continue;
            };
            if num == 0 || num > entries.len() {
                println!("    Number out of range.");
                continue;
            }
            let entry = &entries[num - 1];
            if !entry.choices.is_empty() {
                println!("    Choices for {}:", entry.key);
                for ch in &entry.choices {
                    println!("      - {} : {}", ch.value, ch.label);
                }
            }
            if let Some(note) = &entry.note {
                println!("    Note: {}", note);
            }
            let val_raw = prompt_line(&format!("    Value for {}", entry.key), &entry.recommended)?;
            match val_raw.trim().parse::<i64>() {
                Ok(v) => {
                    sysctl_overrides.insert(entry.key.clone(), v);
                    println!("    Added {} = {}", entry.key, v);
                }
                Err(_) => {
                    println!("    Value must be an integer; skipped.");
                }
            }
        }
    }

    let spec = WizardSpec {
        name: profile_name.clone(),
        description,
        role,
        inherits,
        firewall_zone,
        open_services,
        dnssec: None,
        dns_over_tls: None,
        multicast_dns: None,
        containers_or_flatpak,
        check_secure_boot,
        harden_units,
        unit_strictness: args.strictness,
        probe_units,
        test_cmd: args.test_cmd,
        sysctl_overrides,
    };

    let report = build_wizard_profile(cfg, &paths, &spec).await?;

    let priv_key_path = cfg.etc_root.join("secure-profiled/signing.key");
    let key_accessible = if offline {
        std::fs::File::open(&priv_key_path).is_ok()
    } else {
        priv_key_path.exists()
    };
    let should_sign = if args.sign {
        true
    } else if interactive && key_accessible {
        prompt_yes_no(
            "11. Sign generated profile with /etc/secure-profiled/signing.key?",
            true,
        )?
    } else {
        false
    };

    let target_path = args
        .out
        .unwrap_or_else(|| cfg.etc_profiles_dir.join(format!("{}.toml", profile_name)));
    if cfg.dry_run_mode {
        secure_profiled::validate_dry_run_output_path(&target_path)?;
        if should_sign {
            let target_sig = secure_profiled::signing::detached_sig_target(
                &target_path,
                &cfg.profiles_dir,
                &cfg.signatures_dir,
            );
            secure_profiled::validate_dry_run_output_path(&target_sig)?;
        }
    }

    let saved_via_dbus = if !offline && target_path.parent() == Some(cfg.etc_profiles_dir.as_path())
    {
        let conn = if cfg.dry_run_mode {
            Connection::session().await
        } else {
            Connection::system().await
        };
        if let Ok(c) = conn {
            if let Ok(proxy) = SecureProfileManagerProxy::new(&c).await {
                match proxy
                    .save_custom_profile(&profile_name, &report.rendered_profile_toml, should_sign)
                    .await
                {
                    Ok(saved) => {
                        if !args.json {
                            eprintln!("Saved profile via daemon to {}", saved);
                        }
                        true
                    }
                    Err(e) if !is_dbus_unreachable_error(&e) => {
                        return Err(anyhow::Error::from(e)).with_context(|| {
                            format!(
                                "D-Bus SaveCustomProfile refused saving '{}'; not falling back to direct file write",
                                profile_name
                            )
                        });
                    }
                    Err(e) => {
                        eprintln!(
                            "Warning: secure-profiled D-Bus daemon is unreachable ({}); falling back to direct file write.",
                            e
                        );
                        false
                    }
                }
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };

    if !saved_via_dbus {
        if report.rendered_profile_toml.len() > 256 * 1024 {
            bail!("Generated profile TOML exceeds maximum allowed size (256 KiB)");
        }
        let writing_into_etc_profiles =
            target_path.parent() == Some(cfg.etc_profiles_dir.as_path());
        if writing_into_etc_profiles
            && cfg
                .profiles_dir
                .join(format!("{}.toml", profile_name))
                .exists()
        {
            bail!(
                "Profile name '{}' belongs to a vendor profile and cannot be overridden",
                profile_name
            );
        }
        if should_sign {
            secure_profiled::signing::load_signing_key(&priv_key_path).with_context(|| {
                "Refusing to save profile with --sign because signing key cannot be loaded"
            })?;
        }
        let previous_content = match std::fs::read_to_string(&target_path) {
            Ok(content) => Some(content),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Failed reading existing profile {}", target_path.display())
                });
            }
        };
        if let Err(e) = secure_profiled::backends::atomic_write_synced(
            &target_path,
            &report.rendered_profile_toml,
        ) {
            return Err(e).with_context(|| {
                format!(
                    "Failed saving profile to {} (run without --offline to save via Polkit/D-Bus daemon, run with sudo, or pass --out <path>)",
                    target_path.display()
                )
            });
        }
        if !cfg.dry_run_mode {
            paths.ops.restorecon(&target_path).await;
        }
        let mut detail = format!("Saved {}", target_path.display());
        if should_sign {
            let target_sig =
                detached_sig_target(&target_path, &cfg.profiles_dir, &cfg.signatures_dir);
            let sig_p = match sign_profile_to_sig_path(&target_path, &priv_key_path, &target_sig) {
                Ok(p) => p,
                Err(e) => {
                    let revert_err = match previous_content {
                        Some(prev) => {
                            secure_profiled::backends::atomic_write_synced(&target_path, &prev)
                                .err()
                        }
                        None => std::fs::remove_file(&target_path).err().map(Into::into),
                    };
                    if let Some(re) = revert_err {
                        return Err(e).with_context(|| {
                            format!(
                                "Signing failed and reverting {} also failed: {}",
                                target_path.display(),
                                re
                            )
                        });
                    }
                    return Err(e).with_context(|| "Signing failed; reverted saved profile write");
                }
            };
            detail.push_str(&format!(" (signed -> {})", sig_p.display()));
        } else {
            let stale_sig = secure_profiled::signing::sig_path_for(&target_path);
            if let Err(e) = std::fs::remove_file(&stale_sig) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    eprintln!(
                        "Warning: failed removing stale signature {}: {}",
                        stale_sig.display(),
                        e
                    );
                }
            }
        }
        AuditLogger::new(cfg.state_dir.clone()).append(
            &AuditActor::current_process("offline-cli"),
            "wizard_save",
            &profile_name,
            None,
            "success",
            Some(detail),
        );
        if !args.json {
            eprintln!("Saved profile to {}", target_path.display());
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for w in &report.warnings {
            eprintln!("WARNING: {}", w);
        }
        for n in &report.notes {
            eprintln!("INFO: {}", n);
        }
        println!("{}", report.rendered_profile_toml);
    }

    Ok(())
}

#[cfg(test)]
mod support_bundle_tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn support_bundle_redact_masks_boot_identifiers() {
        let rcfg = RedactConfig {
            usernames: Vec::new(),
            hostnames: Vec::new(),
            boot_id: Some("boot-one".to_string()),
        };
        let redacted = redact_support_json(
            r#"{"boot_id":"boot-one","pending_reboot_boot_id":"boot-two","status":"ok"}"#,
            &rcfg,
        );
        let parsed: serde_json::Value = serde_json::from_str(&redacted).unwrap();
        assert_eq!(parsed["boot_id"], "<REDACTED>");
        assert_eq!(parsed["pending_reboot_boot_id"], "<REDACTED>");
        assert_eq!(parsed["status"], "ok");
        assert_eq!(
            redact_support_text("boot-one", &rcfg, false),
            "<REDACTED_BOOT_ID>"
        );
    }

    #[test]
    fn support_bundle_refuses_symlink_output_and_preserves_target() {
        let tmp = tempfile::TempDir::new().unwrap();
        let stage = tmp.path().join("stage");
        let bundle_dir = stage.join("secure-profiled-support");
        std::fs::create_dir_all(&bundle_dir).unwrap();
        std::fs::write(bundle_dir.join("meta.txt"), "ok").unwrap();

        let victim = tmp.path().join("important-target.txt");
        std::fs::write(&victim, "DO NOT OVERWRITE").unwrap();

        let evil_link = tmp.path().join("bundle-out.tar.gz");
        symlink(&victim, &evil_link).unwrap();

        let err = pack_support_bundle_archive(&stage, &evil_link)
            .unwrap_err()
            .to_string();
        assert!(err.contains("symlink"), "unexpected error: {err}");
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "DO NOT OVERWRITE"
        );

        let valid_out = tmp.path().join("valid-bundle.tar.gz");
        pack_support_bundle_archive(&stage, &valid_out).unwrap();
        let meta = std::fs::metadata(&valid_out).unwrap();
        assert!(meta.len() > 0);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn support_bundle_redact_masks_pii_ips_host_and_secret_lines() {
        let rcfg = RedactConfig {
            usernames: vec![
                "alice".to_string(),
                "user".to_string(),
                "status".to_string(),
            ],
            hostnames: vec![
                "workstation01.corp.local".to_string(),
                "workstation01".to_string(),
            ],
            boot_id: None,
        };
        let raw = concat!(
            "host=workstation01.corp.local short=workstation01 user=alice path=/home/alice/.config\n",
            "src=192.168.1.42:22 local=127.0.0.1 any=0.0.0.0\n",
            "v6=2001:db8::1 link=fe80::1%eth0 wifi=fe80::2%wlp3s0 loop6=::1 time=12:34:56\n",
            "source=offline-cli(via_sudo_uid=1000)\n",
            "Dec 19 12:00:00 workstation01 daemon: password=supersecret\n",
            "Dec 19 12:00:01 workstation01 daemon: ok\n",
        );
        let redacted = redact_support_text(raw, &rcfg, true);
        assert!(!redacted.contains("workstation01"));
        assert!(!redacted.contains("corp.local"));
        assert!(!redacted.contains("alice"));
        assert!(!redacted.contains("192.168.1.42"));
        assert!(!redacted.contains("2001:db8::1"));
        assert!(!redacted.contains("fe80::1"));
        assert!(!redacted.contains("eth0"));
        assert!(!redacted.contains("wlp3s0"));
        assert!(!redacted.contains("supersecret"));
        assert!(redacted.contains("/home/<REDACTED_USER>/.config"));
        assert!(redacted.contains("<REDACTED_HOST>"));
        assert!(redacted.contains("<REDACTED_IP>:22"));
        assert!(redacted.contains("link=<REDACTED_IP>"));
        assert!(redacted.contains("wifi=<REDACTED_IP>"));
        assert!(redacted.contains("127.0.0.1"));
        assert!(redacted.contains("0.0.0.0"));
        assert!(redacted.contains("::1"));
        assert!(redacted.contains("12:34:56"));
        assert!(redacted.contains("via_sudo_uid=<REDACTED_UID>"));
        assert!(redacted.contains("<REDACTED_LOG_LINE>"));
        assert!(redacted.contains("daemon: ok"));

        // JSON redaction via serde_json: compact JSON, variable whitespace, multiple nested
        // "user" fields on one line, escaped quotes in usernames, and JSON key preservation.
        let compact_json = r#"{"status":"ok","user":"ldapuser","actor":"user","entries":[{"user":   "ldap2"},{"nested":{"user":"weird\"user"}},{"user":"root"},{"user":"unknown"}],"detail":"host workstation01.corp.local ip 192.168.1.42"}"#;
        let json_redacted = redact_support_json(compact_json, &rcfg);
        let parsed: serde_json::Value =
            serde_json::from_str(&json_redacted).expect("redacted output must remain valid JSON");
        assert_eq!(parsed["status"], "ok");
        assert_eq!(parsed["user"], "<REDACTED_USER>");
        assert_eq!(parsed["actor"], "<REDACTED_USER>");
        assert_eq!(parsed["entries"][0]["user"], "<REDACTED_USER>");
        assert_eq!(parsed["entries"][1]["nested"]["user"], "<REDACTED_USER>");
        assert_eq!(parsed["entries"][2]["user"], "root");
        assert_eq!(parsed["entries"][3]["user"], "unknown");
        assert_eq!(parsed["detail"], "host <REDACTED_HOST> ip <REDACTED_IP>");
        assert!(!json_redacted.contains("ldapuser"));
        assert!(!json_redacted.contains("ldap2"));
        assert!(!json_redacted.contains("weird"));
        assert!(!json_redacted.contains("workstation01"));
        assert!(!json_redacted.contains("192.168.1.42"));

        // Sensitive JSON keys (case-insensitive, nested objects & arrays) + invalid JSON fallback.
        let secrets_json = r#"{"password":"secret123","nested":{"API_KEY":"abc123","credentials":{"access_token":"token123"}},"items":[{"authorization":"Bearer xyz"}],"status":"ok"}"#;
        let secrets_redacted = redact_support_json(secrets_json, &rcfg);
        let parsed_secrets: serde_json::Value =
            serde_json::from_str(&secrets_redacted).expect("redacted secrets JSON must stay valid");
        assert_eq!(parsed_secrets["password"], "<REDACTED>");
        assert_eq!(parsed_secrets["nested"]["API_KEY"], "<REDACTED>");
        assert_eq!(
            parsed_secrets["nested"]["credentials"]["access_token"],
            "<REDACTED>"
        );
        assert_eq!(parsed_secrets["items"][0]["authorization"], "<REDACTED>");
        assert_eq!(parsed_secrets["status"], "ok");
        assert!(!secrets_redacted.contains("secret123"));
        assert!(!secrets_redacted.contains("abc123"));
        assert!(!secrets_redacted.contains("token123"));
        assert!(!secrets_redacted.contains("Bearer xyz"));

        let invalid_json = "not valid json: password=topsecret workstation01";
        let invalid_redacted = redact_support_json(invalid_json, &rcfg);
        assert!(!invalid_redacted.contains("topsecret"));
        assert!(!invalid_redacted.contains("workstation01"));
    }

    #[test]
    fn support_bundle_refuses_symlinked_parent_directory() {
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let stage = tmp.path().join("stage");
        let bundle_dir = stage.join("secure-profiled-support");
        std::fs::create_dir_all(&bundle_dir).unwrap();
        std::fs::write(bundle_dir.join("meta.txt"), "ok").unwrap();

        let real_dir = tmp.path().join("real-dir");
        std::fs::create_dir(&real_dir).unwrap();
        let link_dir = tmp.path().join("link-dir");
        symlink(&real_dir, &link_dir).unwrap();

        let direct_in_link = link_dir.join("bundle.tar.gz");
        let err = pack_support_bundle_archive(&stage, &direct_in_link)
            .unwrap_err()
            .to_string();
        assert!(err.contains("symlink"), "unexpected error: {err}");

        // Also check multi-level nested path through a non-root symlinked ancestor
        let nested_in_link = link_dir.join("nested").join("sub").join("bundle.tar.gz");
        if std::fs::symlink_metadata(&link_dir)
            .map(|m| m.uid() != 0)
            .unwrap_or(false)
        {
            let err2 = pack_support_bundle_archive(&stage, &nested_in_link)
                .unwrap_err()
                .to_string();
            assert!(err2.contains("symlink"), "unexpected error: {err2}");
        }
    }
}
