mod display;
mod support_bundle;
mod wizard_cli;

use display::{
    print_audit, print_completions, print_diff, print_history, print_posture,
    print_recovery_status, print_repair_report, ColorMode,
};
use support_bundle::run_support_bundle;
use wizard_cli::{run_wizard, WizardCliArgs};

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use clap_complete::Shell;
use secure_profiled::advisor::{
    analyze_unit, suggest_profile, AdvisorRole, AdvisorStrictness, ProbeOutcome, UnitProbeOptions,
};
use secure_profiled::audit_log::{parse_since_duration, AuditActor, AuditLogEntry, AuditLogger};
use secure_profiled::backends::{AuditItem, SystemPaths};
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::facts::{
    collect_host_facts, default_facts_path, export_host_facts_file, remove_stale_facts_file,
};
#[cfg(feature = "oscap")]
use secure_profiled::oscap::{import_oscap_arf_file, OscapImportOptions};
use secure_profiled::posture::{evaluate_posture_report, PostureStatus};
use secure_profiled::repair::{
    partition_unverified_audit_items, run_repair, RepairOptions, RepairReport,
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
    #[cfg(feature = "oscap")]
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

    #[cfg(feature = "oscap")]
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
        | Commands::SuggestProfile { .. }
        | Commands::Wizard { .. }
        | Commands::SysctlCatalog { .. }
        | Commands::Completions { .. } => {
            unreachable!()
        }
        #[cfg(feature = "oscap")]
        Commands::ImportOscap { .. } => {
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
        | Commands::SuggestProfile { .. }
        | Commands::Wizard { .. }
        | Commands::SysctlCatalog { .. }
        | Commands::Completions { .. } => {
            unreachable!()
        }
        #[cfg(feature = "oscap")]
        Commands::ImportOscap { .. } => {
            unreachable!()
        }
    }
    Ok(())
}

pub(crate) fn is_dbus_unreachable_error(err: &zbus::Error) -> bool {
    if matches!(err, zbus::Error::InputOutput(_)) {
        return true;
    }
    let msg = err.to_string();
    msg.contains("ServiceUnknown")
        || msg.contains("NameHasNoOwner")
        || msg.contains("NoServer")
        || msg.contains("Connection refused")
}
