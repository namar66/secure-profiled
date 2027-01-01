use anyhow::{bail, Context, Result};
use std::io::IsTerminal;
use std::path::PathBuf;
use zbus::Connection;

use crate::SecureProfileManagerProxy;
use secure_profiled::advisor::{
    build_wizard_profile, detect_installed_wizard_units, sign_wizard_profile_verified_in_target,
    suggest_profile, validate_wizard_output_path, validate_wizard_sign_output_path, AdvisorRole,
    AdvisorStrictness, WizardSpec,
};
use secure_profiled::audit_log::{AuditActor, AuditLogger};
use secure_profiled::backends::SystemPaths;
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::profile_review::one_way_sysctl_selections;
use secure_profiled::signing::{
    check_vendor_profile_not_present, detached_sig_target_strict, path_is_inside_dir_normalized,
    same_normalized_path, should_create_sig_parents_checked,
};
use secure_profiled::{build_loader, build_tx_manager, AppConfig};

use super::is_dbus_unreachable_error;

fn target_is_in_etc_profiles(
    target_path: &std::path::Path,
    etc_profiles_dir: &std::path::Path,
) -> bool {
    path_is_inside_dir_normalized(target_path, etc_profiles_dir)
}

fn check_direct_etc_overwrite_guards(
    cfg: &AppConfig,
    loader: &secure_profiled::profile::ProfileLoader,
    profile_name: &str,
) -> Result<()> {
    let state = build_tx_manager(cfg)
        .load_state()
        .with_context(|| "Refusing to save profile because transaction state cannot be verified")?;
    let mut protected = Vec::new();
    if let Some(active) = state.active_profile.as_deref() {
        protected.extend(loader.inheritance_chain_checked(active).with_context(|| {
            format!(
                "Refusing to save profile '{}' because active profile '{}' inheritance chain cannot be verified",
                profile_name, active
            )
        })?);
    }
    if let Some(pending) = state.pending_transaction.as_ref() {
        protected.extend(
            loader
                .inheritance_chain_checked(&pending.target_profile)
                .with_context(|| {
                    format!(
                        "Refusing to save profile '{}' because pending profile '{}' inheritance chain cannot be verified",
                        profile_name, pending.target_profile
                    )
                })?,
        );
    }
    if protected.iter().any(|name| name == profile_name) {
        bail!(
            "Refusing to overwrite profile '{}': it is the active or pending profile or one of its parents; save under a new name",
            profile_name
        );
    }
    check_vendor_profile_not_present(&cfg.profiles_dir, profile_name)?;
    Ok(())
}

pub(crate) fn run_sysctl_catalog(category: Option<&str>, json: bool) -> Result<()> {
    use secure_profiled::sysctl_catalog::{sysctl_catalog_filtered, SysctlCategory};

    let cat = match category {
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
    if json {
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
    Ok(())
}

pub(crate) struct WizardCliArgs {
    pub(crate) name: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) role: Option<AdvisorRole>,
    pub(crate) inherits: Option<String>,
    pub(crate) zone: Option<String>,
    pub(crate) services: Option<String>,
    pub(crate) containers: Option<bool>,
    pub(crate) secure_boot: Option<bool>,
    pub(crate) units: Option<String>,
    pub(crate) strictness: AdvisorStrictness,
    pub(crate) probe_units: bool,
    pub(crate) test_cmd: Option<String>,
    pub(crate) sign: bool,
    pub(crate) acknowledge_one_way: bool,
    pub(crate) out: Option<PathBuf>,
    pub(crate) non_interactive: bool,
    pub(crate) json: bool,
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

pub(crate) fn prompt_yes_no(prompt: &str, default_yes: bool) -> Result<bool> {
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

#[allow(clippy::too_many_arguments)]
fn handle_direct_sign_failure(
    e: anyhow::Error,
    profile_name: &str,
    target_path: &std::path::Path,
    safe_target: &secure_profiled::backends::SafeDirectFileTarget,
    previous_snapshot: Option<&secure_profiled::backends::PreviousFileSnapshot>,
    written_profile_id: (u64, u64),
    audit_logger: &AuditLogger,
    audit_actor: &AuditActor,
) -> anyhow::Error {
    let sig_rollback_failed = e.chain().any(|cause| {
        cause
            .downcast_ref::<secure_profiled::backends::PostRenameRollbackFailed>()
            .is_some()
    });
    let sig_pre_rename_conflict = e.chain().any(|cause| {
        cause
            .downcast_ref::<secure_profiled::backends::PreRenameLeafConflict>()
            .is_some()
    });
    if let Err(re) = safe_target.rollback_if_unchanged(previous_snapshot, Some(written_profile_id))
    {
        audit_logger.append(
            audit_actor,
            "wizard_save",
            profile_name,
            None,
            "failed",
            Some(format!(
                "Signing failed AND profile revert failed (manual inspection required): {:#}; revert error: {:#}",
                e, re
            )),
        );
        return e.context(format!(
            "Signing failed and reverting {} also failed (manual inspection required): {:#}",
            target_path.display(),
            re
        ));
    }
    if sig_rollback_failed {
        audit_logger.append(
            audit_actor,
            "wizard_save",
            profile_name,
            None,
            "failed",
            Some(format!(
                "Signing failed AND signature rollback failed (profile reverted, signature state may be inconsistent — manual inspection required): {:#}",
                e
            )),
        );
        return e.context(format!(
            "Signing failed AND signature rollback failed (profile {} reverted, signature state may be inconsistent — manual inspection required)",
            target_path.display()
        ));
    }
    if sig_pre_rename_conflict {
        audit_logger.append(
            audit_actor,
            "wizard_save",
            profile_name,
            None,
            "failed",
            Some(format!(
                "Signing failed due to concurrent signature conflict before rename (profile reverted; signature was NOT overwritten and may differ from previous snapshot — manual inspection required): {:#}",
                e
            )),
        );
        return e.context(format!(
            "Signing failed due to concurrent signature conflict (profile {} reverted; signature changed externally and was not reverted — manual inspection required)",
            target_path.display()
        ));
    }
    audit_logger.append(
        audit_actor,
        "wizard_save",
        profile_name,
        None,
        "failed",
        Some(format!(
            "Signing failed after profile write (profile reverted; signature state may differ — manual inspection required): {:#}",
            e
        )),
    );
    e.context(format!(
        "Signing failed; reverted profile {} (signature outcome uncertain — verify final state)",
        target_path.display()
    ))
}

#[allow(clippy::too_many_arguments)]
async fn execute_direct_wizard_save_and_sign(
    paths: &SystemPaths,
    profile_name: &str,
    target_path: &std::path::Path,
    rendered_toml: &[u8],
    dry_run_mode: bool,
    safe_target: &secure_profiled::backends::SafeDirectFileTarget,
    previous_snapshot: Option<&secure_profiled::backends::PreviousFileSnapshot>,
    prepared_sig_tx: Option<(
        std::path::PathBuf,
        secure_profiled::backends::SafeDirectFileTarget,
        Option<secure_profiled::backends::PreviousFileSnapshot>,
    )>,
    priv_key_path: &std::path::Path,
    audit_logger: &AuditLogger,
    audit_actor: &AuditActor,
) -> Result<String> {
    let write_mode = previous_snapshot
        .map(|prev| prev.mode & 0o777)
        .unwrap_or(0o644);
    let written_profile_id = match safe_target.atomic_write_with_rollback_tracked(
        rendered_toml,
        write_mode,
        None,
        previous_snapshot,
    ) {
        Ok(id) => id,
        Err(e) => {
            audit_logger.append(
                audit_actor,
                "wizard_save",
                profile_name,
                None,
                "failed",
                Some(format!("Profile write failed: {:#}", e)),
            );
            return Err(e).with_context(|| {
                format!(
                    "Failed saving profile to {} (run without --offline to save via Polkit/D-Bus daemon, run with sudo, or pass --out <path>)",
                    target_path.display()
                )
            });
        }
    };
    if !dry_run_mode {
        paths.ops.restorecon(target_path).await;
    }
    let mut detail = format!("Saved {}", target_path.display());
    if let Some((target_sig, sig_target, previous_sig)) = prepared_sig_tx {
        #[cfg(test)]
        if let Some(action) = f03c_cli_reporting_tests::take_post_write_action(profile_name) {
            action(&target_sig);
        }
        let (sig_p, _) = match sign_wizard_profile_verified_in_target(
            paths,
            profile_name,
            target_path,
            rendered_toml,
            written_profile_id,
            safe_target,
            priv_key_path,
            &sig_target,
            &target_sig,
            previous_sig.as_ref(),
        )
        .await
        {
            Ok(res) => res,
            Err(e) => {
                return Err(handle_direct_sign_failure(
                    e,
                    profile_name,
                    target_path,
                    safe_target,
                    previous_snapshot,
                    written_profile_id,
                    audit_logger,
                    audit_actor,
                ));
            }
        };
        detail.push_str(&format!(" (signed -> {})", sig_p.display()));
    }
    Ok(detail)
}

pub(crate) async fn run_wizard(cfg: &AppConfig, offline: bool, args: WizardCliArgs) -> Result<()> {
    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_root.clone(),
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

    // Baseline host suggestion for zone & open_services defaults (interactive prompts only).
    // Resolve the sparse suggestion through ProfileLoader so inherited fields are visible in
    // interactive prompts, while non-interactive CLI calls without `--services` pass `None`
    // directly instead of turning omitted sparse services into an explicit empty list (P1).
    let baseline_prof = if interactive && (args.zone.is_none() || args.services.is_none()) {
        let baseline = suggest_profile(cfg, &paths, &profile_name, role, &inherits).await?;
        Some(
            secure_profiled::build_loader(cfg)
                .resolve_candidate_profile(&profile_name, &baseline.rendered_profile_toml)?,
        )
    } else {
        None
    };

    let firewall_zone = if interactive && args.zone.is_none() {
        let default_zone = baseline_prof
            .as_ref()
            .and_then(|p| p.network.firewall.default_zone.clone())
            .unwrap_or_else(|| {
                if role == AdvisorRole::Server {
                    "drop".to_string()
                } else {
                    "public".to_string()
                }
            });
        Some(prompt_line("5. Default firewalld zone", &default_zone)?)
    } else {
        args.zone
    };

    let open_services: Option<Vec<String>> = if interactive && args.services.is_none() {
        let default_svcs_csv = baseline_prof
            .as_ref()
            .map(|p| p.network.firewall.open_services.join(","))
            .unwrap_or_default();
        let services_csv = prompt_line(
            "6. Open firewalld services (comma-separated, empty for inherited)",
            &default_svcs_csv,
        )?;
        if services_csv.trim().is_empty() {
            None
        } else {
            Some(
                services_csv
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
            )
        }
    } else {
        args.services.map(|services_csv| {
            services_csv
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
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

    let canonical_etc_target = cfg.etc_profiles_dir.join(format!("{}.toml", profile_name));
    let target_path = args.out.unwrap_or_else(|| canonical_etc_target.clone());
    // R8 / R8-A: validate output path (including `..` denial) and resolve signing intent BEFORE
    // `build_wizard_profile` (avoiding live `--probe` side effects on invalid output paths) and
    // BEFORE both online D-Bus and direct writes.
    validate_wizard_output_path(&target_path)?;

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
            "12. Sign generated profile with /etc/secure-profiled/signing.key?",
            true,
        )?
    } else {
        false
    };
    if should_sign {
        validate_wizard_sign_output_path(&profile_name, &target_path)?;
    }
    // F-04: for BOTH signed AND unsigned wizard runs, any output path inside `etc_profiles_dir`
    // (including nested `overrides.d/...` subdirectories) MUST match the exact canonical
    // `<etc_profiles_dir>/<profile_name>.toml` target — preventing wrong-stem overwrites of
    // active/vendor profiles and nested override bypasses before `build_wizard_profile()` / probe!
    if target_is_in_etc_profiles(&target_path, &cfg.etc_profiles_dir)
        && !same_normalized_path(&target_path, &canonical_etc_target)
    {
        bail!(
            "Refusing wizard output '{}' inside '{}': managed profile output must be '{}' (matching --name '{}', not a different profile filename or nested overrides.d/ path)",
            target_path.display(),
            cfg.etc_profiles_dir.display(),
            canonical_etc_target.display(),
            profile_name
        );
    }
    // N3 / R8-A / F-04: perform preflight BEFORE `build_wizard_profile()` / `--probe-units`.
    // Compare normalized absolute paths so relative/`./` `--out` aliases cannot bypass daemon
    // selection or direct `/etc/secure-profiled/profiles` active/pending/vendor guards.
    let will_try_dbus = !offline && same_normalized_path(&target_path, &canonical_etc_target);
    let mut daemon_preflight_done = false;
    if will_try_dbus {
        let conn_res = if cfg.dry_run_mode {
            Connection::session().await
        } else {
            Connection::system().await
        };
        match conn_res {
            Ok(c) => match SecureProfileManagerProxy::new(&c).await {
                Ok(proxy) => match proxy
                    .preflight_custom_profile_save(&profile_name, should_sign)
                    .await
                {
                    Ok(_) => {
                        daemon_preflight_done = true;
                    }
                    Err(e) if !is_dbus_unreachable_error(&e) => {
                        return Err(anyhow::Error::from(e)).with_context(|| {
                            format!(
                                "D-Bus PreflightCustomProfileSave refused target '{}' before wizard build/probe",
                                profile_name
                            )
                        });
                    }
                    Err(_) => {
                        // Daemon unreachable; fall through to strict local direct preflight below.
                    }
                },
                Err(e) if !is_dbus_unreachable_error(&e) => {
                    return Err(anyhow::Error::from(e)).with_context(|| {
                        format!(
                            "D-Bus proxy initialization failed for '{}' before wizard build/probe; refusing direct fallback",
                            profile_name
                        )
                    });
                }
                Err(_) => {
                    // Daemon unreachable; fall through to strict local direct preflight below.
                }
            },
            Err(e) if !is_dbus_unreachable_error(&e) => {
                return Err(anyhow::Error::from(e)).with_context(|| {
                    format!(
                        "D-Bus connection failed with non-unreachable error for '{}' before wizard build/probe; refusing direct fallback",
                        profile_name
                    )
                });
            }
            Err(_) => {
                // Bus unreachable; fall through to strict local direct preflight below.
            }
        }
    }
    let (preflight_target, preflight_sig_target) = if daemon_preflight_done {
        (None, None)
    } else {
        let target = secure_profiled::backends::SafeDirectFileTarget::preflight_readonly_or_open_existing_opts(
            &target_path,
            cfg.dry_run_root_opt(),
            false,
        )
        .with_context(|| {
            format!(
                "Wizard output path '{}' failed filesystem preflight",
                target_path.display()
            )
        })?;
        if target_is_in_etc_profiles(&target_path, &cfg.etc_profiles_dir) {
            check_direct_etc_overwrite_guards(cfg, &loader, &profile_name)?;
        }
        let sig_target = if should_sign {
            secure_profiled::signing::load_signing_key(&priv_key_path).with_context(|| {
                "Refusing wizard build/save with --sign because signing key cannot be loaded"
            })?;
            // F-04 / F-01: preflight the direct signature target BEFORE `build_wizard_profile()` /
            // `--probe-units` and RETAIN its pinned `SafeDirectFileTarget` into save so preflight
            // and write share the exact same verified parent directory generation!
            let preflight_sig =
                detached_sig_target_strict(&target_path, &cfg.profiles_dir, &cfg.signatures_dir)?;
            secure_profiled::backends::SafeDirectFileTarget::preflight_readonly_or_open_existing(
                &preflight_sig,
                cfg.dry_run_root_opt(),
            )
            .with_context(|| {
                format!(
                    "Wizard signature output path '{}' failed filesystem preflight before build/probe",
                    preflight_sig.display()
                )
            })?
        } else {
            None
        };
        (target, sig_target)
    };
    if cfg.dry_run_mode {
        cfg.validate_dry_run_output_path(&target_path)?;
        if should_sign {
            let target_sig =
                detached_sig_target_strict(&target_path, &cfg.profiles_dir, &cfg.signatures_dir)?;
            cfg.validate_dry_run_output_path(&target_sig)?;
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

    let one_way_selections = one_way_sysctl_selections(&report.rendered_profile_toml)?;
    let one_way_acknowledged = if one_way_selections.is_empty() {
        false
    } else {
        for selection in &one_way_selections {
            eprintln!(
                "WARNING: one-way sysctl {}={} — {}; lowering this value requires a reboot",
                selection.key, selection.value, selection.label
            );
        }
        if args.acknowledge_one_way {
            true
        } else if interactive {
            let acknowledged = prompt_yes_no(
                "The generated profile contains one-way sysctl values. Save it anyway?",
                false,
            )?;
            if !acknowledged {
                bail!("Saving cancelled because one-way sysctl values were not acknowledged");
            }
            true
        } else {
            bail!(
                "The generated profile contains one-way sysctl values; review them and rerun with --acknowledge-one-way"
            );
        }
    };

    // F-04: maintain strict preflight-to-save channel consistency:
    // - If daemon preflight succeeded (`daemon_preflight_done`), we MUST save via D-Bus; if the
    //   daemon becomes unreachable after `build_wizard_profile()` / `--probe-units`, fail closed
    //   instead of silently falling back to an un-preflighted direct write.
    // - If daemon preflight was unreachable (`!daemon_preflight_done`), we already ran strict local
    //   preflight before build/probe, so save directly via that preflighted target instead of
    //   switching to an un-preflighted daemon save.
    let saved_via_dbus = if daemon_preflight_done {
        let conn = if cfg.dry_run_mode {
            Connection::session().await
        } else {
            Connection::system().await
        }
        .with_context(|| {
            format!(
                "D-Bus daemon became unreachable after PreflightCustomProfileSave for '{}'; refusing late direct fallback after build/probe (rerun with --offline to write directly)",
                profile_name
            )
        })?;
        let proxy = SecureProfileManagerProxy::new(&conn).await.with_context(|| {
            format!(
                "Failed reconnecting to secure-profiled D-Bus proxy after PreflightCustomProfileSave for '{}'",
                profile_name
            )
        })?;
        let save_result = if one_way_acknowledged {
            proxy
                .save_custom_profile_with_one_way_acknowledgment(
                    &profile_name,
                    &report.rendered_profile_toml,
                    should_sign,
                    true,
                )
                .await
        } else {
            proxy
                .save_custom_profile(&profile_name, &report.rendered_profile_toml, should_sign)
                .await
        };
        match save_result {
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
                return Err(anyhow::Error::from(e)).with_context(|| {
                    format!(
                        "D-Bus daemon became unreachable after PreflightCustomProfileSave and wizard build/probe for '{}'; refusing late direct fallback (rerun with --offline to write directly)",
                        profile_name
                    )
                });
            }
        }
    } else {
        false
    };

    if !saved_via_dbus {
        let direct_transport = if offline { "offline-cli" } else { "direct-cli" };
        let audit_logger = AuditLogger::with_dry_run_root(
            cfg.state_dir.clone(),
            cfg.dry_run_root_opt().map(|root| root.to_path_buf()),
        );
        let audit_actor = AuditActor::current_process_async(direct_transport).await;
        let prep_res = (|| -> Result<_> {
            if report.rendered_profile_toml.len() > 256 * 1024 {
                bail!("Generated profile TOML exceeds maximum allowed size (256 KiB)");
            }
            build_loader(cfg)
                .validate_candidate_profile(&profile_name, &report.rendered_profile_toml)
                .with_context(|| {
                    format!(
                        "Candidate profile '{}' failed validation before direct write",
                        profile_name
                    )
                })?;
            let writing_into_etc_profiles =
                target_is_in_etc_profiles(&target_path, &cfg.etc_profiles_dir);
            if writing_into_etc_profiles {
                check_direct_etc_overwrite_guards(cfg, &loader, &profile_name)?;
            }
            // N1: resolve signature target and validate signing prerequisites BEFORE writing disk so
            // no post-write error can bypass `safe_target.rollback_if_unchanged(...)`.
            let precomputed_sig = if should_sign {
                secure_profiled::advisor::validate_wizard_sign_output_path(
                    &profile_name,
                    &target_path,
                )?;
                secure_profiled::signing::load_signing_key(&priv_key_path).with_context(|| {
                    "Refusing to save profile with --sign because signing key cannot be loaded"
                })?;
                let target_sig = detached_sig_target_strict(
                    &target_path,
                    &cfg.profiles_dir,
                    &cfg.signatures_dir,
                )?;
                if cfg.dry_run_mode {
                    cfg.validate_dry_run_output_path(&target_sig)?;
                }
                let create_sig_parents =
                    should_create_sig_parents_checked(&target_sig, &cfg.signatures_dir)?;
                Some((target_sig, create_sig_parents))
            } else {
                None
            };
            let safe_target = match preflight_target {
                Some(target) => {
                    // F-01: verify that the pinned parent directory was not moved/replaced during
                    // `build_wizard_profile()` before writing profile + sidecar into it.
                    target.verify_parent_unchanged().with_context(|| {
                        format!(
                            "Refusing direct wizard write for '{}': parent directory changed during build",
                            target_path.display()
                        )
                    })?;
                    target
                }
                None => secure_profiled::backends::SafeDirectFileTarget::open(
                    &target_path,
                    cfg.dry_run_root_opt(),
                )
                .with_context(|| {
                    format!(
                        "Failed preparing safe direct write target {}",
                        target_path.display()
                    )
                })?,
            };
            let previous_snapshot = safe_target.read_existing().with_context(|| {
                format!("Failed reading existing profile {}", target_path.display())
            })?;
            // F-01 / F-03: retain the preflight-pinned signature target when available (verifying
            // its parent directory identity did not change during build/probe) or derive from the
            // same pinned parent FD for local sidecars, and snapshot before mutating the profile.
            let prepared_sig_tx = match precomputed_sig {
                Some((target_sig, create_sig_parents)) => {
                    let sig_target = if let Some(pinned_sig) = preflight_sig_target {
                        pinned_sig.verify_parent_unchanged().with_context(|| {
                            format!(
                                "Refusing direct wizard signing for '{}': signature parent directory changed during build",
                                target_sig.display()
                            )
                        })?;
                        if target_sig == secure_profiled::signing::sig_path_for(&target_path) {
                            safe_target.sibling_target(target_sig.clone())?
                        } else {
                            pinned_sig
                        }
                    } else if target_sig == secure_profiled::signing::sig_path_for(&target_path) {
                        safe_target.sibling_target(target_sig.clone())?
                    } else if create_sig_parents {
                        secure_profiled::backends::SafeDirectFileTarget::open(
                            &target_sig,
                            cfg.dry_run_root_opt(),
                        )?
                    } else {
                        secure_profiled::backends::SafeDirectFileTarget::open_existing_parent(
                            &target_sig,
                            cfg.dry_run_root_opt(),
                        )?
                    };
                    let previous_sig = sig_target.read_existing().with_context(|| {
                        format!("Failed reading existing signature {}", target_sig.display())
                    })?;
                    Some((target_sig, sig_target, previous_sig))
                }
                None => None,
            };
            Ok((safe_target, previous_snapshot, prepared_sig_tx))
        })();
        let (safe_target, previous_snapshot, prepared_sig_tx) = match prep_res {
            Ok(prepared) => prepared,
            Err(e) => {
                audit_logger.append(
                    &audit_actor,
                    "wizard_save",
                    &profile_name,
                    None,
                    "failed",
                    Some(format!("Direct save preparation failed: {:#}", e)),
                );
                return Err(e);
            }
        };
        let has_sig_tx = prepared_sig_tx.is_some();
        let detail = execute_direct_wizard_save_and_sign(
            &paths,
            &profile_name,
            &target_path,
            report.rendered_profile_toml.as_bytes(),
            cfg.dry_run_mode,
            &safe_target,
            previous_snapshot.as_ref(),
            prepared_sig_tx,
            &priv_key_path,
            &audit_logger,
            &audit_actor,
        )
        .await?;
        if !has_sig_tx {
            let stale_sig = secure_profiled::signing::sig_path_for(&target_path);
            if let Err(e) = secure_profiled::dry_run::remove_file_if_exists_with_root(
                cfg.dry_run_root_opt(),
                &stale_sig,
            ) {
                audit_logger.append(
                    &audit_actor,
                    "wizard_save",
                    &profile_name,
                    None,
                    "failed",
                    Some(format!(
                        "Saved unsigned profile {}, but removing stale signature {} failed (manual inspection required): {:#}",
                        target_path.display(),
                        stale_sig.display(),
                        e
                    )),
                );
                return Err(e).with_context(|| {
                    format!(
                        "Saved unsigned profile {}, but failed removing stale signature {} (manual inspection required)",
                        target_path.display(),
                        stale_sig.display()
                    )
                });
            }
        }
        audit_logger.append(
            &audit_actor,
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
mod f03c_cli_reporting_tests {
    use super::execute_direct_wizard_save_and_sign;
    use secure_profiled::audit_log::{AuditActor, AuditLogger};
    use secure_profiled::backends::{SafeDirectFileTarget, SystemPaths};
    use secure_profiled::dry_run::DryRunRoot;
    use secure_profiled::signing::{generate_keypair, sig_path_for, sign_profile_file};
    use std::collections::HashMap;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::Path;
    use std::sync::{Mutex, OnceLock};
    use tempfile::TempDir;

    type PostWriteAction = Box<dyn FnOnce(&Path) + Send>;

    fn post_write_slots() -> &'static Mutex<HashMap<String, PostWriteAction>> {
        static SLOTS: OnceLock<Mutex<HashMap<String, PostWriteAction>>> = OnceLock::new();
        SLOTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(super) fn arm_post_write_action<F: FnOnce(&Path) + Send + 'static>(name: &str, f: F) {
        post_write_slots()
            .lock()
            .unwrap()
            .insert(name.to_string(), Box::new(f));
    }

    pub(super) fn take_post_write_action(name: &str) -> Option<PostWriteAction> {
        post_write_slots().lock().unwrap().remove(name)
    }

    #[tokio::test]
    async fn cli_joint_save_and_sign_covers_live_and_dry_run_typed_conflicts_and_generic_branch() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        let _dr = DryRunRoot::create(root).unwrap();
        let state_dir = root.join("state");
        let run_dir = root.join("run");
        let etc_root = root.join("etc");
        let prof_dir = etc_root.join("secure-profiled/profiles");
        for d in [&state_dir, &run_dir, &prof_dir] {
            fs::create_dir_all(d).unwrap();
        }
        let priv_key = etc_root.join("secure-profiled/signing.key");
        let pub_key = etc_root.join("secure-profiled/admin.pub");
        generate_keypair(&priv_key, &pub_key).unwrap();
        let outside = root.join("outside-untouched");
        fs::write(&outside, "outside-bytes").unwrap();
        let actor = AuditActor {
            user: "tester".to_string(),
            uid: 1000,
            source: "offline-cli".to_string(),
        };

        // Cover BOTH live (`dry_run_mode = false`) AND dry-run (`dry_run_mode = true`) through
        // the EXACT production `execute_direct_wizard_save_and_sign` helper called by `run_wizard`!
        for dry_run in [false, true] {
            let mode_tag = if dry_run { "dr" } else { "live" };
            let dr_opt = dry_run.then_some(root);
            let paths = SystemPaths::live(
                state_dir.clone(),
                run_dir.clone(),
                etc_root.clone(),
                root.to_path_buf(),
                dry_run,
            );
            let audit_logger =
                AuditLogger::with_dry_run_root(state_dir.clone(), dr_opt.map(|p| p.to_path_buf()));

            for replace_with_dir in [false, true] {
                let kind_tag = if replace_with_dir { "dir" } else { "sym" };
                let name = format!("cli-{mode_tag}-{kind_tag}");
                let prof = prof_dir.join(format!("{name}.toml"));
                let sig = sig_path_for(&prof);
                let orig = format!("[meta]\nname = \"{name}\"\ndescription = \"orig\"\n");
                let updated = format!("[meta]\nname = \"{name}\"\ndescription = \"updated\"\n");
                fs::write(&prof, &orig).unwrap();
                fs::set_permissions(&prof, fs::Permissions::from_mode(0o640)).unwrap();
                sign_profile_file(&prof, &priv_key).unwrap();

                let safe_target = SafeDirectFileTarget::open(&prof, dr_opt).unwrap();
                let prev_prof = safe_target.read_existing().unwrap();
                let sig_target = safe_target.sibling_target(sig.clone()).unwrap();
                let prev_sig = sig_target.read_existing().unwrap();

                let outside_c = outside.clone();
                arm_post_write_action(&name, move |sig_path| {
                    fs::remove_file(sig_path).unwrap();
                    if replace_with_dir {
                        fs::create_dir(sig_path).unwrap();
                    } else {
                        symlink(&outside_c, sig_path).unwrap();
                    }
                });

                let err = execute_direct_wizard_save_and_sign(
                    &paths,
                    &name,
                    &prof,
                    updated.as_bytes(),
                    dry_run,
                    &safe_target,
                    prev_prof.as_ref(),
                    Some((sig.clone(), sig_target, prev_sig)),
                    &priv_key,
                    &audit_logger,
                    &actor,
                )
                .await
                .expect_err("F-03(c): joint CLI save/sign external replacement must fail");
                let msg = format!("{err:#}");
                assert!(
                    msg.contains("concurrent signature conflict")
                        && msg.contains("manual inspection required"),
                    "F-03(c): unexpected typed CLI error for {name}: {msg}"
                );
                assert_eq!(fs::read_to_string(&prof).unwrap(), orig);
                assert_eq!(
                    fs::metadata(&prof).unwrap().permissions().mode() & 0o777,
                    0o640
                );
                if replace_with_dir {
                    assert!(fs::symlink_metadata(&sig).unwrap().is_dir());
                } else {
                    assert!(fs::symlink_metadata(&sig).unwrap().file_type().is_symlink());
                    assert_eq!(fs::read_to_string(&outside).unwrap(), "outside-bytes");
                }
            }
        }

        // Generic (non-typed) failure inside the real joint flow: remove signing key right after
        // profile write so `sign_wizard_profile_verified_in_target` fails naturally with an
        // untyped key-load error -> must hit neutral uncertain-outcome branch!
        let gen_name = "cli-gen-real";
        let gen_prof = prof_dir.join("cli-gen-real.toml");
        let gen_sig = sig_path_for(&gen_prof);
        let orig_gen = "[meta]\nname = \"cli-gen-real\"\ndescription = \"orig\"\n";
        let updated_gen = "[meta]\nname = \"cli-gen-real\"\ndescription = \"updated\"\n";
        fs::write(&gen_prof, orig_gen).unwrap();
        fs::set_permissions(&gen_prof, fs::Permissions::from_mode(0o640)).unwrap();
        sign_profile_file(&gen_prof, &priv_key).unwrap();
        let orig_gen_sig = fs::read(&gen_sig).unwrap();

        let missing_key_copy = root.join("temp-signing.key");
        fs::copy(&priv_key, &missing_key_copy).unwrap();
        fs::set_permissions(&missing_key_copy, fs::Permissions::from_mode(0o600)).unwrap();
        let key_to_remove = missing_key_copy.clone();
        arm_post_write_action(gen_name, move |_| {
            fs::remove_file(&key_to_remove).unwrap();
        });
        let gen_target = SafeDirectFileTarget::open(&gen_prof, None).unwrap();
        let gen_prev = gen_target.read_existing().unwrap();
        let gen_sig_target = gen_target.sibling_target(gen_sig.clone()).unwrap();
        let gen_sig_prev = gen_sig_target.read_existing().unwrap();
        let live_paths = SystemPaths::live(
            state_dir.clone(),
            run_dir,
            etc_root,
            root.to_path_buf(),
            false,
        );
        let live_audit = AuditLogger::with_dry_run_root(state_dir.clone(), None);
        let gen_err = execute_direct_wizard_save_and_sign(
            &live_paths,
            gen_name,
            &gen_prof,
            updated_gen.as_bytes(),
            false,
            &gen_target,
            gen_prev.as_ref(),
            Some((gen_sig.clone(), gen_sig_target, gen_sig_prev)),
            &missing_key_copy,
            &live_audit,
            &actor,
        )
        .await
        .expect_err("F-03(c): missing signing key after write must fail");
        let gen_msg = format!("{gen_err:#}");
        assert!(
            gen_msg.contains("signature outcome uncertain — verify final state"),
            "unexpected generic CLI joint error: {gen_msg}"
        );
        assert!(
            !gen_msg.contains("concurrent signature conflict")
                && !gen_msg.contains("was not modified"),
            "generic branch must use neutral uncertain-outcome wording: {gen_msg}"
        );
        assert_eq!(fs::read_to_string(&gen_prof).unwrap(), orig_gen);
        assert_eq!(
            fs::metadata(&gen_prof).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(fs::read(&gen_sig).unwrap(), orig_gen_sig);

        let audit_raw = fs::read_to_string(state_dir.join("audit.jsonl")).unwrap();
        for name in ["cli-live-sym", "cli-live-dir", "cli-dr-sym", "cli-dr-dir"] {
            assert!(
                audit_raw.lines().any(|l| l.contains(name)
                    && l.contains("\"outcome\":\"failed\"")
                    && l.contains("concurrent signature conflict")
                    && l.contains("manual inspection required")),
                "missing typed conflict audit for {name}: {audit_raw}"
            );
        }
        assert!(
            audit_raw.lines().any(|l| l.contains(gen_name)
                && l.contains("\"outcome\":\"failed\"")
                && l.contains("signature state may differ — manual inspection required")),
            "missing generic uncertain-outcome audit for {gen_name}: {audit_raw}"
        );
    }
}
