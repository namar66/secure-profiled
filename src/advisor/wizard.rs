use super::ProbeOutcome;
use super::{analyze_unit, AdvisorRole, AdvisorStrictness, UnitAdviceReport, UnitProbeOptions};
use crate::backends::{relabel_if_selinux, SystemPaths};
use crate::capabilities::SystemCapabilities;
use crate::posture::evaluate_posture_report;
use crate::profile::{
    union_ordered_strings, Profile, SparseFirewallConfig, SparseHealthChecksConfig,
    SparseKernelConfig, SparseMetaConfig, SparseNetworkConfig, SparseProfile, SparseResolvedConfig,
    SparseServiceHardeningConfig, SparseServicesConfig, SysctlRule,
};
use crate::{build_loader, AppConfig};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSuggestionReport {
    pub name: String,
    pub role: AdvisorRole,
    pub inherits: String,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
    pub rendered_profile_toml: String,
}

fn map_port_to_fw_service(protocol: &str, port: u16) -> Option<&'static str> {
    match (protocol, port) {
        ("tcp", 22) => Some("ssh"),
        ("tcp", 53) | ("udp", 53) => Some("dns"),
        ("tcp", 80) => Some("http"),
        ("tcp", 443) => Some("https"),
        ("tcp", 631) | ("udp", 631) => Some("ipp"),
        ("tcp", 1716) | ("udp", 1716) => Some("kdeconnect"),
        ("tcp", 5432) => Some("postgresql"),
        ("tcp", 3306) => Some("mysql"),
        ("udp", 5353) => Some("mdns"),
        ("tcp", 9090) => Some("cockpit"),
        ("tcp", 27036) | ("udp", 27036) | ("udp", 27031) => Some("steam-streaming"),
        _ => None,
    }
}

fn append_inherited_host_divergence_warnings(
    inherits: &str,
    parent_prof: &Profile,
    caps: &SystemCapabilities,
    dns_works: bool,
    warnings: &mut Vec<String>,
) {
    if parent_prof.network.firewall.required && !caps.firewalld.available {
        warnings.push(format!(
            "Inherited profile '{}' sets firewall.required = true, but firewalld is not active on this host; keeping inherited requirement (override explicitly in TOML if intentional).",
            inherits
        ));
    }
    if parent_prof.network.resolved.required && !caps.resolved.available {
        warnings.push(format!(
            "Inherited profile '{}' sets resolved.required = true, but systemd-resolved is not active on this host; keeping inherited requirement (override explicitly in TOML if intentional).",
            inherits
        ));
    }
    if parent_prof.meta.check_selinux_enforcing && caps.selinux.status != "enforcing" {
        warnings.push(format!(
            "Inherited profile '{}' sets check_selinux_enforcing = true, but host SELinux status is '{}'; keeping inherited requirement (override explicitly in TOML if intentional).",
            inherits, caps.selinux.status
        ));
    }
    if parent_prof.meta.check_secure_boot && caps.boot.secure_boot != Some(true) {
        warnings.push(format!(
            "Inherited profile '{}' sets check_secure_boot = true, but Secure Boot is not enabled on this host; keeping inherited requirement (override explicitly in TOML if intentional).",
            inherits
        ));
    }
    if parent_prof.checks.verify_dns_host.is_some() && !dns_works {
        warnings.push(format!(
            "Inherited profile '{}' sets checks.verify_dns_host, but DNS probe failed on this host; keeping inherited health check.",
            inherits
        ));
    }
}

pub async fn suggest_profile(
    cfg: &AppConfig,
    paths: &SystemPaths,
    profile_name: &str,
    role: AdvisorRole,
    inherits: &str,
) -> Result<ProfileSuggestionReport> {
    let (report, _, _, _) =
        suggest_profile_with_parent(cfg, paths, profile_name, role, inherits).await?;
    Ok(report)
}

async fn suggest_profile_with_parent(
    cfg: &AppConfig,
    paths: &SystemPaths,
    profile_name: &str,
    role: AdvisorRole,
    inherits: &str,
) -> Result<(ProfileSuggestionReport, SparseProfile, Vec<String>, Profile)> {
    let caps = SystemCapabilities::probe_with_ops(cfg, paths.ops.as_ref()).await;
    let posture = evaluate_posture_report(paths, None).await?;

    let mut warnings = caps.warnings.clone();
    let mut notes = Vec::new();
    let mut rationale = BTreeMap::new();

    // 1. Firewall suggestions based on live non-loopback listening sockets
    let listeners = paths.ops.listening_ports().await;
    let mut detected_services = BTreeSet::new();
    for l in &listeners {
        if l.is_loopback {
            continue;
        }
        if let Some(svc) = map_port_to_fw_service(&l.protocol, l.port) {
            if role == AdvisorRole::Server
                && matches!(
                    svc,
                    "postgresql" | "mysql" | "kdeconnect" | "steam-streaming"
                )
            {
                warnings.push(format!(
                    "External listener {}/{} ({}) detected: not auto-opening '{}' in server profile; bind to 127.0.0.1 or add to open_services manually if intentional.",
                    l.protocol,
                    l.port,
                    l.process.as_deref().unwrap_or("unknown"),
                    svc
                ));
            } else {
                detected_services.insert(svc.to_string());
            }
        } else {
            warnings.push(format!(
                "Unmapped external listener {}/{} ({}) detected; verify if it needs a custom firewalld service or loopback binding.",
                l.protocol,
                l.port,
                l.process.as_deref().unwrap_or("unknown")
            ));
        }
    }

    let default_zone = match role {
        AdvisorRole::Server => {
            detected_services.insert("ssh".to_string());
            "drop".to_string()
        }
        AdvisorRole::Workstation => {
            detected_services.insert("mdns".to_string());
            "home".to_string()
        }
    };
    notes.push(format!(
        "Firewalld services included in open_services: {:?}",
        detected_services
    ));

    // 2. DNS / systemd-resolved suggestions based on live resolution probe
    let dns_works = paths
        .ops
        .resolve_dns_host("fedoraproject.org")
        .await
        .is_ok();
    let (dnssec, dns_over_tls, multicast_dns) = match role {
        AdvisorRole::Server => {
            if dns_works {
                notes.push(
                    "Upstream DNS resolved fedoraproject.org; defaulting to DNSSEC=allow-downgrade and DNSOverTLS=opportunistic (upgrade to 'yes' after verifying upstream DNSSEC/DoT support)."
                        .to_string(),
                );
            } else {
                warnings.push(
                    "Live DNS probe failed; using safe DNSSEC=allow-downgrade and DNSOverTLS=opportunistic."
                        .to_string(),
                );
            }
            (
                Some("allow-downgrade".to_string()),
                Some("opportunistic".to_string()),
                Some("no".to_string()),
            )
        }
        AdvisorRole::Workstation => (
            Some("allow-downgrade".to_string()),
            Some("opportunistic".to_string()),
            Some("resolve".to_string()),
        ),
    };

    // 3. Kernel sysctl suggestions tailored to role & host capabilities
    let mut sysctl = BTreeMap::new();
    let supported_set: BTreeSet<&str> = caps
        .sysctl
        .supported_keys
        .iter()
        .map(String::as_str)
        .collect();

    let mut add_if_supported = |key: &str, rule: SysctlRule| {
        if supported_set.contains(key) {
            sysctl.insert(key.to_string(), rule);
        }
    };

    match role {
        AdvisorRole::Server => {
            add_if_supported("kernel.kptr_restrict", SysctlRule::ExactInt(2));
            add_if_supported("kernel.yama.ptrace_scope", SysctlRule::ExactInt(2));
            add_if_supported("kernel.kexec_load_disabled", SysctlRule::ExactInt(1));
            add_if_supported("kernel.sysrq", SysctlRule::ExactInt(0));
            add_if_supported("user.max_user_namespaces", SysctlRule::Max { max: 64 });
            rationale.insert(
                "user.max_user_namespaces".to_string(),
                "Caps user namespaces at 64 so systemd PrivateUsers=yes system daemons keep working"
                    .to_string(),
            );
        }
        AdvisorRole::Workstation => {
            add_if_supported("kernel.yama.ptrace_scope", SysctlRule::ExactInt(1));
            add_if_supported(
                "kernel.kexec_load_disabled",
                SysctlRule::OneOf { one_of: vec![0, 1] },
            );
            add_if_supported("kernel.sysrq", SysctlRule::ExactInt(176));
            add_if_supported("user.max_user_namespaces", SysctlRule::Min { min: 15000 });
            add_if_supported("vm.max_map_count", SysctlRule::Min { min: 2147483642 });
            add_if_supported("net.ipv4.conf.all.rp_filter", SysctlRule::ExactInt(2));
            add_if_supported("net.ipv4.conf.default.rp_filter", SysctlRule::ExactInt(2));
            add_if_supported("net.ipv6.conf.all.accept_ra", SysctlRule::ExactInt(1));
        }
    }

    let base_score_str = posture
        .summary
        .baseline_score
        .map(|s| format!("{}/100", s))
        .unwrap_or_else(|| "N/A".to_string());
    notes.push(format!(
        "Current host posture before profile: baseline {} ({} vulnerable controls).",
        base_score_str, posture.summary.vulnerable
    ));

    // BUG-02 (R3): Load the exact inherited parent view (without overrides.d/<parent>.d/) that
    // `load_resolved(child)` and `validate_candidate_profile(child)` actually inherit.
    let parent_prof = build_loader(cfg)
        .load_inherited_base(inherits)
        .with_context(|| format!("Failed to load parent profile '{}' for wizard", inherits))?;

    // BUG-02: Host probes must NEVER silently downgrade inherited security booleans/requirements
    // from the effective parent profile; emit actionable warnings instead and leave fields `None`.
    append_inherited_host_divergence_warnings(
        inherits,
        &parent_prof,
        &caps,
        dns_works,
        &mut warnings,
    );

    let detected_list: Vec<String> = detected_services.into_iter().collect();
    let same_zone =
        parent_prof.network.firewall.default_zone.as_deref() == Some(default_zone.as_str());
    let effective_open_services = if same_zone {
        union_ordered_strings(&parent_prof.network.firewall.open_services, &detected_list)
    } else {
        detected_list.clone()
    };

    let sparse = SparseProfile {
        meta: SparseMetaConfig {
            name: profile_name.to_string(),
            description: Some(format!(
                "Generated {:?} profile tailored to host capabilities",
                role
            )),
            inherits: Some(inherits.to_string()),
            rollback_timeout: None,
            check_selinux_enforcing: None,
            check_secure_boot: None,
        },
        network: SparseNetworkConfig {
            firewall: SparseFirewallConfig {
                required: None,
                default_zone: Some(default_zone),
                open_services: Some(effective_open_services),
                preserve_ssh: None,
                preserve_cockpit: None,
            },
            resolved: SparseResolvedConfig {
                required: None,
                dnssec,
                dns_over_tls,
                llmnr: Some("no".to_string()),
                multicast_dns,
                ..SparseResolvedConfig::default()
            },
        },
        kernel: SparseKernelConfig { sysctl },
        services: SparseServicesConfig {
            hardening: SparseServiceHardeningConfig::default(),
            overrides: BTreeMap::new(),
        },
        checks: SparseHealthChecksConfig {
            verify_default_route: None,
            verify_dns_host: if parent_prof.checks.verify_dns_host.is_none() && dns_works {
                Some("fedoraproject.org".to_string())
            } else {
                None
            },
        },
        rationale,
    };

    let mut rendered_sparse = sparse.clone();
    rendered_sparse.deduplicate_against(&parent_prof, false);
    let rendered_profile_toml = rendered_sparse.to_toml_pretty()?;
    build_loader(cfg)
        .validate_candidate_profile(profile_name, &rendered_profile_toml)
        .with_context(|| {
            format!(
                "Suggested profile '{}' failed validation against parent '{}'",
                profile_name, inherits
            )
        })?;

    Ok((
        ProfileSuggestionReport {
            name: profile_name.to_string(),
            role,
            inherits: inherits.to_string(),
            warnings,
            notes,
            rendered_profile_toml,
        },
        sparse,
        detected_list,
        parent_prof,
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WizardSpec {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub role: AdvisorRole,
    pub inherits: String,
    #[serde(default)]
    pub firewall_zone: Option<String>,
    #[serde(default)]
    pub open_services: Option<Vec<String>>,
    #[serde(default)]
    pub dnssec: Option<String>,
    #[serde(default)]
    pub dns_over_tls: Option<String>,
    #[serde(default)]
    pub multicast_dns: Option<String>,
    #[serde(default)]
    pub containers_or_flatpak: Option<bool>,
    #[serde(default)]
    pub check_secure_boot: Option<bool>,
    #[serde(default)]
    pub harden_units: Vec<String>,
    #[serde(default)]
    pub unit_strictness: AdvisorStrictness,
    #[serde(default)]
    pub probe_units: bool,
    #[serde(default)]
    pub test_cmd: Option<String>,
    #[serde(default)]
    pub sysctl_overrides: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WizardBuildReport {
    pub name: String,
    pub role: AdvisorRole,
    pub inherits: String,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
    pub unit_reports: Vec<UnitAdviceReport>,
    pub rendered_profile_toml: String,
}

const CANDIDATE_WIZARD_UNITS: &[&str] = &[
    "nginx.service",
    "httpd.service",
    "apache2.service",
    "caddy.service",
    "postgresql.service",
    "mariadb.service",
    "redis.service",
    "valkey.service",
    "cups.service",
    "avahi-daemon.service",
    "bluetooth.service",
];

pub fn detect_installed_wizard_units(etc_root: &std::path::Path) -> Vec<String> {
    CANDIDATE_WIZARD_UNITS
        .iter()
        .filter(|u| crate::profile::unit_file_exists(u, etc_root))
        .map(|u| (*u).to_string())
        .collect()
}

/// Validates that a wizard output path complies with `SafeDirectFileTarget` rules before
/// running `build_wizard_profile` or live unit probing (R8-A: rejects `..` traversal components
/// and missing/invalid file names).
pub fn validate_wizard_output_path(target_path: &Path) -> Result<()> {
    if target_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!(
            "Refusing wizard output path '{}' containing '..'",
            target_path.display()
        );
    }
    let valid_name = target_path
        .file_name()
        .is_some_and(|n| !n.is_empty() && n != "." && n != "..");
    if !valid_name {
        bail!(
            "Wizard output path '{}' has no valid file name",
            target_path.display()
        );
    }
    Ok(())
}

/// Validates that a wizard `--sign` output path is an unambiguous `<profile_name>.toml` file,
/// contains no `..` traversal components, and is never an `overrides.d` / `*.d/` drop-in path
/// (SEC-10 / D2 / R8-A).
pub fn validate_wizard_sign_output_path(profile_name: &str, target_path: &Path) -> Result<()> {
    crate::profile::ProfileLoader::validate_profile_name(profile_name)?;
    validate_wizard_output_path(target_path)?;
    if target_path.components().any(|c| {
        matches!(c, std::path::Component::Normal(s) if s == "overrides.d" || s.to_str().is_some_and(|n| n.ends_with(".d")))
    }) {
        bail!(
            "Refusing to sign wizard profile '{}' at override-shaped path '{}'",
            profile_name,
            target_path.display()
        );
    }
    let expected_name = format!("{}.toml", profile_name);
    let actual_name = target_path.file_name().and_then(|s| s.to_str());
    if actual_name != Some(expected_name.as_str()) {
        bail!(
            "Refusing to sign wizard profile '{}' at '{}' (output filename must be '{}')",
            profile_name,
            target_path.display(),
            expected_name
        );
    }
    Ok(())
}

/// Compatibility wizard signing helper that reads `target_path` from disk via pinned parent FD
/// and writes a sidecar `.sig` without creating parent directories (`create_parents = false`).
///
/// Production CLI/D-Bus callers must use `sign_wizard_profile_verified_in_target` (or
/// `sign_wizard_profile_verified` strictly for local sidecars) so post-write on-disk bytes are
/// verified byte-for-byte against the validated profile buffer before signing (R2).
pub async fn sign_wizard_profile(
    paths: &SystemPaths,
    profile_name: &str,
    target_path: &Path,
    priv_key_path: &Path,
    target_sig: &Path,
) -> Result<PathBuf> {
    validate_wizard_sign_output_path(profile_name, target_path)?;
    let ctx = crate::signing::SignatureContext::profile(profile_name)?;
    let signature = crate::signing::sign_file_with_context(
        target_path,
        &ctx,
        priv_key_path,
        target_sig,
        paths.dry_run_root_opt(),
        false,
    )?;
    relabel_if_selinux(paths, &signature).await;
    Ok(signature)
}

/// Verifies via `safe_target` that the descriptor-pinned file on disk still matches the exact
/// validated `expected_toml` bytes (defending against post-write / `restorecon().await`
/// substitution races, V2-2 / R2), then signs `expected_toml`.
///
/// Legacy central-signature caveat (F-02): when `target_sig` is NOT the local sidecar next to
/// `target_path` (e.g. an explicit central `signatures_dir` target), this helper delegates to
/// legacy `sign_loaded_file_with_key`, which passes `configured_central_sig_dir = None` and does
/// NOT enforce the mandatory validated `OpenedSignatureDir` FD gate. For production and central
/// targets, prefer `sign_wizard_profile_verified_in_target` with a pre-pinned `sig_target`.
#[allow(clippy::too_many_arguments)]
pub async fn sign_wizard_profile_verified(
    paths: &SystemPaths,
    profile_name: &str,
    target_path: &Path,
    expected_toml: &[u8],
    safe_target: &crate::backends::SafeDirectFileTarget,
    priv_key_path: &Path,
    target_sig: &Path,
    create_parents: bool,
) -> Result<PathBuf> {
    validate_wizard_sign_output_path(profile_name, target_path)?;
    let on_disk = safe_target.read_existing().with_context(|| {
        format!(
            "Failed verifying written profile '{}' before signing",
            target_path.display()
        )
    })?;
    let Some(snapshot) = on_disk else {
        bail!(
            "Refusing to sign wizard profile '{}': written file '{}' disappeared before signing",
            profile_name,
            target_path.display()
        );
    };
    if snapshot.content != expected_toml {
        bail!(
            "Refusing to sign wizard profile '{}': on-disk content at '{}' does not match the validated profile bytes",
            profile_name,
            target_path.display()
        );
    }
    let ctx = crate::signing::SignatureContext::profile(profile_name)?;
    let loaded = crate::signing::LoadedSignedFile::new(
        target_path.to_path_buf(),
        expected_toml.to_vec(),
        ctx,
    );
    // F-01: when writing a sidecar next to `target_path` (including relative or `./` path aliases),
    // derive a sibling target directly from `safe_target`'s pinned parent FD so profile and
    // signature land in the exact same parent directory generation.
    let signature = if crate::signing::same_normalized_path(
        target_sig,
        &crate::signing::sig_path_for(target_path),
    ) {
        let sig_target = safe_target.sibling_target(target_sig.to_path_buf())?;
        crate::signing::sign_loaded_file_into_target(
            &loaded,
            priv_key_path,
            &sig_target,
            target_sig,
        )?
    } else {
        crate::signing::sign_loaded_file_with_key(
            &loaded,
            priv_key_path,
            target_sig,
            paths.dry_run_root_opt(),
            create_parents,
        )?
    };
    relabel_if_selinux(paths, &signature).await;
    Ok(signature)
}

/// Like `sign_wizard_profile_verified`, writing the signature directly through a pre-pinned
/// `sig_target` with a pre-captured `previous_sig` snapshot and verifying the written profile's
/// leaf `(dev, ino)` identity before signing so profile + signature share one continuous leaf
/// generation and clean rollback transaction (F-01, F-03).
#[allow(clippy::too_many_arguments)]
pub async fn sign_wizard_profile_verified_in_target(
    paths: &SystemPaths,
    profile_name: &str,
    target_path: &Path,
    expected_toml: &[u8],
    expected_written_leaf: (u64, u64),
    safe_target: &crate::backends::SafeDirectFileTarget,
    priv_key_path: &Path,
    sig_target: &crate::backends::SafeDirectFileTarget,
    target_sig: &Path,
    previous_sig: Option<&crate::backends::PreviousFileSnapshot>,
) -> Result<(PathBuf, (u64, u64))> {
    validate_wizard_sign_output_path(profile_name, target_path)?;
    let on_disk = safe_target.read_existing().with_context(|| {
        format!(
            "Failed verifying written profile '{}' before signing",
            target_path.display()
        )
    })?;
    let Some(snapshot) = on_disk else {
        bail!(
            "Refusing to sign wizard profile '{}': written file '{}' disappeared before signing",
            profile_name,
            target_path.display()
        );
    };
    if (snapshot.dev, snapshot.ino) != expected_written_leaf {
        bail!(
            "Refusing to sign wizard profile '{}': on-disk leaf identity (dev/ino) at '{}' changed before signing",
            profile_name,
            target_path.display()
        );
    }
    if snapshot.content != expected_toml {
        bail!(
            "Refusing to sign wizard profile '{}': on-disk content at '{}' does not match the validated profile bytes",
            profile_name,
            target_path.display()
        );
    }
    let ctx = crate::signing::SignatureContext::profile(profile_name)?;
    let loaded = crate::signing::LoadedSignedFile::new(
        target_path.to_path_buf(),
        expected_toml.to_vec(),
        ctx,
    );
    let (signature, written_sig_id) = crate::signing::sign_loaded_file_into_target_with_previous(
        &loaded,
        priv_key_path,
        sig_target,
        target_sig,
        previous_sig,
    )?;
    relabel_if_selinux(paths, &signature).await;
    Ok((signature, written_sig_id))
}

pub async fn build_wizard_profile(
    cfg: &AppConfig,
    paths: &SystemPaths,
    spec: &WizardSpec,
) -> Result<WizardBuildReport> {
    crate::profile::ProfileLoader::validate_profile_name(&spec.name)?;
    let (base_suggestion, mut profile, detected_services, parent_prof) =
        suggest_profile_with_parent(cfg, paths, &spec.name, spec.role, &spec.inherits).await?;

    let mut warnings = base_suggestion.warnings;
    let mut notes = base_suggestion.notes;

    if let Some(desc) = &spec.description {
        let trimmed = desc.trim();
        if !trimmed.is_empty() {
            profile.meta.description = Some(trimmed.to_string());
        }
    }

    let explicit_open_services = spec.open_services.is_some();
    if let Some(zone) = &spec.firewall_zone {
        let z = zone.trim();
        if !z.is_empty() {
            profile.network.firewall.default_zone = Some(z.to_string());
            if !explicit_open_services {
                // Recompute auto-derived open_services for the explicitly chosen zone so
                // services from the parent's previous zone never leak across a zone switch.
                let same_as_parent =
                    parent_prof.network.firewall.default_zone.as_deref() == Some(z);
                profile.network.firewall.open_services = Some(if same_as_parent {
                    union_ordered_strings(
                        &parent_prof.network.firewall.open_services,
                        &detected_services,
                    )
                } else {
                    detected_services.clone()
                });
            }
        }
    }

    if let Some(svcs) = &spec.open_services {
        let mut deduped: Vec<String> = Vec::new();
        for s in svcs {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !deduped.contains(&trimmed.to_string()) {
                deduped.push(trimmed.to_string());
            }
        }
        profile.network.firewall.open_services = Some(deduped);
    }

    if let Some(dnssec) = &spec.dnssec {
        let v = dnssec.trim();
        if !v.is_empty() {
            profile.network.resolved.dnssec = Some(v.to_string());
        }
    }
    if let Some(dot) = &spec.dns_over_tls {
        let v = dot.trim();
        if !v.is_empty() {
            profile.network.resolved.dns_over_tls = Some(v.to_string());
        }
    }
    if let Some(mdns) = &spec.multicast_dns {
        let v = mdns.trim();
        if !v.is_empty() {
            profile.network.resolved.multicast_dns = Some(v.to_string());
        }
    }

    if let Some(allow_containers) = spec.containers_or_flatpak {
        if allow_containers {
            profile.kernel.sysctl.insert(
                "user.max_user_namespaces".to_string(),
                SysctlRule::Min { min: 15000 },
            );
            profile.kernel.sysctl.insert(
                "net.ipv4.conf.all.rp_filter".to_string(),
                SysctlRule::ExactInt(2),
            );
            profile.kernel.sysctl.insert(
                "net.ipv4.conf.default.rp_filter".to_string(),
                SysctlRule::ExactInt(2),
            );
            profile.rationale.insert(
                "user.max_user_namespaces".to_string(),
                "Enabled by wizard for rootless containers (Podman/Docker), Flatpak, or Steam sandboxes"
                    .to_string(),
            );
            profile.rationale.insert(
                "net.ipv4.conf.all.rp_filter".to_string(),
                "Loose rp_filter (2) avoids packet drops on container bridge and VPN interfaces"
                    .to_string(),
            );
            notes.push("Configured user namespaces (>= 15000) and loose rp_filter (2) for containers/Flatpak.".to_string());
        } else if spec.role == AdvisorRole::Server {
            profile.kernel.sysctl.insert(
                "user.max_user_namespaces".to_string(),
                SysctlRule::Max { max: 64 },
            );
            profile.rationale.insert(
                "user.max_user_namespaces".to_string(),
                "Caps user namespaces at 64 so systemd PrivateUsers=yes system daemons keep working"
                    .to_string(),
            );
        }
    }

    for (k, v) in &spec.sysctl_overrides {
        if let Some(parent_rule) = parent_prof.kernel.sysctl.get(k) {
            if matches!(
                parent_rule,
                SysctlRule::OneOf { .. } | SysctlRule::Min { .. } | SysctlRule::Max { .. }
            ) {
                if !parent_rule.is_compliant_for_key(k, &v.to_string()) {
                    bail!(
                        "Sysctl override '{}'={} is outside inherited rule '{}' from profile '{}'; choose a compliant value or edit the parent profile explicitly",
                        k,
                        v,
                        parent_rule.display_expected(),
                        spec.inherits
                    );
                }
                warnings.push(format!(
                    "Sysctl override '{}'={} narrows inherited rule '{}' from profile '{}' to ExactInt; review that this restriction is intentional",
                    k,
                    v,
                    parent_rule.display_expected(),
                    spec.inherits
                ));
            }
        }
        profile
            .kernel
            .sysctl
            .insert(k.clone(), SysctlRule::ExactInt(*v));
    }

    let explicit_check_secure_boot = spec.check_secure_boot;
    if let Some(sb) = explicit_check_secure_boot {
        profile.meta.check_secure_boot = Some(sb);
    }

    // Record notes for explicit sysctl overrides that match the inherited parent rule before dedup.
    let filtered_overrides: Vec<String> = spec
        .sysctl_overrides
        .keys()
        .filter(|key| {
            parent_prof.kernel.sysctl.contains_key(*key)
                && parent_prof.kernel.sysctl.get(*key) == profile.kernel.sysctl.get(*key)
        })
        .cloned()
        .collect();
    for key in filtered_overrides {
        let value = spec.sysctl_overrides[&key];
        notes.push(format!(
            "Sysctl override '{key}'={value} was filtered out because it exactly matches the inherited rule from profile '{}'; no duplicate child override was written",
            spec.inherits
        ));
    }

    let mut unit_reports = Vec::new();

    for raw_unit in &spec.harden_units {
        let trimmed = raw_unit.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = if trimmed.contains('.') || trimmed.starts_with('@') {
            trimmed.to_string()
        } else {
            format!("{}.service", trimmed)
        };
        let unit = normalized.as_str();

        let mut unit_probe = spec.probe_units;
        if unit_probe && !paths.dry_run_mode && !paths.ops.is_unit_active(unit).await {
            warnings.push(format!(
                "Skipping live --probe on '{}' because unit is inactive; using static systemd-analyze recommendations.",
                unit
            ));
            unit_probe = false;
        }
        let probe_opts = UnitProbeOptions {
            run_probe: unit_probe,
            settle_millis: 1000,
            test_cmd: spec.test_cmd.clone(),
        };
        let u_rep = analyze_unit(paths, unit, spec.unit_strictness, &probe_opts).await?;
        warnings.extend(u_rep.warnings.clone());
        if u_rep.recommend_leave_untouched {
            notes.push(format!(
                "Left '{}' untouched (already strongly sandboxed, exposure {:.1}/10.0).",
                unit, u_rep.overall_exposure
            ));
            unit_reports.push(u_rep);
            continue;
        }

        let mut accepted_directives = BTreeMap::new();
        for s in &u_rep.suggestions {
            if !matches!(s.probe_status, Some(ProbeOutcome::FailedReverted)) {
                accepted_directives.insert(s.directive.clone(), s.suggested_value.clone());
            }
        }
        if !accepted_directives.is_empty() {
            let targets = profile
                .services
                .hardening
                .targets
                .get_or_insert_with(Vec::new);
            if !targets.contains(&unit.to_string()) {
                targets.push(unit.to_string());
            }
            profile
                .services
                .overrides
                .insert(unit.to_string(), accepted_directives);
            notes.push(format!(
                "Added sandbox overrides for '{}' ({} directive(s), probe={}).",
                unit,
                profile
                    .services
                    .overrides
                    .get(unit)
                    .map(|m| m.len())
                    .unwrap_or(0),
                u_rep.probe_executed
            ));
        }
        unit_reports.push(u_rep);
    }

    profile.deduplicate_against(&parent_prof, explicit_open_services);
    if let Some(sb) = explicit_check_secure_boot {
        if sb != parent_prof.meta.check_secure_boot {
            profile.meta.check_secure_boot = Some(sb);
        }
    }
    let rendered_profile_toml = profile.to_toml_pretty()?;
    build_loader(cfg)
        .validate_candidate_profile(&spec.name, &rendered_profile_toml)
        .with_context(|| {
            format!(
                "Wizard candidate profile '{}' failed validation against parent '{}'",
                spec.name, spec.inherits
            )
        })?;

    Ok(WizardBuildReport {
        name: spec.name.clone(),
        role: spec.role,
        inherits: spec.inherits.clone(),
        warnings,
        notes,
        unit_reports,
        rendered_profile_toml,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::{
        BootFirmwareCapabilities, SelinuxCapability, ServiceCapability, SysctlCapabilities,
    };

    #[test]
    fn inherited_host_divergence_warnings_cover_all_requirements_deterministically() {
        let mut parent = Profile::default();
        parent.meta.name = "strict-parent".to_string();
        parent.meta.check_selinux_enforcing = true;
        parent.meta.check_secure_boot = true;
        parent.network.firewall.required = true;
        parent.network.resolved.required = true;
        parent.checks.verify_dns_host = Some("fedoraproject.org".to_string());

        let unavailable = |unit: &str| ServiceCapability {
            service_unit: unit.to_string(),
            available: false,
            active_state: "inactive".to_string(),
            default_zone: None,
            detail: "inactive".to_string(),
        };
        let caps = SystemCapabilities {
            kernel_release: "test".to_string(),
            dry_run_mode: false,
            boot: BootFirmwareCapabilities {
                uefi: true,
                secure_boot: Some(false),
                tpm_present: false,
                tpm_version: None,
                lockdown_mode: None,
                iommu_enabled: None,
                iommu_passthrough: false,
                cmdline: None,
                cmdline_warnings: Vec::new(),
                cpu_vulnerabilities_total: 0,
                vulnerable_cpu_mitigations: Vec::new(),
            },
            selinux: SelinuxCapability {
                status: "permissive".to_string(),
                restorecon_available: false,
            },
            polkit: unavailable("polkit.service"),
            firewalld: unavailable("firewalld.service"),
            resolved: unavailable("systemd-resolved.service"),
            sysctl: SysctlCapabilities {
                proc_sys_writable: false,
                supported_keys: Vec::new(),
                unsupported_keys: Vec::new(),
                locked_keys: Vec::new(),
            },
            warnings: Vec::new(),
        };

        let mut warnings = Vec::new();
        append_inherited_host_divergence_warnings(
            "strict-parent",
            &parent,
            &caps,
            false,
            &mut warnings,
        );
        assert_eq!(warnings.len(), 5, "warnings: {:?}", warnings);
        assert!(warnings
            .iter()
            .any(|w| w.contains("firewall.required = true")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("resolved.required = true")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("check_selinux_enforcing = true")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("check_secure_boot = true")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("checks.verify_dns_host")));
    }
}
