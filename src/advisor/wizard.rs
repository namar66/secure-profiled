use super::ProbeOutcome;
use super::{analyze_unit, AdvisorRole, AdvisorStrictness, UnitAdviceReport, UnitProbeOptions};
use crate::backends::{relabel_if_selinux, SystemPaths};
use crate::capabilities::SystemCapabilities;
use crate::posture::evaluate_posture_report;
use crate::profile::{
    FirewallConfig, HealthChecksConfig, KernelConfig, MetaConfig, NetworkConfig, Profile,
    ResolvedConfig, ServiceHardeningConfig, ServicesConfig, SysctlRule,
};
use crate::validation::validate_profile;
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

pub async fn suggest_profile(
    cfg: &AppConfig,
    paths: &SystemPaths,
    profile_name: &str,
    role: AdvisorRole,
    inherits: &str,
) -> Result<ProfileSuggestionReport> {
    suggest_profile_with_parent(cfg, paths, profile_name, role, inherits)
        .await
        .map(|(report, _)| report)
}

async fn suggest_profile_with_parent(
    cfg: &AppConfig,
    paths: &SystemPaths,
    profile_name: &str,
    role: AdvisorRole,
    inherits: &str,
) -> Result<(ProfileSuggestionReport, Option<Profile>)> {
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

    let parent_prof = Some(
        build_loader(cfg)
            .load_resolved(inherits)
            .map(|(p, _, _)| p)
            .with_context(|| format!("Failed to load parent profile '{}' for wizard", inherits))?,
    );

    if let Some(ref parent) = parent_prof {
        sysctl.retain(|k, rule| parent.kernel.sysctl.get(k) != Some(rule));
        rationale.retain(|k, _| sysctl.contains_key(k));
    }

    let mut open_services: Vec<String> = detected_services.into_iter().collect();
    if let Some(ref parent) = parent_prof {
        if parent.network.firewall.default_zone.as_deref() == Some(default_zone.as_str()) {
            open_services.retain(|s| !parent.network.firewall.open_services.contains(s));
        }
    }

    let fw_zone_opt = if open_services.is_empty()
        && parent_prof
            .as_ref()
            .and_then(|p| p.network.firewall.default_zone.as_deref())
            == Some(default_zone.as_str())
    {
        None
    } else {
        Some(default_zone)
    };

    let (res_dnssec, res_dot, res_llmnr, res_mdns) = if let Some(ref parent) = parent_prof {
        (
            if parent.network.resolved.dnssec == dnssec {
                None
            } else {
                dnssec
            },
            if parent.network.resolved.dns_over_tls == dns_over_tls {
                None
            } else {
                dns_over_tls
            },
            if parent.network.resolved.llmnr.as_deref() == Some("no") {
                None
            } else {
                Some("no".to_string())
            },
            if parent.network.resolved.multicast_dns == multicast_dns {
                None
            } else {
                multicast_dns
            },
        )
    } else {
        (dnssec, dns_over_tls, Some("no".to_string()), multicast_dns)
    };

    let profile = Profile {
        meta: MetaConfig {
            name: profile_name.to_string(),
            description: format!("Generated {:?} profile tailored to host capabilities", role),
            inherits: Some(inherits.to_string()),
            rollback_timeout: if role == AdvisorRole::Server { 60 } else { 30 },
            check_selinux_enforcing: caps.selinux.status == "enforcing",
            check_secure_boot: role == AdvisorRole::Server && caps.boot.secure_boot == Some(true),
        },
        network: NetworkConfig {
            firewall: FirewallConfig {
                required: caps.firewalld.available,
                default_zone: fw_zone_opt,
                open_services,
                preserve_ssh: true,
                preserve_cockpit: true,
            },
            resolved: ResolvedConfig {
                required: caps.resolved.available,
                dnssec: res_dnssec,
                dns_over_tls: res_dot,
                llmnr: res_llmnr,
                multicast_dns: res_mdns,
                ..ResolvedConfig::default()
            },
        },
        kernel: KernelConfig { sysctl },
        services: ServicesConfig {
            hardening: ServiceHardeningConfig::default(),
            overrides: BTreeMap::new(),
        },
        checks: HealthChecksConfig {
            verify_default_route: true,
            verify_dns_host: if dns_works {
                Some("fedoraproject.org".to_string())
            } else {
                None
            },
        },
        rationale,
    };

    validate_profile(&profile)?;
    let rendered_profile_toml = toml::to_string_pretty(&profile)?;

    Ok((
        ProfileSuggestionReport {
            name: profile_name.to_string(),
            role,
            inherits: inherits.to_string(),
            warnings,
            notes,
            rendered_profile_toml,
        },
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

pub async fn sign_wizard_profile(
    paths: &SystemPaths,
    target_path: &Path,
    priv_key_path: &Path,
    target_sig: &Path,
) -> Result<PathBuf> {
    let signature = crate::signing::sign_profile_to_sig_path_with_root(
        target_path,
        priv_key_path,
        target_sig,
        paths.dry_run_root_opt(),
    )?;
    relabel_if_selinux(paths, &signature).await;
    Ok(signature)
}

pub async fn build_wizard_profile(
    cfg: &AppConfig,
    paths: &SystemPaths,
    spec: &WizardSpec,
) -> Result<WizardBuildReport> {
    crate::profile::ProfileLoader::validate_profile_name(&spec.name)?;
    let (base_suggestion, parent_prof) =
        suggest_profile_with_parent(cfg, paths, &spec.name, spec.role, &spec.inherits).await?;
    let mut profile: Profile = toml::from_str(&base_suggestion.rendered_profile_toml)?;

    let mut warnings = base_suggestion.warnings;
    let mut notes = base_suggestion.notes;

    if let Some(desc) = &spec.description {
        let trimmed = desc.trim();
        if !trimmed.is_empty() {
            profile.meta.description = trimmed.to_string();
        }
    }

    if let Some(zone) = &spec.firewall_zone {
        let z = zone.trim();
        if !z.is_empty() {
            if parent_prof
                .as_ref()
                .and_then(|p| p.network.firewall.default_zone.as_deref())
                == Some(z)
            {
                profile.network.firewall.default_zone = None;
            } else {
                profile.network.firewall.default_zone = Some(z.to_string());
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
        profile.network.firewall.open_services = deduped;
    }

    if !profile.network.firewall.open_services.is_empty()
        && profile.network.firewall.default_zone.is_none()
    {
        profile.network.firewall.default_zone = spec
            .firewall_zone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                parent_prof
                    .as_ref()
                    .and_then(|p| p.network.firewall.default_zone.clone())
            });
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
        if let Some(parent_rule) = parent_prof
            .as_ref()
            .and_then(|parent| parent.kernel.sysctl.get(k))
        {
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

    if let Some(sb) = spec.check_secure_boot {
        profile.meta.check_secure_boot = sb;
    }

    // Deduplicate sysctl and resolved fields against inherited parent profile
    if let Some(ref parent) = parent_prof {
        let filtered_overrides: Vec<String> = spec
            .sysctl_overrides
            .keys()
            .filter(|key| {
                parent.kernel.sysctl.contains_key(*key)
                    && parent.kernel.sysctl.get(*key) == profile.kernel.sysctl.get(*key)
            })
            .cloned()
            .collect();
        profile
            .kernel
            .sysctl
            .retain(|k, rule| parent.kernel.sysctl.get(k) != Some(rule));
        for key in filtered_overrides {
            let value = spec.sysctl_overrides[&key];
            notes.push(format!(
                "Sysctl override '{key}'={value} was filtered out because it exactly matches the inherited rule from profile '{}'; no duplicate child override was written",
                spec.inherits
            ));
        }
        profile
            .rationale
            .retain(|k, _| !k.contains('.') || profile.kernel.sysctl.contains_key(k));
        if profile.network.resolved.dnssec == parent.network.resolved.dnssec {
            profile.network.resolved.dnssec = None;
        }
        if profile.network.resolved.dns_over_tls == parent.network.resolved.dns_over_tls {
            profile.network.resolved.dns_over_tls = None;
        }
        if profile.network.resolved.llmnr == parent.network.resolved.llmnr {
            profile.network.resolved.llmnr = None;
        }
        if profile.network.resolved.multicast_dns == parent.network.resolved.multicast_dns {
            profile.network.resolved.multicast_dns = None;
        }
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
            if !profile
                .services
                .hardening
                .targets
                .contains(&unit.to_string())
            {
                profile.services.hardening.targets.push(unit.to_string());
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

    validate_profile(&profile)?;
    let rendered_profile_toml = toml::to_string_pretty(&profile)?;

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
