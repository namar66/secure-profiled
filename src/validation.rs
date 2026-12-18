use crate::profile::{Profile, ProfileLoader, SysctlRule};
use anyhow::{bail, Result};

const ALLOWED_SYSCTL_PREFIXES: &[&str] = &[
    "kernel.yama.",
    "net.ipv4.",
    "net.ipv6.",
    "net.core.",
    "fs.protected_",
];

pub const ALLOWED_SYSCTL_EXACT: &[&str] = &[
    "kernel.kptr_restrict",
    "kernel.dmesg_restrict",
    "kernel.randomize_va_space",
    "kernel.unprivileged_bpf_disabled",
    "kernel.kexec_load_disabled",
    "kernel.sysrq",
    "kernel.modules_disabled",
    "kernel.perf_event_paranoid",
    "fs.suid_dumpable",
    "vm.max_map_count",
    "vm.mmap_min_addr",
    "user.max_user_namespaces",
];

pub fn is_irreversible_sysctl(key: &str, previous_val: &str, target_val: &str) -> bool {
    match key {
        "kernel.kexec_load_disabled" => previous_val == "0" && target_val == "1",
        "kernel.unprivileged_bpf_disabled" => target_val == "1" && previous_val != "1",
        "kernel.modules_disabled" => previous_val == "0" && target_val == "1",
        "kernel.yama.ptrace_scope" => target_val == "3" && previous_val != "3",
        _ => false,
    }
}

const ALLOWED_UNIT_DIRECTIVES: &[&str] = &[
    "ProtectSystem",
    "ProtectHome",
    "PrivateTmp",
    "PrivateDevices",
    "PrivateUsers",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectKernelLogs",
    "ProtectControlGroups",
    "ProtectClock",
    "ProtectHostname",
    "NoNewPrivileges",
    "LockPersonality",
    "RestrictSUIDSGID",
    "RestrictRealtime",
    "RestrictNamespaces",
    "RestrictAddressFamilies",
    "MemoryDenyWriteExecute",
    "CapabilityBoundingSet",
    "AmbientCapabilities",
    "SystemCallArchitectures",
    "SystemCallFilter",
    "SystemCallErrorNumber",
    "ReadWritePaths",
    "ReadOnlyPaths",
    "InaccessiblePaths",
    "UMask",
];

const PATH_DIRECTIVES: &[&str] = &["ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths"];

pub fn is_additive_list_directive(directive: &str) -> bool {
    matches!(
        directive,
        "SystemCallFilter"
            | "RestrictAddressFamilies"
            | "CapabilityBoundingSet"
            | "AmbientCapabilities"
            | "RestrictNamespaces"
    )
}

pub fn validate_profile(profile: &Profile) -> Result<()> {
    ProfileLoader::validate_profile_name(&profile.meta.name)?;

    if profile.meta.rollback_timeout < 5 || profile.meta.rollback_timeout > 3600 {
        bail!(
            "rollback_timeout ({}) must be between 5 and 3600 seconds",
            profile.meta.rollback_timeout
        );
    }

    validate_firewall_config(profile)?;
    validate_resolved_config(profile)?;
    validate_health_checks(profile)?;
    validate_critical_units_guard(profile)?;
    validate_sshd_lockout_guard(profile)?;

    for (key, rule) in &profile.kernel.sysctl {
        validate_sysctl_key(key)?;
        validate_sysctl_rule(key, rule)?;
    }

    for target in profile
        .services
        .hardening
        .targets
        .iter()
        .chain(profile.services.hardening.optional_targets.iter())
    {
        validate_unit_name(target)?;
    }

    for (directive, val) in &profile.services.hardening.directives {
        validate_unit_directive(directive)?;
        validate_toml_directive_value(directive, val)?;
    }

    for (unit, directives) in &profile.services.overrides {
        validate_unit_name(unit)?;
        for (directive, val) in directives {
            validate_unit_directive(directive)?;
            validate_toml_directive_value(directive, val)?;
        }
    }

    Ok(())
}

/// Whether a unit directive value switches the feature on (`yes`, `true`, `read-only`, ...).
fn directive_enabled(value: &toml::Value) -> bool {
    match value {
        toml::Value::Boolean(b) => *b,
        toml::Value::Integer(i) => *i != 0,
        toml::Value::String(s) => !matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "" | "no" | "false" | "0" | "off"
        ),
        _ => true,
    }
}

/// Critical recovery shells and core system infrastructure units that must never be
/// sandboxed or restarted via profile hardening (doing so can brick emergency/rescue
/// access or break system D-Bus, Polkit, journald, or logind).
pub fn is_ssh_unit_name(unit: &str) -> bool {
    matches!(
        unit,
        "sshd.service" | "ssh.service" | "sshd@.service" | "ssh@.service"
    ) || (unit.ends_with(".service") && (unit.starts_with("sshd@") || unit.starts_with("ssh@")))
}

pub fn is_protected_system_unit(unit: &str) -> bool {
    matches!(
        unit,
        "emergency.service"
            | "emergency.target"
            | "emergency@.service"
            | "rescue.service"
            | "rescue.target"
            | "rescue@.service"
            | "dbus.service"
            | "dbus-broker.service"
            | "dbus-daemon.service"
            | "polkit.service"
            | "firewalld.service"
            | "systemd-resolved.service"
            | "NetworkManager.service"
            | "systemd-journald.service"
            | "systemd-logind.service"
            | "secure-profiled.service"
            | "secure-profile-audit.service"
    )
}

fn validate_critical_units_guard(profile: &Profile) -> Result<()> {
    for unit in profile
        .services
        .hardening
        .targets
        .iter()
        .chain(profile.services.overrides.keys())
    {
        if is_protected_system_unit(unit) {
            bail!(
                "Refusing to apply service hardening to critical system/recovery unit '{}'",
                unit
            );
        }
    }
    Ok(())
}

/// Sessions spawned by `sshd` inherit the service's mount namespace and `no_new_privs` flag, so
/// these two directives lock administrators out of *new* logins while existing sessions (and the
/// listening socket, and therefore any confirm/health check) keep working:
///
/// * `NoNewPrivileges` makes `sudo`, `su` and `passwd` fail inside every SSH session.
/// * `ProtectHome` hides `/home` from sshd, so `~/.ssh/authorized_keys` and home directories vanish.
fn validate_sshd_lockout_guard(profile: &Profile) -> Result<()> {
    const SSH_ALIAS_UNITS: [&str; 2] = ["sshd.service", "ssh.service"];
    let mut ssh_units: Vec<&str> = Vec::new();
    for target in profile
        .services
        .hardening
        .targets
        .iter()
        .chain(profile.services.hardening.optional_targets.iter())
    {
        match target.as_str() {
            "@ssh-server" => {
                for u in SSH_ALIAS_UNITS {
                    if !ssh_units.contains(&u) {
                        ssh_units.push(u);
                    }
                }
            }
            t if is_ssh_unit_name(t) && !ssh_units.contains(&t) => {
                ssh_units.push(t);
            }
            _ => {}
        }
    }
    for unit in profile.services.overrides.keys() {
        if is_ssh_unit_name(unit) && !ssh_units.contains(&unit.as_str()) {
            ssh_units.push(unit.as_str());
        }
    }
    for unit in ssh_units {
        let mut effective = profile.services.hardening.directives.clone();
        if let Some(overrides) = profile.services.overrides.get(unit) {
            effective.extend(overrides.clone());
        }
        for (directive, why) in [
            (
                "NoNewPrivileges",
                "every SSH session would inherit no_new_privs, so sudo/su/passwd stop working for new logins",
            ),
            (
                "ProtectHome",
                "sshd could no longer read ~/.ssh/authorized_keys and sessions would lose /home",
            ),
        ] {
            if effective.get(directive).is_some_and(directive_enabled) {
                bail!(
                    "Refusing to apply {} to {}: {}. Set it to false/\"no\" for this unit in \
                     [services.overrides.\"{}\"] or drop the SSH server from the hardening targets",
                    directive,
                    unit,
                    why,
                    unit
                );
            }
        }
    }
    Ok(())
}

fn validate_health_checks(profile: &Profile) -> Result<()> {
    if let Some(host) = &profile.checks.verify_dns_host {
        let trimmed = host.trim();
        if trimmed.is_empty()
            || trimmed.len() > 253
            || trimmed != host
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        {
            bail!("Invalid checks.verify_dns_host '{}'", host);
        }
    }
    Ok(())
}

fn validate_firewall_config(profile: &Profile) -> Result<()> {
    if let Some(zone) = &profile.network.firewall.default_zone {
        validate_token(zone, "firewall default_zone")?;
    }
    for svc in &profile.network.firewall.open_services {
        validate_token(svc, "firewall service")?;
    }
    if !profile.network.firewall.open_services.is_empty()
        && profile.network.firewall.default_zone.is_none()
    {
        bail!("network.firewall.open_services requires network.firewall.default_zone to be set");
    }
    Ok(())
}

fn validate_resolved_config(profile: &Profile) -> Result<()> {
    if let Some(v) = &profile.network.resolved.dnssec {
        if !matches!(v.as_str(), "yes" | "no" | "allow-downgrade") {
            bail!("Invalid DNSSEC value '{}'", v);
        }
    }
    if let Some(v) = &profile.network.resolved.dns_over_tls {
        if !matches!(v.as_str(), "yes" | "no" | "opportunistic") {
            bail!("Invalid DNSOverTLS value '{}'", v);
        }
    }
    if let Some(v) = &profile.network.resolved.llmnr {
        if !matches!(v.as_str(), "yes" | "no" | "resolve") {
            bail!("Invalid LLMNR value '{}'", v);
        }
    }
    if let Some(v) = &profile.network.resolved.multicast_dns {
        if !matches!(v.as_str(), "yes" | "no" | "resolve") {
            bail!("Invalid MulticastDNS value '{}'", v);
        }
    }
    Ok(())
}

pub fn validate_token(val: &str, label: &str) -> Result<()> {
    if val.is_empty()
        || val.len() > 64
        || val.starts_with('-')
        || !val
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("Invalid {} '{}'", label, val);
    }
    Ok(())
}

pub fn validate_sysctl_key(key: &str) -> Result<()> {
    if key.is_empty() || key.starts_with('/') || key.contains("..") || key.contains('\0') {
        bail!("Unsafe sysctl key '{}'", key);
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        bail!("Invalid characters in sysctl key '{}'", key);
    }
    let allowed = ALLOWED_SYSCTL_EXACT.contains(&key)
        || ALLOWED_SYSCTL_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix));
    if !allowed {
        bail!("Sysctl key '{}' is not in the security allowlist", key);
    }
    Ok(())
}

fn validate_sysctl_rule(key: &str, rule: &SysctlRule) -> Result<()> {
    if let SysctlRule::OneOf { one_of } = rule {
        if one_of.is_empty() {
            bail!("one_of for sysctl key '{}' must not be empty", key);
        }
    }
    let raw = rule.target_string();
    if raw.is_empty() || raw.contains('\n') || raw.contains('\r') || raw.contains('\0') {
        bail!("Invalid value for sysctl key '{}'", key);
    }
    Ok(())
}

pub fn validate_unit_name(unit: &str) -> Result<()> {
    if unit.starts_with('@') {
        if matches!(unit, "@ssh-server" | "@web-server" | "@time-sync") {
            return Ok(());
        }
        bail!("Unknown unit group alias '{}'", unit);
    }
    if unit.is_empty()
        || unit == "."
        || unit.starts_with('-')
        || unit.contains('/')
        || unit.contains("..")
        || !unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))
    {
        bail!("Invalid systemd unit name '{}'", unit);
    }
    Ok(())
}

pub fn validate_unit_directive(directive: &str) -> Result<()> {
    if !ALLOWED_UNIT_DIRECTIVES.contains(&directive) {
        bail!(
            "Systemd directive '{}' is not permitted by security allowlist",
            directive
        );
    }
    Ok(())
}

pub fn validate_toml_directive_value(directive: &str, val: &toml::Value) -> Result<()> {
    match val {
        toml::Value::String(s) => validate_scalar_string(directive, s),
        toml::Value::Boolean(_) | toml::Value::Integer(_) => Ok(()),
        toml::Value::Array(arr) => {
            if arr.is_empty() {
                bail!("Empty array is not valid for directive '{}'", directive);
            }
            for item in arr {
                let Some(s) = item.as_str() else {
                    bail!(
                        "Array elements for directive '{}' must be strings",
                        directive
                    );
                };
                validate_scalar_string(directive, s)?;
                if !PATH_DIRECTIVES.contains(&directive) && s.chars().any(char::is_whitespace) {
                    bail!(
                        "Array element '{}' for directive '{}' must not contain whitespace; pass separate array items instead",
                        s,
                        directive
                    );
                }
            }
            Ok(())
        }
        _ => bail!("Unsupported TOML value type for directive '{}'", directive),
    }
}

fn validate_scalar_string(directive: &str, raw_val: &str) -> Result<()> {
    if raw_val.contains('\n')
        || raw_val.contains('\r')
        || raw_val.contains('\0')
        || raw_val.ends_with('\\')
    {
        bail!(
            "Control character or trailing backslash forbidden in directive '{}'",
            directive
        );
    }
    if PATH_DIRECTIVES.contains(&directive) {
        let path_part = raw_val.trim_start_matches('-');
        if !path_part.starts_with('/') || path_part.contains("..") {
            bail!(
                "Path directive '{}' requires an absolute canonical path, got '{}'",
                directive,
                raw_val
            );
        }
    }
    Ok(())
}
