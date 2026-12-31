use crate::profile::{Profile, ProfileLoader, SysctlRule};
use anyhow::{bail, Result};
use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock, PoisonError};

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
    "kernel.io_uring_disabled",
    "kernel.io_uring_group",
    "kernel.split_lock_mitigate",
    "kernel.ftrace_enabled",
    "kernel.core_uses_pid",
    "kernel.ctrl-alt-del",
    "kernel.panic_on_oops",
    "kernel.shm_rmid_forced",
    "dev.tty.ldisc_autoload",
    "dev.tty.legacy_tiocsti",
    "fs.suid_dumpable",
    "vm.max_map_count",
    "vm.mmap_min_addr",
    "vm.mmap_rnd_bits",
    "vm.mmap_rnd_compat_bits",
    "vm.unprivileged_userfaultfd",
    "vm.memfd_noexec",
    "crypto.af_alg_restrict",
    "abi.vsyscall32",
    "net.mptcp.enabled",
    "user.max_user_namespaces",
    "user.max_cgroup_namespaces",
    "user.max_ipc_namespaces",
    "user.max_mnt_namespaces",
    "user.max_net_namespaces",
    "user.max_pid_namespaces",
    "user.max_time_namespaces",
    "user.max_uts_namespaces",
];

pub fn is_irreversible_sysctl(key: &str, previous_val: &str, target_val: &str) -> bool {
    let prev = previous_val.trim().parse::<i64>().ok();
    let target = target_val.trim().parse::<i64>().ok();
    match (key, prev, target) {
        ("kernel.kexec_load_disabled", Some(0), Some(1)) => true,
        ("kernel.unprivileged_bpf_disabled", Some(p), Some(1)) if p != 1 => true,
        ("kernel.modules_disabled", Some(0), Some(1)) => true,
        ("kernel.yama.ptrace_scope", Some(p), Some(3)) if p != 3 => true,
        // Conservative guard: raising vm.memfd_noexec can be monotonic in PID namespaces.
        ("vm.memfd_noexec", Some(p), Some(t)) if p >= 0 && t > p => true,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum SysctlValidationMode {
    Strict,
    LegacyLoad,
}

pub fn validate_profile(profile: &Profile) -> Result<()> {
    validate_profile_with_mode(profile, SysctlValidationMode::Strict)
}

pub(crate) fn validate_profile_for_load(profile: &Profile) -> Result<()> {
    validate_profile_with_mode(profile, SysctlValidationMode::LegacyLoad)
}

fn validate_profile_with_mode(profile: &Profile, mode: SysctlValidationMode) -> Result<()> {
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
        validate_sysctl_rule(&profile.meta.name, key, rule, mode)?;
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
        "sshd.service"
            | "ssh.service"
            | "sshd@.service"
            | "ssh@.service"
            | "sshd-session.service"
            | "sshd-auth.service"
            | "dropbear.service"
            | "dropbear@.service"
    ) || (unit.ends_with(".service")
        && (unit.starts_with("sshd@")
            || unit.starts_with("ssh@")
            || unit.starts_with("sshd-session@")
            || unit.starts_with("sshd-auth@")
            || unit.starts_with("dropbear@")))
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
            | "systemd-networkd.service"
            | "systemd-networkd-wait-online.service"
            | "systemd-udevd.service"
            | "systemd-udev-trigger.service"
            | "systemd-sysctl.service"
            | "systemd-sysusers.service"
            | "systemd-tmpfiles-setup.service"
            | "systemd-modules-load.service"
            | "sshd-session.service"
            | "sshd-auth.service"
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
        .chain(profile.services.hardening.optional_targets.iter())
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

fn is_valid_dns_hostname(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

fn validate_resolved_dns_list(entries: &[String], label: &str) -> Result<()> {
    if entries.len() > 16 {
        bail!(
            "Too many {} entries ({}; maximum is 16)",
            label,
            entries.len()
        );
    }
    for entry in entries {
        if entry.is_empty()
            || entry.len() > 256
            || entry
                .chars()
                .any(|c| c.is_whitespace() || c.is_ascii_control())
        {
            bail!("Invalid {} entry '{}'", label, entry);
        }
        let addr_part = match entry.split_once('#') {
            Some((addr, sni)) => {
                if !is_valid_dns_hostname(sni) {
                    bail!(
                        "Invalid SNI hostname '{}' in {} entry '{}'",
                        sni,
                        label,
                        entry
                    );
                }
                addr
            }
            None => entry.as_str(),
        };
        let ip = if let Ok(sa) = addr_part.parse::<std::net::SocketAddr>() {
            if sa.port() == 0 {
                bail!(
                    "Invalid {} entry '{}': port must be between 1 and 65535",
                    label,
                    entry
                );
            }
            sa.ip()
        } else if let Ok(ip) = addr_part.parse::<std::net::IpAddr>() {
            ip
        } else {
            bail!(
                "Invalid {} entry '{}': expected IPv4/IPv6 address with optional :port and #sni",
                label,
                entry
            );
        };
        // Reject addresses that parse as IP literals but cannot serve DNS queries.
        // Interface-scoped IPv6 links (e.g. `fe80::1%eth0`) are also rejected by `std::net::IpAddr`.
        let check_ip = match ip {
            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
            other => other,
        };
        let is_v4_broadcast = matches!(check_ip, std::net::IpAddr::V4(v4) if v4.is_broadcast());
        if check_ip.is_unspecified() || check_ip.is_multicast() || is_v4_broadcast {
            bail!(
                "Invalid {} entry '{}': unspecified, multicast and broadcast addresses are not usable DNS servers",
                label,
                entry
            );
        }
    }
    Ok(())
}

fn validate_resolved_config(profile: &Profile) -> Result<()> {
    let r = &profile.network.resolved;
    if let Some(v) = &r.dnssec {
        if !matches!(v.as_str(), "yes" | "no" | "allow-downgrade") {
            bail!("Invalid DNSSEC value '{}'", v);
        }
    }
    if let Some(v) = &r.dns_over_tls {
        if !matches!(v.as_str(), "yes" | "no" | "opportunistic") {
            bail!("Invalid DNSOverTLS value '{}'", v);
        }
    }
    if let Some(v) = &r.llmnr {
        if !matches!(v.as_str(), "yes" | "no" | "resolve") {
            bail!("Invalid LLMNR value '{}'", v);
        }
    }
    if let Some(v) = &r.multicast_dns {
        if !matches!(v.as_str(), "yes" | "no" | "resolve") {
            bail!("Invalid MulticastDNS value '{}'", v);
        }
    }
    if let Some(v) = &r.resolve_unicast_single_label {
        if !matches!(v.as_str(), "yes" | "no") {
            bail!("Invalid ResolveUnicastSingleLabel value '{}'", v);
        }
    }
    if let Some(v) = &r.cache {
        if !matches!(v.as_str(), "yes" | "no" | "no-negative") {
            bail!("Invalid Cache value '{}'", v);
        }
    }
    if let Some(v) = &r.cache_from_localhost {
        if !matches!(v.as_str(), "yes" | "no") {
            bail!("Invalid CacheFromLocalhost value '{}'", v);
        }
    }
    if let Some(v) = &r.read_etc_hosts {
        if !matches!(v.as_str(), "yes" | "no") {
            bail!("Invalid ReadEtcHosts value '{}'", v);
        }
    }
    if let Some(v) = &r.dns_stub_listener {
        if !matches!(v.as_str(), "yes" | "no" | "udp" | "tcp") {
            bail!("Invalid DNSStubListener value '{}'", v);
        }
    }
    if let Some(entries) = &r.dns {
        validate_resolved_dns_list(entries, "DNS")?;
    }
    if let Some(entries) = &r.fallback_dns {
        validate_resolved_dns_list(entries, "FallbackDNS")?;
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
    if matches!(
        key,
        "net.ipv4.tcp_fastopen_key"
            | "net.ipv6.conf.all.stable_secret"
            | "net.ipv6.conf.default.stable_secret"
            | "kernel.core_pattern"
            | "kernel.core_pipe_limit"
            | "kernel.modprobe"
            | "kernel.hotplug"
            | "kernel.poweroff_cmd"
            | "kernel.random.boot_id"
            | "kernel.random.uuid"
            | "kernel.random.entropy_avail"
    ) || key.ends_with(".stable_secret")
        || key.ends_with(".secret")
    {
        bail!(
            "Secret or unsafe execution sysctl key '{}' is not allowed in profiles",
            key
        );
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

fn rule_allows_numeric_value(rule: &SysctlRule, value: i64) -> bool {
    match rule {
        SysctlRule::ExactInt(actual) => *actual == value,
        SysctlRule::ExactBool(actual) => i64::from(*actual) == value,
        SysctlRule::ExactStr(actual) => actual
            .trim()
            .parse::<i64>()
            .map(|actual| actual == value)
            .unwrap_or(false),
        SysctlRule::Min { min } => *min <= value,
        SysctlRule::Max { max } => *max >= value,
        SysctlRule::OneOf { one_of } => one_of.contains(&value),
    }
}

fn rule_allows_nonzero_numeric(rule: &SysctlRule) -> bool {
    match rule {
        SysctlRule::ExactInt(actual) => *actual != 0,
        SysctlRule::ExactBool(actual) => *actual,
        SysctlRule::ExactStr(actual) => match actual.trim().parse::<i64>() {
            Ok(v) => v != 0,
            Err(_) => true,
        },
        // Any unbounded range [min, +inf) or (-inf, max] includes non-zero integers.
        SysctlRule::Min { .. } | SysctlRule::Max { .. } => true,
        SysctlRule::OneOf { one_of } => one_of.iter().any(|v| *v != 0),
    }
}

fn is_requires_zero_sysctl(key: &str) -> bool {
    key == "net.ipv4.ip_forward"
        || key.ends_with(".forwarding")
        || key.ends_with(".accept_redirects")
        || key.ends_with(".secure_redirects")
        || key.ends_with(".accept_source_route")
        || key.ends_with(".send_redirects")
}

pub(crate) fn finite_numeric_choices(key: &str) -> Option<&'static [i64]> {
    if is_requires_zero_sysctl(key) {
        return Some(&[0]);
    }
    if key.ends_with(".rp_filter") {
        return Some(&[1, 2]);
    }
    if key.ends_with(".log_martians") {
        return Some(&[0, 1]);
    }
    if key.ends_with(".accept_ra") {
        return Some(&[0, 1, 2]);
    }
    match key {
        "kernel.kptr_restrict" => Some(&[1, 2]),
        "kernel.dmesg_restrict" => Some(&[1]),
        "kernel.randomize_va_space" => Some(&[1, 2]),
        "kernel.yama.ptrace_scope" => Some(&[1, 2, 3]),
        "kernel.perf_event_paranoid" => Some(&[2, 3]),
        "kernel.unprivileged_bpf_disabled" => Some(&[1, 2]),
        "kernel.kexec_load_disabled" => Some(&[0, 1]),
        "kernel.modules_disabled" => Some(&[0, 1]),
        "kernel.sysrq" => Some(&[0, 176]),
        "fs.suid_dumpable" => Some(&[0]),
        "fs.protected_symlinks" => Some(&[1]),
        "fs.protected_hardlinks" => Some(&[1]),
        "fs.protected_fifos" => Some(&[1, 2]),
        "fs.protected_regular" => Some(&[1, 2]),
        "net.ipv4.tcp_syncookies" => Some(&[1]),
        "net.ipv4.tcp_rfc1337" => Some(&[1]),
        "net.ipv4.icmp_echo_ignore_broadcasts" => Some(&[1]),
        "net.ipv4.icmp_ignore_bogus_error_responses" => Some(&[0, 1]),
        "net.core.bpf_jit_harden" => Some(&[1, 2]),
        "vm.unprivileged_userfaultfd" => Some(&[0, 1]),
        "vm.memfd_noexec" => Some(&[0, 1, 2]),
        _ => None,
    }
}

const LEGACY_WARNING_CACHE_CAPACITY: usize = 128;

#[derive(Default)]
struct LegacyWarningCache {
    entries: VecDeque<String>,
}

impl LegacyWarningCache {
    fn should_log(&mut self, key: &str) -> bool {
        if self.entries.iter().any(|entry| entry.as_str() == key) {
            return false;
        }
        if self.entries.len() >= LEGACY_WARNING_CACHE_CAPACITY {
            self.entries
                .pop_front()
                .expect("legacy warning cache is not empty");
        }
        self.entries.push_back(key.to_string());
        true
    }
}

static LEGACY_WARNING_CACHE: OnceLock<Mutex<LegacyWarningCache>> = OnceLock::new();

fn should_log_legacy_warning_with(cache: &Mutex<LegacyWarningCache>, key: &str) -> bool {
    cache
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .should_log(key)
}

fn validate_sysctl_rule(
    profile_name: &str,
    key: &str,
    rule: &SysctlRule,
    mode: SysctlValidationMode,
) -> Result<()> {
    if let SysctlRule::OneOf { one_of } = rule {
        if one_of.is_empty() {
            bail!("one_of for sysctl key '{}' must not be empty", key);
        }
    }
    let raw = rule.target_string();
    if raw.is_empty() || raw.contains('\n') || raw.contains('\r') || raw.contains('\0') {
        bail!("Invalid value for sysctl key '{}'", key);
    }

    if let SysctlRule::ExactStr(s) = rule {
        if let Ok(parsed) = s.trim().parse::<i64>() {
            let canonical = parsed.to_string();
            if *s != canonical {
                bail!(
                    "Sysctl key '{}' requires canonical integer string '{}', got '{}'",
                    key,
                    canonical,
                    s
                );
            }
        }
    }

    if is_requires_zero_sysctl(key) && rule_allows_nonzero_numeric(rule) {
        bail!(
            "Sysctl key '{}' must strictly be '0' (non-zero values enable insecure behavior)",
            key
        );
    }
    if key.ends_with(".rp_filter") && rule_allows_numeric_value(rule, 0) {
        bail!(
            "Sysctl key '{}' must not disable reverse-path filtering",
            key
        );
    }
    if key == "kernel.randomize_va_space" && rule_allows_numeric_value(rule, 0) {
        bail!("Sysctl key 'kernel.randomize_va_space' must not disable ASLR (value '0')");
    }
    if key == "fs.suid_dumpable" && rule_allows_nonzero_numeric(rule) {
        bail!(
            "Sysctl key 'fs.suid_dumpable' must strictly be '0'; non-zero values (including 1=debug and 2=suidsafe) are rejected"
        );
    }
    if key == "net.ipv4.tcp_syncookies" && rule_allows_numeric_value(rule, 0) {
        bail!("Sysctl key 'net.ipv4.tcp_syncookies' must not disable SYN cookies (value '0')");
    }
    if key == "kernel.kptr_restrict" && rule_allows_numeric_value(rule, 0) {
        bail!("Sysctl key 'kernel.kptr_restrict' must not expose kernel pointers (value '0')");
    }
    if key == "kernel.dmesg_restrict" && rule_allows_numeric_value(rule, 0) {
        bail!("Sysctl key 'kernel.dmesg_restrict' must not allow unrestricted dmesg (value '0')");
    }
    let requires_nonzero = matches!(
        key,
        "kernel.yama.ptrace_scope"
            | "kernel.unprivileged_bpf_disabled"
            | "fs.protected_symlinks"
            | "fs.protected_hardlinks"
            | "fs.protected_fifos"
            | "fs.protected_regular"
            | "net.core.bpf_jit_harden"
            | "net.ipv4.tcp_rfc1337"
            | "net.ipv4.icmp_echo_ignore_broadcasts"
    );
    if requires_nonzero && rule_allows_numeric_value(rule, 0) {
        bail!("Sysctl key '{}' must not allow insecure value '0'", key);
    }
    if key == "kernel.perf_event_paranoid"
        && (rule_allows_numeric_value(rule, 0) || rule_allows_numeric_value(rule, 1))
    {
        bail!("Sysctl key 'kernel.perf_event_paranoid' must not allow values below '2'");
    }
    if let Some(allowed_vals) = finite_numeric_choices(key) {
        let disallowed = match rule {
            SysctlRule::ExactInt(v) => {
                if allowed_vals.contains(v) {
                    None
                } else {
                    Some(*v)
                }
            }
            SysctlRule::ExactBool(v) => {
                let value = i64::from(*v);
                if allowed_vals.contains(&value) {
                    None
                } else {
                    Some(value)
                }
            }
            SysctlRule::ExactStr(s) => {
                let Ok(value) = s.trim().parse::<i64>() else {
                    bail!("Sysctl key '{}' requires a numeric value", key);
                };
                if allowed_vals.contains(&value) {
                    None
                } else {
                    Some(value)
                }
            }
            SysctlRule::OneOf { one_of } => {
                one_of.iter().copied().find(|v| !allowed_vals.contains(v))
            }
            SysctlRule::Min { .. } | SysctlRule::Max { .. } => {
                let legacy_target =
                    if mode == SysctlValidationMode::LegacyLoad && key != "kernel.sysrq" {
                        rule.target_string()
                            .parse::<i64>()
                            .ok()
                            .filter(|value| allowed_vals.contains(value))
                    } else {
                        None
                    };
                if legacy_target.is_some() {
                    let warning_key =
                        format!("{}\0{}\0{}", profile_name, key, rule.display_expected());
                    let cache = LEGACY_WARNING_CACHE
                        .get_or_init(|| Mutex::new(LegacyWarningCache::default()));
                    if should_log_legacy_warning_with(cache, &warning_key) {
                        tracing::warn!(
                            "Loading legacy sysctl range rule for profile '{}': '{}' = {}; strict save/import validation will reject it",
                            profile_name,
                            key,
                            rule.display_expected()
                        );
                    }
                    None
                } else {
                    bail!(
                        "Range rules are not allowed for curated sysctl key '{}'; use an exact value or one_of",
                        key
                    );
                }
            }
        };
        if let Some(bad) = disallowed {
            bail!(
                "Sysctl key '{}' value '{}' is outside allowed choices {:?}",
                key,
                bad,
                allowed_vals
            );
        }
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

#[cfg(test)]
mod dns_address_tests {
    use super::validate_resolved_dns_list;

    fn check(entry: &str) -> bool {
        validate_resolved_dns_list(&[entry.to_string()], "DNS").is_ok()
    }

    #[test]
    fn rejects_unusable_dns_addresses() {
        for bad in [
            "0.0.0.0",
            "::",
            "[::]:53",
            "::ffff:0.0.0.0",
            "::ffff:224.0.0.1",
            "::ffff:255.255.255.255",
            "224.0.0.1",
            "ff02::fb",
            "255.255.255.255",
            "1.1.1.1:0",
            "fe80::1%eth0",
        ] {
            assert!(!check(bad), "{bad} must be rejected");
        }
    }

    #[test]
    fn accepts_regular_dns_addresses() {
        for good in [
            "1.1.1.1",
            "9.9.9.9#dns.quad9.net",
            "2606:4700:4700::1111",
            "[2606:4700:4700::1111]:853#cloudflare-dns.com",
            "192.168.1.1:5353",
        ] {
            assert!(check(good), "{good} must be accepted");
        }
    }
}

#[cfg(test)]
mod legacy_warning_cache_tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn cache_deduplicates_and_evicts_oldest_entry() {
        let mut cache = LegacyWarningCache::default();
        for index in 0..LEGACY_WARNING_CACHE_CAPACITY {
            assert!(cache.should_log(&format!("key-{index}")));
        }
        assert_eq!(cache.entries.len(), LEGACY_WARNING_CACHE_CAPACITY);
        assert!(!cache.should_log("key-0"));

        assert!(cache.should_log("overflow"));
        assert_eq!(cache.entries.len(), LEGACY_WARNING_CACHE_CAPACITY);
        assert!(cache.should_log("key-0"));
        assert!(!cache.should_log("overflow"));
    }

    #[test]
    fn poisoned_mutex_is_recovered() {
        let cache = Arc::new(Mutex::new(LegacyWarningCache::default()));
        let poisoned = Arc::clone(&cache);
        let result = std::thread::spawn(move || {
            let _guard = poisoned.lock().unwrap();
            panic!("poison legacy warning cache");
        })
        .join();

        assert!(result.is_err());
        assert!(cache.lock().is_err());
        assert!(should_log_legacy_warning_with(&cache, "key"));
        assert!(!should_log_legacy_warning_with(&cache, "key"));
    }
}
