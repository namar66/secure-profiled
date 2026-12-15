use crate::backends::SystemPaths;
use crate::profile::{Profile, SysctlRule};
use crate::sys_ops::ListeningPort;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PostureStatus {
    Secured,
    Expected,
    Vulnerable,
    Unsupported,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureItem {
    pub subsystem: String,
    pub key: String,
    pub title: String,
    pub status: PostureStatus,
    pub actual: String,
    pub recommended: String,
    pub active_profile: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureSummary {
    pub secured: usize,
    pub expected: usize,
    pub vulnerable: usize,
    pub unsupported: usize,
    /// Strict score (0-100) measuring proximity to the built-in hardened baseline (`None` if no controls supported).
    pub baseline_score: Option<u8>,
    /// Effective score (0-100) counting profile-approved trade-offs (`EXPECTED`) as compliant.
    pub profile_score: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureReport {
    pub active_profile: Option<String>,
    pub summary: PostureSummary,
    pub items: Vec<PostureItem>,
}

#[derive(Debug, Clone, Copy)]
enum BaselineRule {
    ExactStr(&'static str),
    MinInt(i64),
    MaxInt(i64),
    InStr(&'static [&'static str]),
}

impl BaselineRule {
    fn display(&self) -> String {
        match self {
            BaselineRule::ExactStr(s) => (*s).to_string(),
            BaselineRule::MinInt(m) => format!(">= {}", m),
            BaselineRule::MaxInt(m) => format!("<= {}", m),
            BaselineRule::InStr(list) => list.join(" or "),
        }
    }

    fn is_secured(&self, actual: &str) -> bool {
        match self {
            BaselineRule::ExactStr(s) => actual == *s,
            BaselineRule::MinInt(m) => actual.parse::<i64>().map(|v| v >= *m).unwrap_or(false),
            BaselineRule::MaxInt(m) => actual.parse::<i64>().map(|v| v <= *m).unwrap_or(false),
            BaselineRule::InStr(list) => list.contains(&actual),
        }
    }
}

struct SecurityControl {
    subsystem: &'static str,
    key: &'static str,
    title: &'static str,
    ideal_rule: BaselineRule,
    risk_description: &'static str,
}

const BASELINE_CONTROLS: &[SecurityControl] = &[
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.kptr_restrict",
        title: "Kernel pointer restriction",
        ideal_rule: BaselineRule::MinInt(2),
        risk_description: "Exposes kernel memory addresses via /proc, aiding kernel exploit payloads.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.dmesg_restrict",
        title: "Kernel ring buffer access restriction",
        ideal_rule: BaselineRule::MinInt(1),
        risk_description: "Unprivileged users can read dmesg logs containing sensitive kernel info and pointers.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.randomize_va_space",
        title: "Address Space Layout Randomization (ASLR)",
        ideal_rule: BaselineRule::ExactStr("2"),
        risk_description: "Full ASLR is disabled; memory corruption exploits become deterministic.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.yama.ptrace_scope",
        title: "Yama ptrace process inspection scope",
        ideal_rule: BaselineRule::MinInt(2),
        risk_description: "Processes can attach ptrace to sibling processes (required by Wine/Proton & anti-cheat).",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.unprivileged_bpf_disabled",
        title: "Unprivileged eBPF restriction",
        ideal_rule: BaselineRule::MinInt(1),
        risk_description: "Unprivileged users can load eBPF programs, increasing kernel attack surface.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.kexec_load_disabled",
        title: "Live kernel replacement (kexec) lock",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "Root can load an unsigned replacement kernel at runtime without rebooting.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.sysrq",
        title: "Magic SysRq key restriction",
        ideal_rule: BaselineRule::MaxInt(0),
        risk_description: "Physical or console SysRq combinations can dump memory, kill tasks, or reboot.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "user.max_user_namespaces",
        title: "Unprivileged user namespaces limit",
        ideal_rule: BaselineRule::MaxInt(0),
        risk_description: "User namespaces expand kernel attack surface (required by rootless containers/Steam).",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.core.bpf_jit_harden",
        title: "eBPF JIT compiler hardening",
        ideal_rule: BaselineRule::MinInt(2),
        risk_description: "BPF JIT constants are not blinded against JIT-spraying attacks.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.conf.all.rp_filter",
        title: "IPv4 Reverse Path Filtering (strict)",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "Loose/disabled rp_filter allows asymmetric routing or weaker IP spoofing protection.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.conf.all.accept_redirects",
        title: "IPv4 ICMP redirect rejection",
        ideal_rule: BaselineRule::ExactStr("0"),
        risk_description: "System accepts ICMP redirects, allowing on-path routing table manipulation.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv6.conf.all.accept_redirects",
        title: "IPv6 ICMP redirect rejection",
        ideal_rule: BaselineRule::ExactStr("0"),
        risk_description: "System accepts IPv6 ICMP redirects, allowing on-path routing manipulation.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.tcp_syncookies",
        title: "TCP SYN flood protection",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "TCP SYN cookies are disabled, leaving sockets vulnerable to SYN flood exhaustion.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.conf.all.accept_source_route",
        title: "IPv4 source-routed packet rejection (CIS 3.3.1)",
        ideal_rule: BaselineRule::ExactStr("0"),
        risk_description: "Source-routed IPv4 packets can bypass perimeter routing controls.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.conf.all.send_redirects",
        title: "IPv4 ICMP redirect sending disabled (CIS 3.2.2)",
        ideal_rule: BaselineRule::ExactStr("0"),
        risk_description: "Host can emit ICMP redirects, leaking routing topology or aiding MITM.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.conf.all.log_martians",
        title: "Log suspicious martian packets (CIS 3.3.4)",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "Packets with impossible/spoofed source addresses are silently dropped without logging.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.icmp_echo_ignore_broadcasts",
        title: "Ignore broadcast ICMP echo requests (CIS 3.3.5)",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "System responds to broadcast pings, enabling Smurf amplification attacks.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.icmp_ignore_bogus_error_responses",
        title: "Ignore bogus ICMP error responses (CIS 3.3.6)",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "Malformed ICMP error frames can pollute logs or disrupt connections.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv6.conf.all.accept_ra",
        title: "IPv6 Router Advertisement acceptance (CIS 3.3.9)",
        ideal_rule: BaselineRule::ExactStr("0"),
        risk_description: "Rogue IPv6 Router Advertisements can inject routes on static servers (needed on dynamic desktop LANs).",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "fs.protected_symlinks",
        title: "Protected symlinks in sticky directories",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "Vulnerable to TOCTOU symlink following attacks in world-writable directories.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "fs.protected_hardlinks",
        title: "Protected hardlinks ownership check",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "Users can create hardlinks to files they do not own, risking privilege escalation.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "fs.protected_fifos",
        title: "Protected FIFOs in sticky directories",
        ideal_rule: BaselineRule::MinInt(2),
        risk_description: "Programs writing to world-writable directories may accidentally write to attacker FIFOs.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "fs.protected_regular",
        title: "Protected regular files in sticky directories",
        ideal_rule: BaselineRule::MinInt(2),
        risk_description: "Programs opening files with O_CREAT in sticky directories face spoofing risks.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "fs.suid_dumpable",
        title: "SUID binary core dump restriction",
        ideal_rule: BaselineRule::ExactStr("0"),
        risk_description: "Privileged/SUID processes may write core dumps containing sensitive memory.",
    },
    SecurityControl {
        subsystem: "resolved",
        key: "DNSSEC",
        title: "DNSSEC cryptographic validation",
        ideal_rule: BaselineRule::ExactStr("yes"),
        risk_description: "Unsigned or downgraded DNS responses are accepted without cryptographic verification.",
    },
    SecurityControl {
        subsystem: "resolved",
        key: "DNSOverTLS",
        title: "Encrypted DNS transport (DNS-over-TLS)",
        ideal_rule: BaselineRule::ExactStr("yes"),
        risk_description: "DNS queries may fall back to plaintext UDP/TCP, exposing queries to network observers.",
    },
    SecurityControl {
        subsystem: "resolved",
        key: "LLMNR",
        title: "Link-Local Multicast Name Resolution (LLMNR)",
        ideal_rule: BaselineRule::ExactStr("no"),
        risk_description: "LLMNR responder/client enabled, exposing host to local network name poisoning.",
    },
    SecurityControl {
        subsystem: "resolved",
        key: "MulticastDNS",
        title: "Multicast DNS (mDNS)",
        ideal_rule: BaselineRule::ExactStr("no"),
        risk_description: "mDNS enabled on local network interfaces (needed for local discovery/Chromecast/Printers).",
    },
    SecurityControl {
        subsystem: "firewalld",
        key: "default_zone",
        title: "Default firewall zone restrictiveness",
        ideal_rule: BaselineRule::InStr(&["drop", "block"]),
        risk_description: "Permissive default firewall zone exposes host services on untrusted networks.",
    },
    SecurityControl {
        subsystem: "selinux",
        key: "enforce",
        title: "SELinux Mandatory Access Control",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "SELinux is permissive or disabled; mandatory confinement is not enforced.",
    },
];

pub async fn evaluate_posture(
    paths: &SystemPaths,
    active_profile: Option<&Profile>,
) -> Result<Vec<PostureItem>> {
    Ok(evaluate_posture_report(paths, active_profile).await?.items)
}

pub async fn evaluate_posture_report(
    paths: &SystemPaths,
    active_profile: Option<&Profile>,
) -> Result<PostureReport> {
    let resolved_active =
        paths.dry_run_mode || paths.ops.is_unit_active("systemd-resolved.service").await;
    let resolved_map = read_resolved_effective(paths).await;
    let fw_zone = read_firewall_zone(paths).await;
    let fw_runtime_svcs = if let Some(ref z) = fw_zone {
        paths
            .ops
            .firewalld_runtime_services(z)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let profile_name = active_profile.map(|p| p.meta.name.clone());

    let mut report = Vec::with_capacity(BASELINE_CONTROLS.len() + 8);

    for ctrl in BASELINE_CONTROLS {
        let actual_opt = match ctrl.subsystem {
            "sysctl" => paths.ops.read_proc_sys(ctrl.key),
            "resolved" => resolved_map.get(ctrl.key).cloned().or_else(|| {
                if resolved_active {
                    Some("<distro-default>".to_string())
                } else {
                    None
                }
            }),
            "firewalld" => fw_zone.clone(),
            "selinux" => read_selinux_enforce(),
            _ => None,
        };

        let Some(actual) = actual_opt else {
            report.push(PostureItem {
                subsystem: ctrl.subsystem.to_string(),
                key: ctrl.key.to_string(),
                title: ctrl.title.to_string(),
                status: PostureStatus::Unsupported,
                actual: "<not available>".to_string(),
                recommended: ctrl.ideal_rule.display(),
                active_profile: profile_name.clone(),
                detail: "Parameter or subsystem is not exposed on this host.".to_string(),
            });
            continue;
        };

        if ctrl.ideal_rule.is_secured(&actual) {
            report.push(PostureItem {
                subsystem: ctrl.subsystem.to_string(),
                key: ctrl.key.to_string(),
                title: ctrl.title.to_string(),
                status: PostureStatus::Secured,
                actual,
                recommended: ctrl.ideal_rule.display(),
                active_profile: profile_name.clone(),
                detail: "Meets strict security baseline.".to_string(),
            });
            continue;
        }

        if let Some(prof) = active_profile {
            if is_expected_by_profile(prof, ctrl.subsystem, ctrl.key, &actual) {
                let rationale =
                    lookup_rationale(prof, ctrl.subsystem, ctrl.key).unwrap_or_else(|| {
                        format!(
                            "Intentionally configured by active profile '{}' ({}).",
                            prof.meta.name, ctrl.risk_description
                        )
                    });
                report.push(PostureItem {
                    subsystem: ctrl.subsystem.to_string(),
                    key: ctrl.key.to_string(),
                    title: ctrl.title.to_string(),
                    status: PostureStatus::Expected,
                    actual,
                    recommended: ctrl.ideal_rule.display(),
                    active_profile: profile_name.clone(),
                    detail: rationale,
                });
                continue;
            }
        }

        report.push(PostureItem {
            subsystem: ctrl.subsystem.to_string(),
            key: ctrl.key.to_string(),
            title: ctrl.title.to_string(),
            status: PostureStatus::Vulnerable,
            actual,
            recommended: ctrl.ideal_rule.display(),
            active_profile: profile_name.clone(),
            detail: ctrl.risk_description.to_string(),
        });
    }

    if !paths.dry_run_mode {
        let listeners = paths.ops.listening_ports().await;
        report.extend(evaluate_listening_ports(
            &listeners,
            active_profile,
            fw_zone.as_deref(),
            &fw_runtime_svcs,
        ));
    }

    report.extend(evaluate_firmware_and_boot(paths, active_profile));

    let summary = compute_summary(&report);
    Ok(PostureReport {
        active_profile: profile_name,
        summary,
        items: report,
    })
}

fn well_known_firewalld_service(protocol: &str, port: u16) -> Option<&'static str> {
    match (protocol, port) {
        ("tcp", 22) => Some("ssh"),
        ("tcp", 53) | ("udp", 53) => Some("dns"),
        ("udp", 67) | ("udp", 68) => Some("dhcp"),
        ("tcp", 80) => Some("http"),
        ("tcp", 443) => Some("https"),
        ("tcp", 631) | ("udp", 631) => Some("ipp"),
        ("tcp", 1716) | ("udp", 1716) => Some("kdeconnect"),
        ("udp", 5353) => Some("mdns"),
        ("tcp", 9090) => Some("cockpit"),
        ("tcp", 27036) | ("udp", 27036) | ("udp", 27031) => Some("steam-streaming"),
        _ => None,
    }
}

fn evaluate_listening_ports(
    listeners: &[ListeningPort],
    active_profile: Option<&Profile>,
    fw_zone: Option<&str>,
    fw_runtime_svcs: &[String],
) -> Vec<PostureItem> {
    #[derive(Default)]
    struct PortGroup {
        addrs: BTreeSet<String>,
        procs: BTreeSet<String>,
    }

    // Key: (protocol, port, is_loopback)
    let mut grouped: BTreeMap<(String, u16, bool), PortGroup> = BTreeMap::new();
    for l in listeners {
        let entry = grouped
            .entry((l.protocol.clone(), l.port, l.is_loopback))
            .or_default();
        entry.addrs.insert(l.bind_addr.clone());
        if let Some(p) = &l.process {
            entry.procs.insert(p.clone());
        }
    }

    let profile_name = active_profile.map(|p| p.meta.name.clone());
    let mut items = Vec::with_capacity(grouped.len());

    for ((proto, port, is_loopback), grp) in grouped {
        let addr_list = grp.addrs.into_iter().collect::<Vec<_>>().join(", ");
        let proc_suffix = if grp.procs.is_empty() {
            String::new()
        } else {
            format!(
                " [{}]",
                grp.procs.into_iter().collect::<Vec<_>>().join(", ")
            )
        };
        let actual = format!("listening ({}){}", addr_list, proc_suffix);
        let key = format!("{}/{}", proto, port);

        if is_loopback {
            items.push(PostureItem {
                subsystem: "ports".to_string(),
                key,
                title: format!("Local socket {}/{}", proto, port),
                status: PostureStatus::Secured,
                actual,
                recommended: "loopback-only or closed".to_string(),
                active_profile: profile_name.clone(),
                detail:
                    "Bound exclusively to loopback interface; unreachable from external networks."
                        .to_string(),
            });
            continue;
        }

        let mapped_svc = well_known_firewalld_service(&proto, port);
        if let Some(prof) = active_profile {
            let mdns_allowed_by_resolved = mapped_svc == Some("mdns")
                && matches!(
                    prof.network.resolved.multicast_dns.as_deref(),
                    Some("yes" | "resolve")
                );
            let fw_enforced_for_svc = fw_zone.is_some()
                && mapped_svc.is_some_and(|svc| fw_runtime_svcs.iter().any(|s| s == svc));
            let profile_permits_svc = mapped_svc.is_some_and(|svc| {
                prof.network.firewall.open_services.iter().any(|s| s == svc)
                    || (svc == "ssh" && prof.network.firewall.preserve_ssh)
                    || (svc == "cockpit" && prof.network.firewall.preserve_cockpit)
            });
            let allowed_by_profile_and_fw =
                mdns_allowed_by_resolved || (profile_permits_svc && fw_enforced_for_svc);
            if allowed_by_profile_and_fw {
                let svc_name = mapped_svc.unwrap_or("service");
                let rationale = lookup_rationale(prof, "ports", &key)
                    .or_else(|| lookup_rationale(prof, "firewalld", svc_name))
                    .unwrap_or_else(|| {
                        format!(
                            "Permitted by active profile '{}' and enforced in active firewalld zone '{}'.",
                            prof.meta.name,
                            fw_zone.unwrap_or("default")
                        )
                    });
                items.push(PostureItem {
                    subsystem: "ports".to_string(),
                    key,
                    title: format!("Network listener {}/{}", proto, port),
                    status: PostureStatus::Expected,
                    actual,
                    recommended: "loopback-only or closed".to_string(),
                    active_profile: profile_name.clone(),
                    detail: rationale,
                });
                continue;
            }
        }

        let fw_note = match (fw_zone, mapped_svc) {
            (Some(z @ ("drop" | "block")), Some(svc))
                if !fw_runtime_svcs.iter().any(|s| s == svc) =>
            {
                format!(
                    "Exposed on non-loopback address (blocked externally by firewalld zone '{}', but binds all interfaces).",
                    z
                )
            }
            (Some(z @ ("drop" | "block")), None) => {
                format!(
                    "Exposed on non-loopback address (blocked externally by firewalld zone '{}', consider binding to 127.0.0.1).",
                    z
                )
            }
            (Some(z), _) => {
                format!(
                    "Exposed on non-loopback address while firewalld default zone is '{}'.",
                    z
                )
            }
            (None, _) => {
                "Exposed on non-loopback address with no active firewalld filtering detected."
                    .to_string()
            }
        };

        items.push(PostureItem {
            subsystem: "ports".to_string(),
            key,
            title: format!("Network listener {}/{}", proto, port),
            status: PostureStatus::Vulnerable,
            actual,
            recommended: "loopback-only or closed".to_string(),
            active_profile: profile_name.clone(),
            detail: fw_note,
        });
    }

    items
}

fn item_weight(item: &PostureItem) -> u32 {
    match (item.subsystem.as_str(), item.key.as_str()) {
        ("firewalld", _)
        | ("selinux", _)
        | ("ports", _)
        | ("firmware", "secure_boot")
        | ("boot", "cmdline_hardening") => 3,
        (
            "sysctl",
            "kernel.kptr_restrict"
            | "kernel.randomize_va_space"
            | "kernel.kexec_load_disabled"
            | "kernel.unprivileged_bpf_disabled",
        )
        | ("resolved", "DNSSEC" | "DNSOverTLS")
        | ("boot", "kernel_lockdown" | "cpu_mitigations") => 2,
        _ => 1,
    }
}

fn compute_summary(items: &[PostureItem]) -> PostureSummary {
    let mut secured = 0usize;
    let mut expected = 0usize;
    let mut vulnerable = 0usize;
    let mut unsupported = 0usize;

    let mut total_weight = 0u32;
    let mut secured_weight = 0u32;
    let mut expected_weight = 0u32;

    for item in items {
        let w = item_weight(item);
        match item.status {
            PostureStatus::Secured => {
                secured += 1;
                total_weight += w;
                secured_weight += w;
            }
            PostureStatus::Expected => {
                expected += 1;
                total_weight += w;
                expected_weight += w;
            }
            PostureStatus::Vulnerable => {
                vulnerable += 1;
                total_weight += w;
            }
            PostureStatus::Unsupported => {
                unsupported += 1;
            }
        }
    }

    let (baseline_score, profile_score) = if total_weight == 0 {
        (None, None)
    } else {
        let b = u8::try_from(
            (u64::from(secured_weight) * 100 + u64::from(total_weight) / 2)
                / u64::from(total_weight),
        )
        .unwrap_or(100);
        let p = u8::try_from(
            (u64::from(secured_weight + expected_weight) * 100 + u64::from(total_weight) / 2)
                / u64::from(total_weight),
        )
        .unwrap_or(100);
        (Some(b), Some(p))
    };

    PostureSummary {
        secured,
        expected,
        vulnerable,
        unsupported,
        baseline_score,
        profile_score,
    }
}

fn is_expected_by_profile(profile: &Profile, subsystem: &str, key: &str, actual: &str) -> bool {
    match subsystem {
        "sysctl" => profile
            .kernel
            .sysctl
            .get(key)
            .map(|rule: &SysctlRule| rule.is_compliant(actual))
            .unwrap_or(false),
        "resolved" => {
            let expected = match key {
                "DNSSEC" => profile.network.resolved.dnssec.as_deref(),
                "DNSOverTLS" => profile.network.resolved.dns_over_tls.as_deref(),
                "LLMNR" => profile.network.resolved.llmnr.as_deref(),
                "MulticastDNS" => profile.network.resolved.multicast_dns.as_deref(),
                _ => None,
            };
            expected.map(|e| e == actual).unwrap_or(false)
        }
        "firewalld" if key == "default_zone" => profile
            .network
            .firewall
            .default_zone
            .as_deref()
            .map(|z| z == actual)
            .unwrap_or(false),
        _ => false,
    }
}

fn lookup_rationale(profile: &Profile, subsystem: &str, key: &str) -> Option<String> {
    profile
        .rationale
        .get(key)
        .or_else(|| profile.rationale.get(&format!("{}.{}", subsystem, key)))
        .cloned()
}

fn read_selinux_enforce() -> Option<String> {
    let p = Path::new("/sys/fs/selinux/enforce");
    fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

fn parse_resolved_file(path: &Path, map: &mut HashMap<String, String>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if matches!(key, "DNSSEC" | "DNSOverTLS" | "LLMNR" | "MulticastDNS") {
                map.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
}

fn read_resolved_config_hierarchy(paths: &SystemPaths) -> HashMap<String, String> {
    let mut map = HashMap::new();
    parse_resolved_file(&paths.etc_root.join("systemd/resolved.conf"), &mut map);

    // Mirror systemd drop-in precedence: `/etc` > `/run` > `/usr/lib` for identical filenames
    // (including `/dev/null` masks), sorted globally by filename across directories.
    let mut dirs = vec![
        paths.etc_root.join("systemd/resolved.conf.d"),
        paths.run_root.join("systemd/resolved.conf.d"),
    ];
    if !paths.dry_run_mode {
        dirs.push(Path::new("/usr/lib/systemd/resolved.conf.d").to_path_buf());
    }

    let mut effective: BTreeMap<String, Option<std::path::PathBuf>> = BTreeMap::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("conf") {
                continue;
            }
            let Some(name) = path
                .file_name()
                .and_then(|s| s.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            if effective.contains_key(&name) {
                continue;
            }
            let masked = fs::canonicalize(&path).is_ok_and(|real| real == Path::new("/dev/null"))
                || fs::metadata(&path).is_ok_and(|m| m.len() == 0);
            effective.insert(name, if masked { None } else { Some(path) });
        }
    }

    for (_name, path_opt) in effective {
        if let Some(path) = path_opt {
            parse_resolved_file(&path, &mut map);
        }
    }
    map
}

async fn read_resolved_effective(paths: &SystemPaths) -> HashMap<String, String> {
    let mut map = read_resolved_config_hierarchy(paths);
    if paths.dry_run_mode {
        return map;
    }
    for (k, v) in paths.ops.resolved_live_properties().await {
        if !v.trim().is_empty() {
            map.insert(k, v.trim().to_string());
        }
    }
    map
}

async fn read_firewall_zone(paths: &SystemPaths) -> Option<String> {
    if paths.dry_run_mode {
        return None;
    }
    paths
        .ops
        .firewalld_default_zone()
        .await
        .ok()
        .map(|z| z.trim().to_string())
}

fn evaluate_firmware_and_boot(
    paths: &SystemPaths,
    active_profile: Option<&Profile>,
) -> Vec<PostureItem> {
    let profile_name = active_profile.map(|p| p.meta.name.clone());
    let mut items = Vec::new();

    // 1. UEFI Secure Boot
    match paths.ops.secure_boot_enabled() {
        Some(true) => items.push(PostureItem {
            subsystem: "firmware".to_string(),
            key: "secure_boot".to_string(),
            title: "UEFI Secure Boot verification".to_string(),
            status: PostureStatus::Secured,
            actual: "enabled".to_string(),
            recommended: "enabled".to_string(),
            active_profile: profile_name.clone(),
            detail: "UEFI firmware enforces cryptographic signature verification on bootloaders and kernel images.".to_string(),
        }),
        Some(false) => {
            let expected_off = active_profile.is_some_and(|prof| {
                !prof.meta.check_secure_boot
                    && lookup_rationale(prof, "firmware", "secure_boot").is_some()
            });
            if expected_off {
                let rationale = active_profile
                    .and_then(|p| lookup_rationale(p, "firmware", "secure_boot"))
                    .unwrap_or_else(|| "Secure Boot is disabled as documented by active profile.".to_string());
                items.push(PostureItem {
                    subsystem: "firmware".to_string(),
                    key: "secure_boot".to_string(),
                    title: "UEFI Secure Boot verification".to_string(),
                    status: PostureStatus::Expected,
                    actual: "disabled".to_string(),
                    recommended: "enabled".to_string(),
                    active_profile: profile_name.clone(),
                    detail: rationale,
                });
            } else {
                items.push(PostureItem {
                    subsystem: "firmware".to_string(),
                    key: "secure_boot".to_string(),
                    title: "UEFI Secure Boot verification".to_string(),
                    status: PostureStatus::Vulnerable,
                    actual: "disabled".to_string(),
                    recommended: "enabled".to_string(),
                    active_profile: profile_name.clone(),
                    detail: "UEFI Secure Boot is disabled; unsigned bootloaders or kernel modules can execute before OS startup.".to_string(),
                });
            }
        }
        None => items.push(PostureItem {
            subsystem: "firmware".to_string(),
            key: "secure_boot".to_string(),
            title: "UEFI Secure Boot verification".to_string(),
            status: PostureStatus::Unsupported,
            actual: "<not available>".to_string(),
            recommended: "enabled".to_string(),
            active_profile: profile_name.clone(),
            detail: "UEFI SecureBoot efivar is not exposed on this host.".to_string(),
        }),
    }

    // 2. Kernel Lockdown LSM
    match paths.ops.kernel_lockdown_mode() {
        Some(mode) if matches!(mode.as_str(), "integrity" | "confidentiality") => {
            items.push(PostureItem {
                subsystem: "boot".to_string(),
                key: "kernel_lockdown".to_string(),
                title: "Linux Kernel Lockdown LSM".to_string(),
                status: PostureStatus::Secured,
                actual: mode,
                recommended: "integrity or confidentiality".to_string(),
                active_profile: profile_name.clone(),
                detail: "Kernel lockdown restricts direct kernel memory and unsigned module modification from userspace.".to_string(),
            });
        }
        Some(mode) => {
            if let Some(rationale) =
                active_profile.and_then(|p| lookup_rationale(p, "boot", "kernel_lockdown"))
            {
                items.push(PostureItem {
                    subsystem: "boot".to_string(),
                    key: "kernel_lockdown".to_string(),
                    title: "Linux Kernel Lockdown LSM".to_string(),
                    status: PostureStatus::Expected,
                    actual: mode,
                    recommended: "integrity or confidentiality".to_string(),
                    active_profile: profile_name.clone(),
                    detail: rationale,
                });
            } else {
                items.push(PostureItem {
                    subsystem: "boot".to_string(),
                    key: "kernel_lockdown".to_string(),
                    title: "Linux Kernel Lockdown LSM".to_string(),
                    status: PostureStatus::Vulnerable,
                    actual: mode,
                    recommended: "integrity or confidentiality".to_string(),
                    active_profile: profile_name.clone(),
                    detail: "Kernel lockdown is set to 'none'; root userspace can modify running kernel memory (/dev/mem, kexec, unsigned modules).".to_string(),
                });
            }
        }
        None => items.push(PostureItem {
            subsystem: "boot".to_string(),
            key: "kernel_lockdown".to_string(),
            title: "Linux Kernel Lockdown LSM".to_string(),
            status: PostureStatus::Unsupported,
            actual: "<not available>".to_string(),
            recommended: "integrity or confidentiality".to_string(),
            active_profile: profile_name.clone(),
            detail: "/sys/kernel/security/lockdown is not exposed on this kernel.".to_string(),
        }),
    }

    // 3. Kernel cmdline security flags
    match paths.ops.kernel_cmdline() {
        Some(cmdline) => {
            let findings = crate::capabilities::inspect_cmdline_security_flags(&cmdline);
            if findings.is_empty() {
                items.push(PostureItem {
                    subsystem: "boot".to_string(),
                    key: "cmdline_hardening".to_string(),
                    title: "Kernel boot parameters (/proc/cmdline)".to_string(),
                    status: PostureStatus::Secured,
                    actual: "no insecure boot overrides".to_string(),
                    recommended: "no mitigations=off / selinux=0 / lockdown=none".to_string(),
                    active_profile: profile_name.clone(),
                    detail: "No security-disabling flags found in kernel command line.".to_string(),
                });
            } else {
                let flags: Vec<&str> = findings.iter().map(|(f, _)| *f).collect();
                let details: Vec<&str> = findings.iter().map(|(_, d)| *d).collect();
                items.push(PostureItem {
                    subsystem: "boot".to_string(),
                    key: "cmdline_hardening".to_string(),
                    title: "Kernel boot parameters (/proc/cmdline)".to_string(),
                    status: PostureStatus::Vulnerable,
                    actual: flags.join(", "),
                    recommended: "no mitigations=off / selinux=0 / lockdown=none".to_string(),
                    active_profile: profile_name.clone(),
                    detail: details.join("; "),
                });
            }
        }
        None => items.push(PostureItem {
            subsystem: "boot".to_string(),
            key: "cmdline_hardening".to_string(),
            title: "Kernel boot parameters (/proc/cmdline)".to_string(),
            status: PostureStatus::Unsupported,
            actual: "<not available>".to_string(),
            recommended: "no mitigations=off / selinux=0 / lockdown=none".to_string(),
            active_profile: profile_name.clone(),
            detail: "/proc/cmdline is not available.".to_string(),
        }),
    }

    // 4. CPU hardware vulnerability mitigations
    let vulns = paths.ops.cpu_vulnerabilities();
    if vulns.is_empty() {
        items.push(PostureItem {
            subsystem: "boot".to_string(),
            key: "cpu_mitigations".to_string(),
            title: "CPU hardware vulnerability mitigations".to_string(),
            status: PostureStatus::Unsupported,
            actual: "<not available>".to_string(),
            recommended: "all mitigations active".to_string(),
            active_profile: profile_name.clone(),
            detail: "/sys/devices/system/cpu/vulnerabilities is not exposed on this host."
                .to_string(),
        });
    } else {
        let vulnerable: Vec<String> = vulns
            .iter()
            .filter(|(_, v)| crate::capabilities::is_cpu_vulnerability_unmitigated(v))
            .map(|(k, v)| format!("{} ({})", k, v.trim()))
            .collect();
        if vulnerable.is_empty() {
            items.push(PostureItem {
                subsystem: "boot".to_string(),
                key: "cpu_mitigations".to_string(),
                title: "CPU hardware vulnerability mitigations".to_string(),
                status: PostureStatus::Secured,
                actual: format!("{} mitigations active", vulns.len()),
                recommended: "all mitigations active".to_string(),
                active_profile: profile_name.clone(),
                detail: "All reported CPU speculative execution and microarchitectural vulnerabilities are mitigated or not affected.".to_string(),
            });
        } else {
            items.push(PostureItem {
                subsystem: "boot".to_string(),
                key: "cpu_mitigations".to_string(),
                title: "CPU hardware vulnerability mitigations".to_string(),
                status: PostureStatus::Vulnerable,
                actual: vulnerable.join("; "),
                recommended: "all mitigations active".to_string(),
                active_profile: profile_name.clone(),
                detail: "One or more CPU hardware vulnerabilities are unmitigated (check microcode updates and kernel cmdline).".to_string(),
            });
        }
    }

    // 5. IOMMU DMA isolation
    let iommu_pt = paths
        .ops
        .kernel_cmdline()
        .as_deref()
        .is_some_and(crate::capabilities::cmdline_has_iommu_passthrough);
    match paths.ops.iommu_enabled() {
        Some(true) if iommu_pt => items.push(PostureItem {
            subsystem: "boot".to_string(),
            key: "iommu".to_string(),
            title: "IOMMU hardware DMA protection".to_string(),
            status: PostureStatus::Vulnerable,
            actual: "enabled (passthrough: iommu=pt)".to_string(),
            recommended: "enabled (strict DMA translation)".to_string(),
            active_profile: profile_name.clone(),
            detail: "IOMMU is in passthrough mode (iommu=pt); devices bypass DMA translation unless explicitly bound to VFIO.".to_string(),
        }),
        Some(true) => items.push(PostureItem {
            subsystem: "boot".to_string(),
            key: "iommu".to_string(),
            title: "IOMMU hardware DMA protection".to_string(),
            status: PostureStatus::Secured,
            actual: "enabled".to_string(),
            recommended: "enabled".to_string(),
            active_profile: profile_name.clone(),
            detail: "IOMMU translation groups are active, isolating PCIe/Thunderbolt devices against DMA attacks.".to_string(),
        }),
        Some(false) => items.push(PostureItem {
            subsystem: "boot".to_string(),
            key: "iommu".to_string(),
            title: "IOMMU hardware DMA protection".to_string(),
            status: PostureStatus::Vulnerable,
            actual: "disabled".to_string(),
            recommended: "enabled".to_string(),
            active_profile: profile_name.clone(),
            detail: "No active IOMMU groups detected; enable VT-d / AMD-Vi in firmware or iommu=force on kernel cmdline.".to_string(),
        }),
        None => items.push(PostureItem {
            subsystem: "boot".to_string(),
            key: "iommu".to_string(),
            title: "IOMMU hardware DMA protection".to_string(),
            status: PostureStatus::Unsupported,
            actual: "<not available>".to_string(),
            recommended: "enabled".to_string(),
            active_profile: profile_name.clone(),
            detail: "/sys/kernel/iommu_groups is not exposed on this host.".to_string(),
        }),
    }

    // 6. Trusted Platform Module (TPM 2.0)
    match paths.ops.tpm_version().as_deref() {
        Some("2.0") => items.push(PostureItem {
            subsystem: "firmware".to_string(),
            key: "tpm".to_string(),
            title: "Trusted Platform Module (TPM)".to_string(),
            status: PostureStatus::Secured,
            actual: "TPM 2.0".to_string(),
            recommended: "TPM 2.0".to_string(),
            active_profile: profile_name,
            detail:
                "Hardware or firmware TPM 2.0 device is present for measured boot and key sealing."
                    .to_string(),
        }),
        Some("1.2") => items.push(PostureItem {
            subsystem: "firmware".to_string(),
            key: "tpm".to_string(),
            title: "Trusted Platform Module (TPM)".to_string(),
            status: PostureStatus::Vulnerable,
            actual: "TPM 1.2".to_string(),
            recommended: "TPM 2.0".to_string(),
            active_profile: profile_name,
            detail:
                "Legacy TPM 1.2 detected (relies on SHA-1); upgrade to TPM 2.0 where supported."
                    .to_string(),
        }),
        Some(other) => items.push(PostureItem {
            subsystem: "firmware".to_string(),
            key: "tpm".to_string(),
            title: "Trusted Platform Module (TPM)".to_string(),
            status: PostureStatus::Unsupported,
            actual: format!("TPM ({})", other),
            recommended: "TPM 2.0".to_string(),
            active_profile: profile_name,
            detail: "TPM device detected, but major specification version could not be determined."
                .to_string(),
        }),
        None => items.push(PostureItem {
            subsystem: "firmware".to_string(),
            key: "tpm".to_string(),
            title: "Trusted Platform Module (TPM)".to_string(),
            status: PostureStatus::Unsupported,
            actual: "<not available>".to_string(),
            recommended: "TPM 2.0".to_string(),
            active_profile: profile_name,
            detail: "No TPM device exposed on this host.".to_string(),
        }),
    }

    items
}
