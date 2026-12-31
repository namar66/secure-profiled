use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SysctlCategory {
    Kernel,
    Network,
    Fs,
    Vm,
    Advanced,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SysctlChoice {
    pub value: String,
    pub label: String,
    #[serde(default)]
    pub irreversible: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SysctlCatalogEntry {
    pub key: String,
    pub category: SysctlCategory,
    pub description: String,
    pub recommended: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<SysctlChoice>,
    pub one_way_lock: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn c(value: &str, label: &str) -> SysctlChoice {
    SysctlChoice {
        value: value.to_string(),
        label: label.to_string(),
        irreversible: false,
    }
}

fn c_lock(value: &str, label: &str) -> SysctlChoice {
    SysctlChoice {
        value: value.to_string(),
        label: label.to_string(),
        irreversible: true,
    }
}

/// Returns the curated catalog of common allowlisted `sysctl` parameters with
/// categories, human-readable descriptions, choices, and one-way lock metadata.
pub fn sysctl_catalog() -> Vec<SysctlCatalogEntry> {
    vec![
        // --- Kernel ---
        SysctlCatalogEntry {
            key: "kernel.kptr_restrict".to_string(),
            category: SysctlCategory::Kernel,
            description: "Hides kernel symbol addresses from /proc/kallsyms and similar interfaces.".to_string(),
            recommended: "2".to_string(),
            choices: vec![
                c("1", "Hidden from unprivileged users (keeps CAP_SYSLOG profilers working)"),
                c("2", "Hidden even from privileged processes without CAP_SYSLOG (strict)"),
            ],
            one_way_lock: false,
            note: Some("Value 0 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "kernel.dmesg_restrict".to_string(),
            category: SysctlCategory::Kernel,
            description: "Restricts unprivileged access to the kernel ring buffer (dmesg).".to_string(),
            recommended: "1".to_string(),
            choices: vec![c("1", "Restricted to CAP_SYSLOG / root")],
            one_way_lock: false,
            note: Some("Value 0 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "kernel.randomize_va_space".to_string(),
            category: SysctlCategory::Kernel,
            description: "Controls Address Space Layout Randomization (ASLR) for user-space processes.".to_string(),
            recommended: "2".to_string(),
            choices: vec![
                c("1", "Conservative randomization"),
                c("2", "Full randomization (recommended)"),
            ],
            one_way_lock: false,
            note: Some("Value 0 (disabled) is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "kernel.yama.ptrace_scope".to_string(),
            category: SysctlCategory::Kernel,
            description: "Restricts ptrace() process inspection and debugging.".to_string(),
            recommended: "2".to_string(),
            choices: vec![
                c("1", "Restricted to descendant processes (needed for Wine/Proton, Steam, gdb)"),
                c("2", "Admin-only attach (CAP_SYS_PTRACE; recommended for servers)"),
                c_lock("3", "No attach at all (one-way lock until reboot)"),
            ],
            one_way_lock: true,
            note: Some("Setting value 3 is irreversible until reboot.".to_string()),
        },
        SysctlCatalogEntry {
            key: "kernel.sysrq".to_string(),
            category: SysctlCategory::Kernel,
            description: "Controls allowed Magic SysRq emergency key actions.".to_string(),
            recommended: "0".to_string(),
            choices: vec![
                c("0", "Disabled (recommended for servers)"),
                c("176", "Safe subset: sync, remount-ro, reboot (desktops/gaming)"),
            ],
            one_way_lock: false,
            note: None,
        },
        SysctlCatalogEntry {
            key: "kernel.perf_event_paranoid".to_string(),
            category: SysctlCategory::Kernel,
            description: "Restricts unprivileged access to Linux perf_event performance counters.".to_string(),
            recommended: "3".to_string(),
            choices: vec![
                c("2", "Disallow kernel profiling by unprivileged users"),
                c("3", "Disallow all perf_event usage by unprivileged users (strict)"),
            ],
            one_way_lock: false,
            note: None,
        },
        // --- Network ---
        SysctlCatalogEntry {
            key: "net.ipv4.conf.all.rp_filter".to_string(),
            category: SysctlCategory::Network,
            description: "Reverse-path filtering mode for IPv4 packets (all interfaces).".to_string(),
            recommended: "1".to_string(),
            choices: vec![
                c("1", "Strict mode (servers without asymmetric routing)"),
                c("2", "Loose mode (recommended for VPN/WireGuard/Podman bridges)"),
            ],
            one_way_lock: false,
            note: Some("Value 0 (disabled) is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv4.conf.default.rp_filter".to_string(),
            category: SysctlCategory::Network,
            description: "Default reverse-path filtering mode for newly created IPv4 interfaces.".to_string(),
            recommended: "1".to_string(),
            choices: vec![
                c("1", "Strict mode"),
                c("2", "Loose mode (VPN/containers)"),
            ],
            one_way_lock: false,
            note: Some("Value 0 (disabled) is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv4.tcp_syncookies".to_string(),
            category: SysctlCategory::Network,
            description: "Enables TCP SYN cookies to mitigate SYN flood denial-of-service attacks.".to_string(),
            recommended: "1".to_string(),
            choices: vec![c("1", "Enabled (required)")],
            one_way_lock: false,
            note: Some("Value 0 (disabled) is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv4.tcp_rfc1337".to_string(),
            category: SysctlCategory::Network,
            description: "Protects TCP TIME-WAIT sockets from assassination hazards (RFC 1337).".to_string(),
            recommended: "1".to_string(),
            choices: vec![c("1", "Enabled (recommended)")],
            one_way_lock: false,
            note: Some("Value 0 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.mptcp.enabled".to_string(),
            category: SysctlCategory::Network,
            description: "Enables or disables Multipath TCP (MPTCP) sockets kernel-wide.".to_string(),
            recommended: "0".to_string(),
            choices: vec![
                c("0", "Disabled (reduces kernel attack surface)"),
                c("1", "Enabled (if required by VPN/apps)"),
            ],
            one_way_lock: false,
            note: None,
        },
        SysctlCatalogEntry {
            key: "net.ipv6.conf.all.accept_ra".to_string(),
            category: SysctlCategory::Network,
            description: "Controls acceptance of IPv6 Router Advertisements (SLAAC/DHCPv6).".to_string(),
            recommended: "0".to_string(),
            choices: vec![
                c("0", "Ignore RAs (static server addressing)"),
                c("1", "Accept RAs (dynamic desktop/Wi-Fi LANs)"),
            ],
            one_way_lock: false,
            note: None,
        },
        SysctlCatalogEntry {
            key: "net.core.bpf_jit_harden".to_string(),
            category: SysctlCategory::Network,
            description: "Hardens the eBPF JIT compiler against JIT spraying attacks.".to_string(),
            recommended: "2".to_string(),
            choices: vec![
                c("1", "Unprivileged users only"),
                c("2", "All users (recommended for servers)"),
            ],
            one_way_lock: false,
            note: Some("Value 0 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv4.conf.all.accept_redirects".to_string(),
            category: SysctlCategory::Network,
            description: "Controls acceptance of ICMPv4 redirect messages (all interfaces).".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (recommended; prevents routing manipulation)")],
            one_way_lock: false,
            note: Some("Value 1 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv4.conf.default.accept_redirects".to_string(),
            category: SysctlCategory::Network,
            description: "Default ICMPv4 redirect acceptance for new interfaces.".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (recommended)")],
            one_way_lock: false,
            note: Some("Value 1 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv6.conf.all.accept_redirects".to_string(),
            category: SysctlCategory::Network,
            description: "Controls acceptance of ICMPv6 redirect messages (all interfaces).".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (recommended)")],
            one_way_lock: false,
            note: Some("Value 1 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv6.conf.default.accept_redirects".to_string(),
            category: SysctlCategory::Network,
            description: "Default ICMPv6 redirect acceptance for new interfaces.".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (recommended)")],
            one_way_lock: false,
            note: Some("Value 1 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv4.conf.all.secure_redirects".to_string(),
            category: SysctlCategory::Network,
            description: "Controls acceptance of ICMPv4 redirects only from gateways in the default gateway list.".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (recommended)")],
            one_way_lock: false,
            note: Some("Value 1 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv4.conf.default.secure_redirects".to_string(),
            category: SysctlCategory::Network,
            description: "Default secure ICMPv4 redirect acceptance for new interfaces.".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (recommended)")],
            one_way_lock: false,
            note: Some("Value 1 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv4.conf.all.send_redirects".to_string(),
            category: SysctlCategory::Network,
            description: "Controls sending ICMPv4 redirect messages (all interfaces).".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (non-router host)")],
            one_way_lock: false,
            note: Some("Value 1 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv4.conf.default.send_redirects".to_string(),
            category: SysctlCategory::Network,
            description: "Default sending of ICMPv4 redirect messages for new interfaces.".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (non-router host)")],
            one_way_lock: false,
            note: Some("Value 1 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv4.conf.all.accept_source_route".to_string(),
            category: SysctlCategory::Network,
            description: "Controls acceptance of IPv4 source-routed packets (all interfaces).".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (recommended)")],
            one_way_lock: false,
            note: Some("Value 1 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv4.conf.default.accept_source_route".to_string(),
            category: SysctlCategory::Network,
            description: "Default IPv4 source-routed packet acceptance for new interfaces.".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (recommended)")],
            one_way_lock: false,
            note: Some("Value 1 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv6.conf.all.accept_source_route".to_string(),
            category: SysctlCategory::Network,
            description: "Controls acceptance of IPv6 source-routed packets (all interfaces).".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (recommended)")],
            one_way_lock: false,
            note: Some("Value 1 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv6.conf.default.accept_source_route".to_string(),
            category: SysctlCategory::Network,
            description: "Default IPv6 source-routed packet acceptance for new interfaces.".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (recommended)")],
            one_way_lock: false,
            note: Some("Value 1 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv4.conf.all.log_martians".to_string(),
            category: SysctlCategory::Network,
            description: "Logs IPv4 packets with impossible source addresses (all interfaces).".to_string(),
            recommended: "1".to_string(),
            choices: vec![c("0", "Disabled"), c("1", "Enabled (recommended)")],
            one_way_lock: false,
            note: None,
        },
        SysctlCatalogEntry {
            key: "net.ipv4.conf.default.log_martians".to_string(),
            category: SysctlCategory::Network,
            description: "Default logging of IPv4 martian packets for new interfaces.".to_string(),
            recommended: "1".to_string(),
            choices: vec![c("0", "Disabled"), c("1", "Enabled (recommended)")],
            one_way_lock: false,
            note: None,
        },
        SysctlCatalogEntry {
            key: "net.ipv4.icmp_echo_ignore_broadcasts".to_string(),
            category: SysctlCategory::Network,
            description: "Ignores ICMPv4 echo requests sent to broadcast/multicast addresses.".to_string(),
            recommended: "1".to_string(),
            choices: vec![c("1", "Ignore (recommended)")],
            one_way_lock: false,
            note: Some("Value 0 is rejected by validator.".to_string()),
        },
        SysctlCatalogEntry {
            key: "net.ipv4.icmp_ignore_bogus_error_responses".to_string(),
            category: SysctlCategory::Network,
            description: "Ignores malformed ICMPv4 error responses to avoid log spam.".to_string(),
            recommended: "1".to_string(),
            choices: vec![c("0", "Log bogus responses"), c("1", "Ignore (recommended)")],
            one_way_lock: false,
            note: None,
        },
        SysctlCatalogEntry {
            key: "net.ipv6.conf.default.accept_ra".to_string(),
            category: SysctlCategory::Network,
            description: "Default acceptance of IPv6 Router Advertisements for new interfaces.".to_string(),
            recommended: "0".to_string(),
            choices: vec![
                c("0", "Ignore RAs (static server addressing)"),
                c("1", "Accept RAs (dynamic desktop/Wi-Fi LANs)"),
            ],
            one_way_lock: false,
            note: None,
        },
        // --- Filesystem ---
        SysctlCatalogEntry {
            key: "fs.suid_dumpable".to_string(),
            category: SysctlCategory::Fs,
            description: "Controls core dump creation for setuid/setgid or privileged processes.".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (recommended)")],
            one_way_lock: false,
            note: Some(
                "Only value 0 is permitted by validator; values 1 (debug) and 2 (suidsafe) are rejected."
                    .to_string(),
            ),
        },
        SysctlCatalogEntry {
            key: "fs.protected_symlinks".to_string(),
            category: SysctlCategory::Fs,
            description: "Prevents following symlinks in world-writable sticky directories like /tmp.".to_string(),
            recommended: "1".to_string(),
            choices: vec![c("1", "Enabled (recommended)")],
            one_way_lock: false,
            note: None,
        },
        SysctlCatalogEntry {
            key: "fs.protected_hardlinks".to_string(),
            category: SysctlCategory::Fs,
            description: "Prevents creating hardlinks to files you do not own or cannot read/write.".to_string(),
            recommended: "1".to_string(),
            choices: vec![c("1", "Enabled (recommended)")],
            one_way_lock: false,
            note: None,
        },
        SysctlCatalogEntry {
            key: "fs.protected_fifos".to_string(),
            category: SysctlCategory::Fs,
            description: "Blocks opening attacker-owned FIFOs in world-writable sticky directories.".to_string(),
            recommended: "2".to_string(),
            choices: vec![
                c("1", "Protect in world-writable sticky dirs (desktop compatibility)"),
                c("2", "Protect in both world- and group-writable sticky dirs (strict)"),
            ],
            one_way_lock: false,
            note: None,
        },
        SysctlCatalogEntry {
            key: "fs.protected_regular".to_string(),
            category: SysctlCategory::Fs,
            description: "Blocks opening attacker-owned regular files in world-writable sticky directories.".to_string(),
            recommended: "2".to_string(),
            choices: vec![
                c("1", "Protect in world-writable sticky dirs (desktop compatibility)"),
                c("2", "Protect in both world- and group-writable sticky dirs (strict)"),
            ],
            one_way_lock: false,
            note: None,
        },
        // --- VM ---
        SysctlCatalogEntry {
            key: "vm.mmap_min_addr".to_string(),
            category: SysctlCategory::Vm,
            description: "Minimum virtual address a process can mmap() to mitigate NULL-pointer dereference exploits.".to_string(),
            recommended: "65536".to_string(),
            choices: vec![c("65536", "64 KiB minimum (recommended)")],
            one_way_lock: false,
            note: None,
        },
        SysctlCatalogEntry {
            key: "vm.max_map_count".to_string(),
            category: SysctlCategory::Vm,
            description: "Maximum number of memory map areas a process may have.".to_string(),
            recommended: "262144".to_string(),
            choices: vec![
                c("262144", "Container/database workloads"),
                c("1048576", "Developer workstations"),
                c("2147483642", "Desktop gaming (Steam/Proton/Wine)"),
            ],
            one_way_lock: false,
            note: None,
        },
        SysctlCatalogEntry {
            key: "vm.unprivileged_userfaultfd".to_string(),
            category: SysctlCategory::Vm,
            description: "Controls whether unprivileged users can call userfaultfd().".to_string(),
            recommended: "0".to_string(),
            choices: vec![c("0", "Disabled (recommended)"), c("1", "Enabled")],
            one_way_lock: false,
            note: None,
        },
        SysctlCatalogEntry {
            key: "vm.memfd_noexec".to_string(),
            category: SysctlCategory::Vm,
            description: "Controls whether memfd_create() anonymous memory files are non-executable.".to_string(),
            recommended: "1".to_string(),
            choices: vec![
                c("0", "Allow executable memfd (kernel default)"),
                c_lock("1", "Non-executable memfd by default (monotonic / one-way increase)"),
                c_lock("2", "Strictly disallow executable memfd (monotonic / one-way increase)"),
            ],
            one_way_lock: true,
            note: Some(
                "Raising vm.memfd_noexec is monotonic per PID namespace and cannot be lowered without reboot."
                    .to_string(),
            ),
        },
        // --- Advanced / One-way locks ---
        SysctlCatalogEntry {
            key: "kernel.unprivileged_bpf_disabled".to_string(),
            category: SysctlCategory::Advanced,
            description: "Blocks unprivileged users from calling bpf().".to_string(),
            recommended: "1".to_string(),
            choices: vec![
                c_lock("1", "Permanently disabled until reboot (one-way lock)"),
                c("2", "Temporarily disabled (changeable by root)"),
            ],
            one_way_lock: true,
            note: Some("Value 1 cannot be reverted without reboot.".to_string()),
        },
        SysctlCatalogEntry {
            key: "kernel.kexec_load_disabled".to_string(),
            category: SysctlCategory::Advanced,
            description: "Disables kexec_load() to prevent replacing the running kernel at runtime.".to_string(),
            recommended: "1".to_string(),
            choices: vec![
                c("0", "Allowed (kdump / kernel testing)"),
                c_lock("1", "Disabled until reboot (one-way lock)"),
            ],
            one_way_lock: true,
            note: Some("Value 1 cannot be reverted without reboot.".to_string()),
        },
        SysctlCatalogEntry {
            key: "kernel.modules_disabled".to_string(),
            category: SysctlCategory::Advanced,
            description: "Prevents loading or unloading any further kernel modules until reboot.".to_string(),
            recommended: "0".to_string(),
            choices: vec![
                c("0", "Normal module loading"),
                c_lock("1", "Lock all module loading until reboot (one-way lock)"),
            ],
            one_way_lock: true,
            note: Some("Only enable on static server kernels after all drivers are loaded.".to_string()),
        },
        SysctlCatalogEntry {
            key: "user.max_user_namespaces".to_string(),
            category: SysctlCategory::Advanced,
            description: "Maximum number of user namespaces per user.".to_string(),
            recommended: "64".to_string(),
            choices: vec![
                c("64", "Strict server cap (keeps systemd PrivateUsers=yes working)"),
                c("15000", "Desktop / Flatpak / Steam Pressure Vessel"),
                c("28672", "Rootless Podman / container host"),
            ],
            one_way_lock: false,
            note: None,
        },
    ]
}

pub fn sysctl_catalog_filtered(category: Option<SysctlCategory>) -> Vec<SysctlCatalogEntry> {
    match category {
        Some(cat) => sysctl_catalog()
            .into_iter()
            .filter(|e| e.category == cat)
            .collect(),
        None => sysctl_catalog(),
    }
}
