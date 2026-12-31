use crate::sys_ops::{LiveSystemOps, SystemOps};
use crate::validation::ALLOWED_SYSCTL_EXACT;
use crate::{build_loader, AppConfig};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;
use tokio::process::Command;
use zbus::{proxy, Connection};

#[proxy(
    interface = "org.freedesktop.DBus",
    default_service = "org.freedesktop.DBus",
    default_path = "/org/freedesktop/DBus"
)]
trait DBusDaemon {
    fn name_has_owner(&self, name: &str) -> zbus::Result<bool>;
}

#[proxy(
    interface = "org.fedoraproject.FirewallD1",
    default_service = "org.fedoraproject.FirewallD1",
    default_path = "/org/fedoraproject/FirewallD1"
)]
trait ProbeFirewallD {
    #[zbus(name = "getDefaultZone")]
    fn get_default_zone(&self) -> zbus::Result<String>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelinuxCapability {
    pub status: String,
    pub restorecon_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceCapability {
    pub service_unit: String,
    pub available: bool,
    pub active_state: String,
    pub default_zone: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedSysctlInfo {
    pub key: String,
    pub value: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SysctlCapabilities {
    pub proc_sys_writable: bool,
    pub supported_keys: Vec<String>,
    pub unsupported_keys: Vec<String>,
    pub locked_keys: Vec<LockedSysctlInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootFirmwareCapabilities {
    pub uefi: bool,
    pub secure_boot: Option<bool>,
    pub tpm_present: bool,
    pub tpm_version: Option<String>,
    pub lockdown_mode: Option<String>,
    pub iommu_enabled: Option<bool>,
    pub iommu_passthrough: bool,
    pub cmdline: Option<String>,
    pub cmdline_warnings: Vec<String>,
    pub cpu_vulnerabilities_total: usize,
    pub vulnerable_cpu_mitigations: Vec<String>,
}

pub fn is_cpu_vulnerability_unmitigated(status: &str) -> bool {
    let lower = status.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.starts_with("not affected") {
        return false;
    }
    lower.contains("vulnerable")
}

pub fn cmdline_has_iommu_passthrough(cmdline: &str) -> bool {
    cmdline.split_whitespace().any(|tok| tok == "iommu=pt")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemCapabilities {
    pub kernel_release: String,
    pub dry_run_mode: bool,
    pub boot: BootFirmwareCapabilities,
    pub selinux: SelinuxCapability,
    pub polkit: ServiceCapability,
    pub firewalld: ServiceCapability,
    pub resolved: ServiceCapability,
    pub sysctl: SysctlCapabilities,
    pub warnings: Vec<String>,
}

impl SystemCapabilities {
    pub async fn probe(cfg: &AppConfig) -> Self {
        Self::probe_with_ops(cfg, &LiveSystemOps::default()).await
    }

    pub async fn probe_with_ops(cfg: &AppConfig, ops: &dyn SystemOps) -> Self {
        let mut warnings = Vec::new();
        let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        let boot = probe_boot_firmware(ops, &mut warnings);
        let selinux = probe_selinux(ops);
        if selinux.status != "disabled" && !selinux.restorecon_available {
            warnings.push(
                "SELinux is enabled, but `restorecon` was not found in PATH; relabeling in /etc will fail."
                    .to_string(),
            );
        }

        let sysctl = probe_sysctl(cfg, ops);
        if !cfg.dry_run_mode && !sysctl.proc_sys_writable {
            warnings.push(
                "/proc/sys is not writable (running unprivileged or under ProtectKernelTunables=yes); sysctl writes will fail."
                    .to_string(),
            );
        }
        if !sysctl.unsupported_keys.is_empty() {
            warnings.push(format!(
                "{} sysctl key(s) are not exposed by kernel {}: {}",
                sysctl.unsupported_keys.len(),
                kernel_release,
                sysctl.unsupported_keys.join(", ")
            ));
        }

        let (polkit, firewalld, resolved) = if cfg.dry_run_mode {
            (
                ServiceCapability {
                    service_unit: "polkit.service".to_string(),
                    available: true,
                    active_state: "dry-run".to_string(),
                    default_zone: None,
                    detail: "Skipped in dry-run / session-bus mode".to_string(),
                },
                ServiceCapability {
                    service_unit: "firewalld.service".to_string(),
                    available: true,
                    active_state: "dry-run".to_string(),
                    default_zone: None,
                    detail: "Skipped in dry-run / session-bus mode".to_string(),
                },
                ServiceCapability {
                    service_unit: "systemd-resolved.service".to_string(),
                    available: true,
                    active_state: "dry-run".to_string(),
                    default_zone: None,
                    detail: "Skipped in dry-run / session-bus mode".to_string(),
                },
            )
        } else {
            let conn = Connection::system().await.ok();
            let polkit = probe_service(
                conn.as_ref(),
                "polkit.service",
                "org.freedesktop.PolicyKit1",
                false,
            )
            .await;
            if !polkit.available {
                warnings.push(format!(
                    "polkit.service is not active ({}); D-Bus apply/confirm/rollback calls will fail authorization.",
                    polkit.active_state
                ));
            }

            let firewalld = probe_service(
                conn.as_ref(),
                "firewalld.service",
                "org.fedoraproject.FirewallD1",
                true,
            )
            .await;
            if !firewalld.available {
                warnings.push(format!(
                    "firewalld.service is not active ({}); firewall rules will be skipped unless required by the profile.",
                    firewalld.active_state
                ));
            }

            let resolved = probe_service(
                conn.as_ref(),
                "systemd-resolved.service",
                "org.freedesktop.resolve1",
                false,
            )
            .await;
            if !resolved.available {
                warnings.push(format!(
                    "systemd-resolved.service is not active ({}); DNS drop-ins will be skipped unless required by the profile.",
                    resolved.active_state
                ));
            }

            (polkit, firewalld, resolved)
        };

        Self {
            kernel_release,
            dry_run_mode: cfg.dry_run_mode,
            boot,
            selinux,
            polkit,
            firewalld,
            resolved,
            sysctl,
            warnings,
        }
    }
}

async fn query_systemd_active_state(unit: &str) -> String {
    let Ok(output) = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("systemctl")
            .args(["show", "-p", "ActiveState", "--value", unit])
            .output(),
    )
    .await
    else {
        return "timeout".to_string();
    };
    match output {
        Ok(out) => {
            let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if state.is_empty() {
                "unknown".to_string()
            } else {
                state
            }
        }
        Err(_) => "unknown".to_string(),
    }
}

async fn probe_service(
    conn: Option<&Connection>,
    unit: &str,
    bus_name: &str,
    query_zone: bool,
) -> ServiceCapability {
    let active_state = query_systemd_active_state(unit).await;
    let bus_owned = if let Some(c) = conn {
        if let Ok(dbus) = DBusDaemonProxy::new(c).await {
            dbus.name_has_owner(bus_name).await.unwrap_or(false)
        } else {
            false
        }
    } else {
        false
    };

    let available = active_state == "active" || bus_owned;
    let default_zone = if query_zone && available {
        if let Some(c) = conn {
            if let Ok(proxy) = ProbeFirewallDProxy::new(c).await {
                proxy
                    .get_default_zone()
                    .await
                    .ok()
                    .map(|z| z.trim().to_string())
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let detail = if available {
        match &default_zone {
            Some(z) => format!("Active on D-Bus (default_zone='{}')", z),
            None => "Active and reachable on system D-Bus".to_string(),
        }
    } else {
        format!(
            "Service '{}' is '{}' and D-Bus name '{}' has no owner",
            unit, active_state, bus_name
        )
    };

    ServiceCapability {
        service_unit: unit.to_string(),
        available,
        active_state,
        default_zone,
        detail,
    }
}

fn probe_selinux(ops: &dyn SystemOps) -> SelinuxCapability {
    let status = match ops.selinux_enforce() {
        Ok(Some(val)) if val.trim() == "1" => "enforcing".to_string(),
        Ok(Some(_)) => "permissive".to_string(),
        Ok(None) => "disabled".to_string(),
        Err(_) => "permissive".to_string(),
    };
    let restorecon_available = [
        "/usr/sbin/restorecon",
        "/sbin/restorecon",
        "/usr/bin/restorecon",
    ]
    .iter()
    .any(|p| Path::new(p).exists())
        || std::env::var_os("PATH").is_some_and(|paths| {
            std::env::split_paths(&paths).any(|dir| dir.join("restorecon").exists())
        });

    SelinuxCapability {
        status,
        restorecon_available,
    }
}

fn probe_sysctl(cfg: &AppConfig, ops: &dyn SystemOps) -> SysctlCapabilities {
    let mut keys_to_check: BTreeSet<String> = ALLOWED_SYSCTL_EXACT
        .iter()
        .map(|k| (*k).to_string())
        .collect();

    let loader = build_loader(cfg);
    if let Ok(profiles) = loader.list_profiles() {
        for name in profiles {
            if let Ok((prof, _, _)) = loader.load_resolved(&name) {
                keys_to_check.extend(prof.kernel.sysctl.keys().cloned());
            }
        }
    }

    let mut supported_keys = Vec::new();
    let mut unsupported_keys = Vec::new();
    let mut locked_keys = Vec::new();

    for key in keys_to_check {
        match ops.read_proc_sys(&key) {
            Some(val) => {
                if is_currently_locked(&key, &val) {
                    locked_keys.push(LockedSysctlInfo {
                        key: key.clone(),
                        value: val,
                        note: "One-way kernel lock active until reboot".to_string(),
                    });
                }
                supported_keys.push(key);
            }
            None => {
                unsupported_keys.push(key);
            }
        }
    }

    let proc_sys_writable = if cfg.dry_run_mode {
        true
    } else {
        fs::metadata("/proc/sys/kernel/kptr_restrict")
            .map(|m| !m.permissions().readonly() && (m.permissions().mode() & 0o200 != 0))
            .unwrap_or(false)
            && fs::OpenOptions::new()
                .write(true)
                .open("/proc/sys/kernel/kptr_restrict")
                .is_ok()
    };

    SysctlCapabilities {
        proc_sys_writable,
        supported_keys,
        unsupported_keys,
        locked_keys,
    }
}

fn is_currently_locked(key: &str, value: &str) -> bool {
    let parsed = value.trim().parse::<i64>().ok();
    match (key, parsed) {
        ("kernel.unprivileged_bpf_disabled", Some(1))
        | ("kernel.kexec_load_disabled", Some(1))
        | ("kernel.modules_disabled", Some(1))
        | ("kernel.yama.ptrace_scope", Some(3)) => true,
        ("vm.memfd_noexec", Some(v)) if v >= 1 => true,
        _ => false,
    }
}

pub fn inspect_cmdline_security_flags(cmdline: &str) -> Vec<(&'static str, &'static str)> {
    let mut findings = Vec::new();
    for token in cmdline.split_whitespace() {
        let finding = match token {
            "mitigations=off" => Some((
                "mitigations=off",
                "Kernel cmdline disables all CPU speculative execution mitigations",
            )),
            "selinux=0" => Some((
                "selinux=0",
                "Kernel cmdline completely disables SELinux Mandatory Access Control",
            )),
            "enforcing=0" => Some((
                "enforcing=0",
                "Kernel cmdline forces SELinux into non-enforcing permissive mode",
            )),
            "lockdown=none" => Some((
                "lockdown=none",
                "Kernel cmdline disables kernel lockdown integrity/confidentiality protection",
            )),
            "nopti" | "pti=off" => Some((
                "nopti",
                "Kernel cmdline disables Page Table Isolation (PTI) against Meltdown",
            )),
            "nospectre_v1" => Some((
                "nospectre_v1",
                "Kernel cmdline disables Spectre v1 bounds-check bypass mitigations",
            )),
            "nospectre_v2" | "spectre_v2=off" => Some((
                "nospectre_v2",
                "Kernel cmdline disables Spectre v2 branch target injection mitigations",
            )),
            "mds=off" => Some((
                "mds=off",
                "Kernel cmdline disables Microarchitectural Data Sampling (MDS) mitigations",
            )),
            "tsx_async_abort=off" => Some((
                "tsx_async_abort=off",
                "Kernel cmdline disables Intel TSX Async Abort mitigations",
            )),
            "retbleed=off" => Some((
                "retbleed=off",
                "Kernel cmdline disables Retbleed speculative execution mitigations",
            )),
            "gather_data_sampling=off" => Some((
                "gather_data_sampling=off",
                "Kernel cmdline disables Gather Data Sampling (Downfall) mitigations",
            )),
            "intel_iommu=off" | "amd_iommu=off" | "iommu=off" => Some((
                "iommu=off",
                "Kernel cmdline disables IOMMU hardware DMA isolation",
            )),
            _ => None,
        };
        if let Some(item) = finding {
            if !findings.contains(&item) {
                findings.push(item);
            }
        }
    }
    findings
}

fn probe_boot_firmware(
    ops: &dyn SystemOps,
    warnings: &mut Vec<String>,
) -> BootFirmwareCapabilities {
    let secure_boot = ops.secure_boot_enabled();
    let uefi = ops.uefi_booted() || secure_boot.is_some();
    let tpm_version = ops.tpm_version();
    let tpm_present = ops.tpm_present() || tpm_version.is_some();
    let lockdown_mode = ops.kernel_lockdown_mode();
    let iommu_enabled = ops.iommu_enabled();
    let cmdline = ops.kernel_cmdline();
    let iommu_passthrough = cmdline
        .as_deref()
        .is_some_and(cmdline_has_iommu_passthrough);

    let mut cmdline_warnings = Vec::new();
    if let Some(ref cmd) = cmdline {
        for (_flag, desc) in inspect_cmdline_security_flags(cmd) {
            cmdline_warnings.push(desc.to_string());
            warnings.push(desc.to_string());
        }
    }
    if iommu_enabled == Some(true) && iommu_passthrough {
        warnings.push(
            "Kernel cmdline sets iommu=pt (DMA passthrough enabled by default for devices)."
                .to_string(),
        );
    }

    let vulns = ops.cpu_vulnerabilities();
    let cpu_vulnerabilities_total = vulns.len();
    let mut vulnerable_cpu_mitigations = Vec::new();
    for (name, status) in &vulns {
        if is_cpu_vulnerability_unmitigated(status) {
            vulnerable_cpu_mitigations.push(format!("{}: {}", name, status.trim()));
        }
    }
    if !vulnerable_cpu_mitigations.is_empty() {
        warnings.push(format!(
            "{} CPU vulnerability mitigation(s) report Vulnerable: {}",
            vulnerable_cpu_mitigations.len(),
            vulnerable_cpu_mitigations.join("; ")
        ));
    }

    BootFirmwareCapabilities {
        uefi,
        secure_boot,
        tpm_present,
        tpm_version,
        lockdown_mode,
        iommu_enabled,
        iommu_passthrough,
        cmdline,
        cmdline_warnings,
        cpu_vulnerabilities_total,
        vulnerable_cpu_mitigations,
    }
}

#[cfg(test)]
mod tests {
    use super::is_currently_locked;

    #[test]
    fn locked_sysctl_detection_handles_numeric_forms_and_memfd_noexec() {
        assert!(is_currently_locked("kernel.kexec_load_disabled", "1"));
        assert!(is_currently_locked("kernel.kexec_load_disabled", "01"));
        assert!(is_currently_locked("kernel.yama.ptrace_scope", " 3 "));
        assert!(is_currently_locked("vm.memfd_noexec", "1"));
        assert!(is_currently_locked("vm.memfd_noexec", "2"));
        assert!(is_currently_locked("vm.memfd_noexec", "02"));
        assert!(!is_currently_locked("vm.memfd_noexec", "0"));
        assert!(!is_currently_locked("kernel.yama.ptrace_scope", "2"));
    }
}
