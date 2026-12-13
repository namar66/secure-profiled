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
pub struct SystemCapabilities {
    pub kernel_release: String,
    pub dry_run_mode: bool,
    pub selinux: SelinuxCapability,
    pub polkit: ServiceCapability,
    pub firewalld: ServiceCapability,
    pub resolved: ServiceCapability,
    pub sysctl: SysctlCapabilities,
    pub warnings: Vec<String>,
}

impl SystemCapabilities {
    pub async fn probe(cfg: &AppConfig) -> Self {
        Self::probe_with_ops(cfg, &LiveSystemOps).await
    }

    pub async fn probe_with_ops(cfg: &AppConfig, ops: &dyn SystemOps) -> Self {
        let mut warnings = Vec::new();
        let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        let selinux = probe_selinux();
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

fn probe_selinux() -> SelinuxCapability {
    let status = match fs::read_to_string("/sys/fs/selinux/enforce") {
        Ok(val) if val.trim() == "1" => "enforcing".to_string(),
        Ok(_) => "permissive".to_string(),
        Err(_) if Path::new("/sys/fs/selinux").exists() => "permissive".to_string(),
        Err(_) => "disabled".to_string(),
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
    matches!(
        (key, value),
        ("kernel.unprivileged_bpf_disabled", "1")
            | ("kernel.kexec_load_disabled", "1")
            | ("kernel.modules_disabled", "1")
            | ("kernel.yama.ptrace_scope", "3")
    )
}
