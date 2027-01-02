mod firmware;
mod proc_net;

pub use crate::ports::ListeningPort;
pub use firmware::{parse_lockdown_mode, parse_secure_boot_efivar_bytes};
pub use proc_net::trusted_system_exe_basename;
use proc_net::{
    decode_proc_net_addr, map_socket_inodes_to_processes, read_ip_local_port_range,
    read_proc_tcp_table, should_suppress_ephemeral_udp, socket_owner_display, socket_owner_unknown,
    ssh_server_listen_ports, tcp_tables_unreadable, unknown_owner_listen_ports,
    verified_ssh_session_socket, ProcTcpTable,
};

use crate::system_command;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::lookup_host;
use tokio::process::Command;
use tracing::warn;
use zbus::{proxy, Connection, OwnedObjectPath};

const SYSTEMCTL_TIMEOUT_SECS: u64 = 15;

#[proxy(
    interface = "org.fedoraproject.FirewallD1",
    default_service = "org.fedoraproject.FirewallD1",
    default_path = "/org/fedoraproject/FirewallD1"
)]
trait FirewallD {
    #[zbus(name = "getDefaultZone")]
    fn get_default_zone(&self) -> zbus::Result<String>;

    #[zbus(name = "setDefaultZone")]
    fn set_default_zone(&self, zone: &str) -> zbus::Result<()>;

    #[zbus(name = "getZones")]
    fn get_zones(&self) -> zbus::Result<Vec<String>>;
}

#[proxy(
    interface = "org.fedoraproject.FirewallD1.zone",
    default_service = "org.fedoraproject.FirewallD1",
    default_path = "/org/fedoraproject/FirewallD1"
)]
trait FirewallDZone {
    #[zbus(name = "addService")]
    fn add_service(&self, zone: &str, service: &str, timeout: u32) -> zbus::Result<String>;

    #[zbus(name = "removeService")]
    fn remove_service(&self, zone: &str, service: &str) -> zbus::Result<String>;

    #[zbus(name = "getServices")]
    fn get_services(&self, zone: &str) -> zbus::Result<Vec<String>>;

    #[zbus(name = "addPort")]
    fn add_port(
        &self,
        zone: &str,
        port: &str,
        protocol: &str,
        timeout: i32,
    ) -> zbus::Result<String>;

    #[zbus(name = "removePort")]
    fn remove_port(&self, zone: &str, port: &str, protocol: &str) -> zbus::Result<String>;

    /// Runtime `org.fedoraproject.FirewallD1.zone.getPorts(s)` returns `aas`
    /// (array of `[port, protocol]` string arrays) per `firewalld.dbus(5)` and
    /// `firewall/server/firewalld.py`, unlike permanent `config.zone.getPorts()` (`a(ss)`).
    #[zbus(name = "getPorts")]
    fn get_ports(&self, zone: &str) -> zbus::Result<Vec<Vec<String>>>;
}

#[proxy(
    interface = "org.fedoraproject.FirewallD1.config",
    default_service = "org.fedoraproject.FirewallD1",
    default_path = "/org/fedoraproject/FirewallD1/config"
)]
trait FirewallDConfig {
    #[zbus(name = "getZoneByName")]
    fn get_zone_by_name(&self, zone: &str) -> zbus::Result<OwnedObjectPath>;
}

#[proxy(
    interface = "org.fedoraproject.FirewallD1.config.zone",
    default_service = "org.fedoraproject.FirewallD1"
)]
trait FirewallDConfigZone {
    #[zbus(name = "addService")]
    fn add_service(&self, service: &str) -> zbus::Result<()>;

    #[zbus(name = "removeService")]
    fn remove_service(&self, service: &str) -> zbus::Result<()>;

    #[zbus(name = "getServices")]
    fn get_services(&self) -> zbus::Result<Vec<String>>;

    #[zbus(name = "addPort")]
    fn add_port(&self, port: &str, protocol: &str) -> zbus::Result<()>;

    #[zbus(name = "removePort")]
    fn remove_port(&self, port: &str, protocol: &str) -> zbus::Result<()>;

    /// Permanent `org.fedoraproject.FirewallD1.config.zone.getPorts()` returns `a(ss)`
    /// (array of `(port, protocol)` structs) per `firewalld.dbus(5)` and
    /// `firewall/server/config_zone.py`.
    #[zbus(name = "getPorts")]
    fn get_ports(&self) -> zbus::Result<Vec<(String, String)>>;
}

#[proxy(
    interface = "org.freedesktop.resolve1.Manager",
    default_service = "org.freedesktop.resolve1",
    default_path = "/org/freedesktop/resolve1"
)]
trait AuditResolvedManager {
    #[zbus(property, name = "DNSSEC")]
    fn dnssec(&self) -> zbus::Result<String>;

    #[zbus(property, name = "DNSOverTLS")]
    fn dns_over_tls(&self) -> zbus::Result<String>;

    #[zbus(property, name = "LLMNR")]
    fn llmnr(&self) -> zbus::Result<String>;

    #[zbus(property, name = "MulticastDNS")]
    fn multicast_dns(&self) -> zbus::Result<String>;

    #[zbus(name = "ResolveHostname")]
    fn resolve_hostname(
        &self,
        ifindex: i32,
        name: &str,
        family: i32,
        flags: u64,
    ) -> zbus::Result<(Vec<(i32, i32, Vec<u8>)>, String, u64)>;
}

/// Narrow OS/D-Bus adapter separating pure orchestration logic from host side effects.
#[async_trait]
pub trait SystemOps: Send + Sync {
    // Kernel /proc/sys
    fn read_proc_sys(&self, key: &str) -> Option<String>;
    fn write_proc_sys(&self, key: &str, value: &str) -> Result<()>;
    fn network_interfaces(&self) -> Result<Vec<String>>;

    fn read_ipv4_interface_sysctl(
        &self,
        interface: &str,
        parameter: &str,
    ) -> Result<Option<String>> {
        Ok(self.read_proc_sys(&format!("net.ipv4.conf.{interface}.{parameter}")))
    }

    fn write_ipv4_interface_sysctl(
        &self,
        interface: &str,
        parameter: &str,
        value: &str,
    ) -> Result<()> {
        self.write_proc_sys(&format!("net.ipv4.conf.{interface}.{parameter}"), value)
    }

    /// Vendor `sysctl.d` directories (lowest precedence, after `/etc` and `/run`).
    /// Part of the host abstraction so audits are hermetic under test doubles.
    fn vendor_sysctl_dirs(&self) -> Vec<PathBuf> {
        [
            "/usr/local/lib/sysctl.d",
            "/usr/lib/sysctl.d",
            "/lib/sysctl.d",
        ]
        .iter()
        .map(PathBuf::from)
        .collect()
    }

    // Systemd & SELinux
    fn selinux_enforce(&self) -> Result<Option<String>> {
        let enforce_path = Path::new("/sys/fs/selinux/enforce");
        if enforce_path.exists() {
            Ok(Some(fs::read_to_string(enforce_path)?.trim().to_string()))
        } else {
            Ok(None)
        }
    }
    async fn is_unit_active(&self, unit: &str) -> bool;
    async fn run_systemctl(&self, args: &[&str]) -> Result<()>;
    async fn restorecon(&self, path: &Path);
    async fn analyze_unit_security_json(&self, unit: &str) -> Result<String>;
    async fn analyze_unit_security_score(&self, _unit: &str) -> Result<Option<f64>> {
        Ok(None)
    }
    async fn query_unit_properties(
        &self,
        unit: &str,
        props: &[&str],
    ) -> Result<HashMap<String, String>>;
    async fn run_probe_command(&self, cmd: &str) -> Result<()>;

    // systemd-resolved D-Bus properties
    async fn resolved_live_properties(&self) -> HashMap<String, String>;

    // Post-apply connectivity & DNS health checks
    async fn has_default_route(&self) -> Result<bool>;
    async fn resolve_dns_host(&self, host: &str) -> Result<()>;

    // Management access detection (anti-lockout safeguard for SSH & Cockpit)
    async fn has_active_remote_ssh_session(&self) -> bool;
    async fn is_tcp_port_listening(&self, port: u16) -> bool;
    async fn has_ssh_listener(&self) -> bool {
        self.is_tcp_port_listening(22).await
    }
    /// Verified host-root SSH server TCP listening ports (from PR-1S `ssh_server_listen_ports`).
    /// Never includes unknown/unreadable or non-root sockets.
    async fn verified_ssh_listen_ports(&self) -> Vec<u16> {
        Vec::new()
    }
    async fn listening_ports(&self) -> Vec<ListeningPort>;

    // Boot, firmware & CPU mitigation inspection (read-only)
    fn uefi_booted(&self) -> bool {
        self.secure_boot_enabled().is_some()
    }
    fn secure_boot_enabled(&self) -> Option<bool> {
        None
    }
    fn tpm_present(&self) -> bool {
        self.tpm_version().is_some()
    }
    fn tpm_version(&self) -> Option<String> {
        None
    }
    fn kernel_lockdown_mode(&self) -> Option<String> {
        None
    }
    fn kernel_cmdline(&self) -> Option<String> {
        None
    }
    fn iommu_enabled(&self) -> Option<bool> {
        None
    }
    fn cpu_vulnerabilities(&self) -> std::collections::BTreeMap<String, String> {
        std::collections::BTreeMap::new()
    }

    // firewalld runtime & permanent D-Bus operations
    async fn firewalld_zones(&self) -> Result<Vec<String>>;
    async fn firewalld_default_zone(&self) -> Result<String>;
    async fn firewalld_set_default_zone(&self, zone: &str) -> Result<()>;
    async fn firewalld_runtime_services(&self, zone: &str) -> Result<Vec<String>>;
    async fn firewalld_add_runtime_service(
        &self,
        zone: &str,
        service: &str,
        timeout: u32,
    ) -> Result<()>;
    async fn firewalld_remove_runtime_service(&self, zone: &str, service: &str) -> Result<()>;
    async fn firewalld_permanent_services(&self, zone: &str) -> Result<Vec<String>>;
    async fn firewalld_add_permanent_service(&self, zone: &str, service: &str) -> Result<()>;
    async fn firewalld_remove_permanent_service(&self, zone: &str, service: &str) -> Result<()>;
    async fn firewalld_runtime_ports(&self, _zone: &str) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    async fn firewalld_add_runtime_port(
        &self,
        _zone: &str,
        _port: &str,
        _protocol: &str,
        _timeout: i32,
    ) -> Result<()> {
        Ok(())
    }
    async fn firewalld_remove_runtime_port(
        &self,
        _zone: &str,
        _port: &str,
        _protocol: &str,
    ) -> Result<()> {
        Ok(())
    }
    async fn firewalld_permanent_ports(&self, _zone: &str) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    async fn firewalld_add_permanent_port(
        &self,
        _zone: &str,
        _port: &str,
        _protocol: &str,
    ) -> Result<()> {
        Ok(())
    }
    async fn firewalld_remove_permanent_port(
        &self,
        _zone: &str,
        _port: &str,
        _protocol: &str,
    ) -> Result<()> {
        Ok(())
    }
}

/// Production implementation talking to `/proc/sys`, `systemctl`, `restorecon`, and system D-Bus.
#[derive(Default)]
pub struct LiveSystemOps {
    systemctl_binary: Option<PathBuf>,
}

impl LiveSystemOps {
    pub fn with_systemctl_binary(binary: PathBuf) -> Self {
        Self {
            systemctl_binary: Some(binary),
        }
    }

    fn systemctl(&self) -> Result<PathBuf> {
        match &self.systemctl_binary {
            Some(binary) if binary.is_absolute() && binary.is_file() => Ok(binary.clone()),
            Some(binary) => bail!(
                "Configured systemctl binary '{}' must be an absolute file",
                binary.display()
            ),
            None => system_command::binary("systemctl"),
        }
    }
}

fn read_sysctl_path(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(content) => Ok(Some(
            content.split_whitespace().collect::<Vec<_>>().join(" "),
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("Failed reading sysctl path '{}'", path.display()))
        }
    }
}

fn write_sysctl_path(path: &Path, key: &str, value: &str) -> Result<()> {
    fs::write(path, format!("{}\n", value))
        .with_context(|| format!("Failed writing {}={} to {}", key, value, path.display()))?;
    let normalized_target = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let verify = read_sysctl_path(path)?
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "Sysctl '{}' disappeared during read-back at {}",
                    key,
                    path.display()
                ),
            )
        })
        .with_context(|| format!("Failed reading back sysctl '{}' at {}", key, path.display()))?;
    if verify != normalized_target {
        bail!(
            "Verification failed for sysctl '{}': wrote '{}', read back '{}'",
            key,
            normalized_target,
            verify
        );
    }
    Ok(())
}

fn validate_ipv4_interface_parameter(interface: &str, parameter: &str) -> Result<()> {
    if interface.is_empty() || matches!(interface, "." | "..") || interface.contains(['/', '\0']) {
        bail!("Unsafe network interface name '{}'", interface);
    }
    if parameter.is_empty() || matches!(parameter, "." | "..") || parameter.contains(['/', '\0']) {
        bail!("Unsafe IPv4 interface sysctl parameter '{}'", parameter);
    }
    Ok(())
}

/// Splits `net.ipv4.conf.<interface>.<parameter>` from the right so interface
/// names containing dots (for example VLAN `eth0.100`) remain one component.
pub(crate) fn parse_ipv4_conf_key(key: &str) -> Result<Option<(&str, &str)>> {
    let Some(rest) = key.strip_prefix("net.ipv4.conf.") else {
        return Ok(None);
    };
    let Some((interface, parameter)) = rest.rsplit_once('.') else {
        return Ok(None);
    };
    validate_ipv4_interface_parameter(interface, parameter)?;
    Ok(Some((interface, parameter)))
}

fn ipv4_interface_sysctl_path(interface: &str, parameter: &str) -> Result<PathBuf> {
    validate_ipv4_interface_parameter(interface, parameter)?;
    Ok(Path::new("/proc/sys/net/ipv4/conf")
        .join(interface)
        .join(parameter))
}

fn proc_sys_path(key: &str) -> Result<PathBuf> {
    if let Some((interface, parameter)) = parse_ipv4_conf_key(key)? {
        return ipv4_interface_sysctl_path(interface, parameter);
    }
    Ok(Path::new("/proc/sys").join(key.replace('.', "/")))
}

#[async_trait]
impl SystemOps for LiveSystemOps {
    fn read_proc_sys(&self, key: &str) -> Option<String> {
        let path = proc_sys_path(key).ok()?;
        read_sysctl_path(&path).ok().flatten()
    }

    fn write_proc_sys(&self, key: &str, value: &str) -> Result<()> {
        write_sysctl_path(&proc_sys_path(key)?, key, value)
    }

    fn network_interfaces(&self) -> Result<Vec<String>> {
        let entries = fs::read_dir("/sys/class/net")
            .with_context(|| "Failed reading /sys/class/net for per-interface sysctls")?;
        let mut interfaces = Vec::new();
        for entry in entries {
            let entry = entry.with_context(|| "Failed reading a /sys/class/net entry")?;
            let name = entry.file_name();
            let interface = name.into_string().map_err(|name| {
                anyhow::anyhow!("Network interface name is not valid UTF-8: {:?}", name)
            })?;
            interfaces.push(interface);
        }
        interfaces.sort();
        interfaces.dedup();
        Ok(interfaces)
    }

    fn read_ipv4_interface_sysctl(
        &self,
        interface: &str,
        parameter: &str,
    ) -> Result<Option<String>> {
        read_sysctl_path(&ipv4_interface_sysctl_path(interface, parameter)?)
    }

    fn write_ipv4_interface_sysctl(
        &self,
        interface: &str,
        parameter: &str,
        value: &str,
    ) -> Result<()> {
        let key = format!("net.ipv4.conf.{interface}.{parameter}");
        write_sysctl_path(
            &ipv4_interface_sysctl_path(interface, parameter)?,
            &key,
            value,
        )
    }

    async fn is_unit_active(&self, unit: &str) -> bool {
        let Ok(binary) = self.systemctl() else {
            return false;
        };
        let Ok(mut child) = Command::new(binary)
            .args(["is-active", "--quiet", unit])
            .kill_on_drop(true)
            .spawn()
        else {
            return false;
        };
        tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .ok()
            .and_then(std::result::Result::ok)
            .is_some_and(|st| st.success())
    }

    async fn run_systemctl(&self, args: &[&str]) -> Result<()> {
        let binary = self.systemctl()?;
        let label = args.join(" ");
        let mut child = Command::new(binary)
            .args(args)
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("Failed spawning systemctl for {}", label))?;

        let status =
            tokio::time::timeout(Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS), child.wait())
                .await
                .with_context(|| {
                    format!(
                        "Timed out after {}s waiting for systemctl {}",
                        SYSTEMCTL_TIMEOUT_SECS, label
                    )
                })??;

        if !status.success() {
            bail!("systemctl {} exited with status {}", label, status);
        }
        Ok(())
    }

    async fn restorecon(&self, path: &Path) {
        if !Path::new("/sys/fs/selinux/enforce").exists() {
            return;
        }
        let binary = match system_command::binary("restorecon") {
            Ok(binary) => binary,
            Err(e) => {
                warn!("Failed locating restorecon: {}", e);
                return;
            }
        };
        match tokio::time::timeout(
            Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
            Command::new(binary)
                .arg("-F")
                .arg("--")
                .arg(path)
                .kill_on_drop(true)
                .status(),
        )
        .await
        {
            Ok(Ok(status)) if !status.success() => {
                warn!(
                    "restorecon -F {} exited with non-zero status {}",
                    path.display(),
                    status
                );
            }
            Ok(Err(e)) => {
                warn!("Failed running restorecon -F {}: {}", path.display(), e);
            }
            Err(_) => {
                warn!(
                    "Timed out running restorecon -F {} after {}s",
                    path.display(),
                    SYSTEMCTL_TIMEOUT_SECS
                );
            }
            Ok(Ok(_)) => {}
        }
    }

    async fn analyze_unit_security_json(&self, unit: &str) -> Result<String> {
        let binary = system_command::binary("systemd-analyze")?;
        let output = tokio::time::timeout(
            Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
            Command::new(binary)
                .args(["security", "--json=short", unit])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .with_context(|| format!("Timed out running systemd-analyze security for '{}'", unit))?
        .with_context(|| format!("Failed spawning systemd-analyze security for '{}'", unit))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "systemd-analyze security {} failed ({}): {}",
                unit,
                output.status,
                stderr.trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    async fn analyze_unit_security_score(&self, unit: &str) -> Result<Option<f64>> {
        let binary = system_command::binary("systemd-analyze")?;
        let output = tokio::time::timeout(
            Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
            Command::new(binary)
                .args(["security", unit])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .with_context(|| format!("Timed out running systemd-analyze security for '{}'", unit))?
        .with_context(|| format!("Failed spawning systemd-analyze security for '{}'", unit))?;
        if !output.status.success() {
            return Ok(None);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines().rev() {
            if let Some((_, rest)) = line.split_once("Overall exposure level for ") {
                if let Some((_, after_colon)) = rest.split_once(':') {
                    if let Some(num_tok) = after_colon.split_whitespace().next() {
                        if let Ok(score) = num_tok.parse::<f64>() {
                            return Ok(Some(score));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    async fn query_unit_properties(
        &self,
        unit: &str,
        props: &[&str],
    ) -> Result<HashMap<String, String>> {
        let binary = self.systemctl()?;
        run_systemctl_show(
            &binary,
            Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
            unit,
            props,
        )
        .await
    }

    async fn run_probe_command(&self, cmd: &str) -> Result<()> {
        let binary = system_command::binary("sh")?;
        let output = tokio::time::timeout(
            Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
            Command::new(binary)
                .args(["-c", cmd])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .with_context(|| format!("Timed out running probe health command '{}'", cmd))?
        .with_context(|| format!("Failed spawning probe health command '{}'", cmd))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "Probe command '{}' failed ({}): {}",
                cmd,
                output.status,
                stderr.trim()
            );
        }
        Ok(())
    }

    async fn resolved_live_properties(&self) -> HashMap<String, String> {
        let mut props = HashMap::new();
        if let Ok(conn) = Connection::system().await {
            if let Ok(proxy) = AuditResolvedManagerProxy::new(&conn).await {
                if let Ok(v) = proxy.dnssec().await {
                    props.insert("DNSSEC".to_string(), v.trim().to_string());
                }
                if let Ok(v) = proxy.dns_over_tls().await {
                    props.insert("DNSOverTLS".to_string(), v.trim().to_string());
                }
                if let Ok(v) = proxy.llmnr().await {
                    props.insert("LLMNR".to_string(), v.trim().to_string());
                }
                if let Ok(v) = proxy.multicast_dns().await {
                    props.insert("MulticastDNS".to_string(), v.trim().to_string());
                }
            }
        }
        props
    }

    async fn has_default_route(&self) -> Result<bool> {
        let v4_raw = fs::read_to_string("/proc/net/route");
        let ipv4_route = v4_raw.as_ref().ok().is_some_and(|content| {
            content.lines().skip(1).any(|line| {
                let cols: Vec<_> = line.split_whitespace().collect();
                // Destination == 00000000, RTF_UP (0x1) set, and RTF_REJECT (0x0200) clear
                cols.len() >= 4
                    && cols[1] == "00000000"
                    && u32::from_str_radix(cols[3], 16)
                        .is_ok_and(|flags| (flags & 0x1) != 0 && (flags & 0x0200) == 0)
            })
        });
        if ipv4_route {
            return Ok(true);
        }

        let v6_raw = fs::read_to_string("/proc/net/ipv6_route");
        let ipv6_route = v6_raw.as_ref().ok().is_some_and(|content| {
            content.lines().any(|line| {
                let cols: Vec<_> = line.split_whitespace().collect();
                // dest == ::, prefix == 00, RTF_UP (0x1) set, and RTF_REJECT (0x0200) clear
                cols.len() >= 9
                    && cols[0] == "00000000000000000000000000000000"
                    && cols[1] == "00"
                    && u32::from_str_radix(cols[8], 16)
                        .is_ok_and(|flags| (flags & 0x1) != 0 && (flags & 0x0200) == 0)
            })
        });
        if v4_raw.is_err() && v6_raw.is_err() {
            bail!("Failed reading both /proc/net/route and /proc/net/ipv6_route");
        }
        Ok(ipv6_route)
    }

    async fn resolve_dns_host(&self, host: &str) -> Result<()> {
        // Prefer systemd-resolved over AF_UNIX D-Bus so health checks work under
        // RestrictAddressFamilies=AF_UNIX even when glibc NSS lacks nss-resolve.
        if self.is_unit_active("systemd-resolved.service").await {
            let conn = Connection::system()
                .await
                .with_context(|| "Failed connecting to system D-Bus for DNS health check")?;
            let proxy = AuditResolvedManagerProxy::new(&conn)
                .await
                .with_context(|| "Failed creating org.freedesktop.resolve1.Manager proxy")?;
            let (addrs, _canonical, _flags) = tokio::time::timeout(
                Duration::from_secs(5),
                proxy.resolve_hostname(0, host, 0, 0),
            )
            .await
            .with_context(|| format!("D-Bus DNS lookup timed out after 5s for '{}'", host))?
            .with_context(|| format!("D-Bus DNS lookup failed for '{}'", host))?;
            if addrs.is_empty() {
                bail!("D-Bus DNS lookup returned no addresses for '{}'", host);
            }
            return Ok(());
        }

        let target = format!("{}:443", host);
        let addrs = tokio::time::timeout(Duration::from_secs(5), lookup_host(&target))
            .await
            .with_context(|| format!("DNS lookup timed out after 5s for '{}'", host))?
            .with_context(|| format!("DNS lookup failed for '{}'", host))?;
        if addrs.count() == 0 {
            bail!("DNS lookup returned no addresses for '{}'", host);
        }
        Ok(())
    }

    async fn has_active_remote_ssh_session(&self) -> bool {
        let inode_procs = map_socket_inodes_to_processes();
        let server_ports = ssh_server_listen_ports(&inode_procs);
        let unknown_ports = unknown_owner_listen_ports(&inode_procs);
        let check_proc_tcp = |path: &str, is_v6: bool| -> bool {
            let content = match read_proc_tcp_table(path) {
                ProcTcpTable::Present(content) => content,
                // IPv6 disabled (ipv6.disable=1): there is nothing to inspect.
                ProcTcpTable::Absent if is_v6 => return false,
                // Cannot inspect the table: fail safe and protect SSH.
                ProcTcpTable::Absent | ProcTcpTable::Unreadable => return true,
            };
            content.lines().skip(1).any(|line| {
                let cols: Vec<_> = line.split_whitespace().collect();
                if cols.len() < 4 || cols[3] != "01" {
                    return false;
                }
                let Some((_, local_port_hex)) = cols[1].split_once(':') else {
                    return false;
                };
                let local_port = u16::from_str_radix(local_port_hex, 16).ok();
                let inode = cols.get(9).and_then(|v| v.parse::<u64>().ok());
                let socket_uid = cols.get(7).and_then(|v| v.parse::<u32>().ok());
                let proc_info = inode
                    .and_then(|ino| inode_procs.get(&ino))
                    .map(Vec::as_slice);
                // ESTABLISHED sockets may belong to OpenSSH's post-auth privsep child,
                // whose process UID is intentionally non-root. Do not use the strict LISTEN
                // check here; the session check still requires a root socket UID and verified
                // host executables in the host user namespace.
                let ssh_session_owned = verified_ssh_session_socket(proc_info, socket_uid);
                let owner_unknown = socket_owner_unknown(proc_info, socket_uid);
                let server_port = local_port.is_some_and(|p| p == 22 || server_ports.contains(&p));
                let Some((rem_ip_hex, _)) = cols[2].split_once(':') else {
                    return false;
                };
                let (_rem_addr, is_lo) = decode_proc_net_addr(rem_ip_hex, is_v6);
                if is_lo {
                    return false;
                }
                // An unattributable owner only counts for inbound connections, i.e. when the
                // local port is a non-loopback listener we could not attribute either.
                let unknown_inbound =
                    owner_unknown && local_port.is_some_and(|p| unknown_ports.contains(&p));
                server_port || ssh_session_owned || unknown_inbound
            })
        };
        check_proc_tcp("/proc/net/tcp", false) || check_proc_tcp("/proc/net/tcp6", true)
    }

    async fn is_tcp_port_listening(&self, port: u16) -> bool {
        self.listening_ports()
            .await
            .iter()
            .any(|p| p.protocol == "tcp" && p.port == port)
    }

    async fn has_ssh_listener(&self) -> bool {
        if self
            .listening_ports()
            .await
            .iter()
            .any(|p| p.protocol == "tcp" && p.port == 22)
        {
            return true;
        }
        let inode_procs = map_socket_inodes_to_processes();
        !ssh_server_listen_ports(&inode_procs).is_empty() || tcp_tables_unreadable()
    }

    async fn verified_ssh_listen_ports(&self) -> Vec<u16> {
        let inode_procs = map_socket_inodes_to_processes();
        let mut ports: Vec<u16> = ssh_server_listen_ports(&inode_procs).into_iter().collect();
        ports.sort_unstable();
        ports
    }

    async fn listening_ports(&self) -> Vec<ListeningPort> {
        let inode_procs = map_socket_inodes_to_processes();
        let (ephemeral_lo, ephemeral_hi) = read_ip_local_port_range();
        let mut out = Vec::new();
        for (path, proto, is_v6, listen_state) in [
            ("/proc/net/tcp", "tcp", false, "0A"),
            ("/proc/net/tcp6", "tcp", true, "0A"),
            ("/proc/net/udp", "udp", false, "07"),
            ("/proc/net/udp6", "udp", true, "07"),
        ] {
            let Ok(content) = fs::read_to_string(path) else {
                continue;
            };
            for line in content.lines().skip(1) {
                let cols: Vec<_> = line.split_whitespace().collect();
                if cols.len() < 10 || cols[3] != listen_state {
                    continue;
                }
                let Some((addr_hex, port_hex)) = cols[1].split_once(':') else {
                    continue;
                };
                let Ok(port) = u16::from_str_radix(port_hex, 16) else {
                    continue;
                };
                if port == 0 {
                    continue;
                }
                let (bind_addr, is_loopback) = decode_proc_net_addr(addr_hex, is_v6);
                let inode = cols[9].parse::<u64>().ok();
                let owners = inode
                    .and_then(|ino| inode_procs.get(&ino))
                    .map(Vec::as_slice);
                // Do not present a spoofable comm as a verified owner. In particular,
                // cross-namespace /app clients remain visible as unknown in GetPosture.
                let process = Some(socket_owner_display(owners));
                // Skip ephemeral UDP client sockets only when every owner has a verified
                // trusted executable basename from /proc/<pid>/exe (not spoofable comm).
                if proto == "udp"
                    && should_suppress_ephemeral_udp(owners, port, (ephemeral_lo, ephemeral_hi))
                {
                    continue;
                }
                out.push(ListeningPort {
                    protocol: proto.to_string(),
                    port,
                    bind_addr,
                    is_loopback,
                    process,
                });
            }
        }
        out.sort();
        out.dedup();
        out
    }

    fn uefi_booted(&self) -> bool {
        firmware::uefi_booted()
    }

    fn secure_boot_enabled(&self) -> Option<bool> {
        firmware::secure_boot_enabled()
    }

    fn tpm_present(&self) -> bool {
        firmware::tpm_present()
    }

    fn tpm_version(&self) -> Option<String> {
        firmware::tpm_version()
    }

    fn kernel_lockdown_mode(&self) -> Option<String> {
        firmware::kernel_lockdown_mode()
    }

    fn kernel_cmdline(&self) -> Option<String> {
        firmware::kernel_cmdline()
    }

    fn iommu_enabled(&self) -> Option<bool> {
        firmware::iommu_enabled()
    }

    fn cpu_vulnerabilities(&self) -> std::collections::BTreeMap<String, String> {
        let mut out = std::collections::BTreeMap::new();
        let Ok(entries) = fs::read_dir("/sys/devices/system/cpu/vulnerabilities") else {
            return out;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if let Ok(val) = fs::read_to_string(&path) {
                out.insert(name.to_string(), val.trim().to_string());
            }
        }
        out
    }

    async fn firewalld_zones(&self) -> Result<Vec<String>> {
        let conn = Connection::system().await?;
        let proxy = FirewallDProxy::new(&conn).await?;
        Ok(proxy.get_zones().await?)
    }

    async fn firewalld_default_zone(&self) -> Result<String> {
        let conn = Connection::system().await?;
        let proxy = FirewallDProxy::new(&conn).await?;
        Ok(proxy.get_default_zone().await?)
    }

    async fn firewalld_set_default_zone(&self, zone: &str) -> Result<()> {
        let conn = Connection::system().await?;
        let proxy = FirewallDProxy::new(&conn).await?;
        if let Err(first_err) = proxy.set_default_zone(zone).await {
            // If firewalld crashed mid-reload and unloaded its zones (`INVALID_ZONE`),
            // restart firewalld.service so zones are reloaded cleanly before retrying.
            if first_err.to_string().contains("INVALID_ZONE") {
                warn!("firewalld reported INVALID_ZONE while setting '{}'; restarting firewalld.service", zone);
                self.run_systemctl(&["restart", "firewalld.service"])
                    .await
                    .ok();
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
            if proxy.set_default_zone(zone).await.is_err() {
                let binary = system_command::binary("firewall-cmd")?;
                let status = tokio::time::timeout(
                    Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
                    Command::new(binary)
                        .arg(format!("--set-default-zone={}", zone))
                        .kill_on_drop(true)
                        .status(),
                )
                .await
                .with_context(|| {
                    format!(
                        "Timed out running firewall-cmd --set-default-zone={} after D-Bus error: {}",
                        zone, first_err
                    )
                })?
                .with_context(|| {
                    format!(
                        "Failed spawning firewall-cmd --set-default-zone={} after D-Bus error: {}",
                        zone, first_err
                    )
                })?;
                if !status.success() {
                    return Err(first_err).with_context(|| {
                        format!(
                            "firewall-cmd --set-default-zone={} also exited with {}",
                            zone, status
                        )
                    });
                }
            }
        }
        Ok(())
    }

    async fn firewalld_runtime_services(&self, zone: &str) -> Result<Vec<String>> {
        let conn = Connection::system().await?;
        let zone_proxy = FirewallDZoneProxy::new(&conn).await?;
        Ok(zone_proxy.get_services(zone).await?)
    }

    async fn firewalld_add_runtime_service(
        &self,
        zone: &str,
        service: &str,
        timeout: u32,
    ) -> Result<()> {
        let conn = Connection::system().await?;
        let zone_proxy = FirewallDZoneProxy::new(&conn).await?;
        zone_proxy.add_service(zone, service, timeout).await?;
        Ok(())
    }

    async fn firewalld_remove_runtime_service(&self, zone: &str, service: &str) -> Result<()> {
        let conn = Connection::system().await?;
        let zone_proxy = FirewallDZoneProxy::new(&conn).await?;
        zone_proxy.remove_service(zone, service).await?;
        Ok(())
    }

    async fn firewalld_permanent_services(&self, zone: &str) -> Result<Vec<String>> {
        let conn = Connection::system().await?;
        let cfg_proxy = FirewallDConfigProxy::new(&conn).await?;
        let zone_obj_path = cfg_proxy.get_zone_by_name(zone).await?;
        let cfg_zone_proxy = FirewallDConfigZoneProxy::builder(&conn)
            .path(zone_obj_path)
            .build()
            .await?;
        Ok(cfg_zone_proxy.get_services().await?)
    }

    async fn firewalld_add_permanent_service(&self, zone: &str, service: &str) -> Result<()> {
        let conn = Connection::system().await?;
        let cfg_proxy = FirewallDConfigProxy::new(&conn).await?;
        let zone_obj_path = cfg_proxy.get_zone_by_name(zone).await?;
        let cfg_zone_proxy = FirewallDConfigZoneProxy::builder(&conn)
            .path(zone_obj_path)
            .build()
            .await?;
        cfg_zone_proxy.add_service(service).await?;
        Ok(())
    }

    async fn firewalld_remove_permanent_service(&self, zone: &str, service: &str) -> Result<()> {
        let conn = Connection::system().await?;
        let cfg_proxy = FirewallDConfigProxy::new(&conn).await?;
        let zone_obj_path = cfg_proxy.get_zone_by_name(zone).await?;
        let cfg_zone_proxy = FirewallDConfigZoneProxy::builder(&conn)
            .path(zone_obj_path)
            .build()
            .await?;
        cfg_zone_proxy.remove_service(service).await?;
        Ok(())
    }

    async fn firewalld_runtime_ports(&self, zone: &str) -> Result<Vec<String>> {
        let conn = Connection::system().await?;
        let zone_proxy = FirewallDZoneProxy::new(&conn).await?;
        let raw = zone_proxy.get_ports(zone).await?;
        Ok(raw
            .into_iter()
            .filter_map(|pair| {
                if pair.len() == 2 {
                    Some(format!("{}/{}", pair[0], pair[1]))
                } else {
                    None
                }
            })
            .collect())
    }

    async fn firewalld_add_runtime_port(
        &self,
        zone: &str,
        port: &str,
        protocol: &str,
        timeout: i32,
    ) -> Result<()> {
        let conn = Connection::system().await?;
        let zone_proxy = FirewallDZoneProxy::new(&conn).await?;
        zone_proxy.add_port(zone, port, protocol, timeout).await?;
        Ok(())
    }

    async fn firewalld_remove_runtime_port(
        &self,
        zone: &str,
        port: &str,
        protocol: &str,
    ) -> Result<()> {
        let conn = Connection::system().await?;
        let zone_proxy = FirewallDZoneProxy::new(&conn).await?;
        zone_proxy.remove_port(zone, port, protocol).await?;
        Ok(())
    }

    async fn firewalld_permanent_ports(&self, zone: &str) -> Result<Vec<String>> {
        let conn = Connection::system().await?;
        let cfg_proxy = FirewallDConfigProxy::new(&conn).await?;
        let zone_obj_path = cfg_proxy.get_zone_by_name(zone).await?;
        let cfg_zone_proxy = FirewallDConfigZoneProxy::builder(&conn)
            .path(zone_obj_path)
            .build()
            .await?;
        let raw = cfg_zone_proxy.get_ports().await?;
        Ok(raw
            .into_iter()
            .map(|(port, proto)| format!("{}/{}", port, proto))
            .collect())
    }

    async fn firewalld_add_permanent_port(
        &self,
        zone: &str,
        port: &str,
        protocol: &str,
    ) -> Result<()> {
        let conn = Connection::system().await?;
        let cfg_proxy = FirewallDConfigProxy::new(&conn).await?;
        let zone_obj_path = cfg_proxy.get_zone_by_name(zone).await?;
        let cfg_zone_proxy = FirewallDConfigZoneProxy::builder(&conn)
            .path(zone_obj_path)
            .build()
            .await?;
        cfg_zone_proxy.add_port(port, protocol).await?;
        Ok(())
    }

    async fn firewalld_remove_permanent_port(
        &self,
        zone: &str,
        port: &str,
        protocol: &str,
    ) -> Result<()> {
        let conn = Connection::system().await?;
        let cfg_proxy = FirewallDConfigProxy::new(&conn).await?;
        let zone_obj_path = cfg_proxy.get_zone_by_name(zone).await?;
        let cfg_zone_proxy = FirewallDConfigZoneProxy::builder(&conn)
            .path(zone_obj_path)
            .build()
            .await?;
        cfg_zone_proxy.remove_port(port, protocol).await?;
        Ok(())
    }
}

#[cfg(test)]
mod ipv6_mapped_loopback_tests {
    use super::decode_proc_net_addr;
    use std::net::Ipv6Addr;

    fn encode_proc_v6(ip: Ipv6Addr) -> String {
        let octets = ip.octets();
        let mut hex = String::with_capacity(32);
        for chunk in octets.chunks(4) {
            let word = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            hex.push_str(&format!("{:08X}", word));
        }
        hex
    }

    #[test]
    fn ipv4_mapped_loopback_addresses_decode_as_loopback() {
        for literal in ["::ffff:127.0.0.1", "::ffff:127.0.0.53"] {
            let ip: Ipv6Addr = literal.parse().unwrap();
            let (decoded, is_lo) = decode_proc_net_addr(&encode_proc_v6(ip), true);
            assert_eq!(decoded, literal);
            assert!(is_lo, "{} must be classified as loopback", literal);
        }

        let ext: Ipv6Addr = "::ffff:192.0.2.10".parse().unwrap();
        let (_, is_lo_ext) = decode_proc_net_addr(&encode_proc_v6(ext), true);
        assert!(!is_lo_ext);
    }
}

#[cfg(test)]
mod ipv4_interface_sysctl_path_tests {
    use super::{ipv4_interface_sysctl_path, proc_sys_path};
    use std::path::PathBuf;

    #[test]
    fn interface_dots_are_preserved_as_path_components() {
        assert_eq!(
            ipv4_interface_sysctl_path("eth0.100", "log_martians").unwrap(),
            PathBuf::from("/proc/sys/net/ipv4/conf/eth0.100/log_martians")
        );
        assert_eq!(
            proc_sys_path("net.ipv4.conf.eth0.100.log_martians").unwrap(),
            PathBuf::from("/proc/sys/net/ipv4/conf/eth0.100/log_martians")
        );
        assert_eq!(
            proc_sys_path("net.ipv4.conf.all.log_martians").unwrap(),
            PathBuf::from("/proc/sys/net/ipv4/conf/all/log_martians")
        );
    }

    #[test]
    fn traversal_components_are_rejected() {
        assert!(ipv4_interface_sysctl_path("../eth0", "log_martians").is_err());
        assert!(ipv4_interface_sysctl_path("eth0", "../log_martians").is_err());
        assert!(ipv4_interface_sysctl_path("eth0/other", "log_martians").is_err());
        assert!(proc_sys_path("net.ipv4.conf.eth0/other.log_martians").is_err());
    }
}

async fn run_systemctl_show(
    binary: &Path,
    timeout: Duration,
    unit: &str,
    props: &[&str],
) -> Result<HashMap<String, String>> {
    let mut cmd = Command::new(binary);
    cmd.arg("show");
    for p in props {
        cmd.arg("-p").arg(p);
    }
    cmd.arg(unit).kill_on_drop(true);

    let output = tokio::time::timeout(timeout, cmd.output())
        .await
        .with_context(|| format!("Timed out querying properties for '{}'", unit))?
        .with_context(|| format!("Failed spawning systemctl show for '{}'", unit))?;
    if !output.status.success() {
        bail!(
            "systemctl show {} exited with status {}",
            unit,
            output.status
        );
    }
    let mut map = HashMap::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    Ok(map)
}

#[cfg(test)]
mod firewalld_and_systemctl_probe_tests {
    use super::run_systemctl_show;
    use std::path::Path;
    use std::time::Duration;
    use zbus::wire::{serialized::Context, to_bytes, Endian};
    use zbus::zvariant::Type;

    #[test]
    fn firewalld_port_dbus_signatures_match_firewalld_dbus_spec() {
        // firewalld.dbus(5):
        //   org.fedoraproject.FirewallD1.zone.getPorts(s: zone) -> aas
        //   org.fedoraproject.FirewallD1.config.zone.getPorts() -> a(ss)
        assert_eq!(<Vec<Vec<String>> as Type>::SIGNATURE, "aas");
        assert_eq!(<Vec<(String, String)> as Type>::SIGNATURE, "a(ss)");

        let ctxt = Context::new(Endian::Little, 0);

        let runtime_wire = vec![vec!["2222".to_string(), "tcp".to_string()]];
        let encoded_runtime = to_bytes(ctxt, &runtime_wire).unwrap();
        let (decoded_runtime, _): (Vec<Vec<String>>, _) = encoded_runtime.deserialize().unwrap();
        assert_eq!(decoded_runtime, runtime_wire);

        let permanent_wire = vec![("2222".to_string(), "tcp".to_string())];
        let encoded_permanent = to_bytes(ctxt, &permanent_wire).unwrap();
        let (decoded_permanent, _): (Vec<(String, String)>, _) =
            encoded_permanent.deserialize().unwrap();
        assert_eq!(decoded_permanent, permanent_wire);
    }

    #[tokio::test]
    async fn run_systemctl_show_fails_closed_on_spawn_nonzero_and_timeout() {
        let missing_err = run_systemctl_show(
            Path::new("/nonexistent/secure-profiled-systemctl-missing"),
            Duration::from_secs(1),
            "firewalld.service",
            &["LoadState", "ActiveState"],
        )
        .await
        .expect_err("missing systemctl binary must fail closed");
        assert!(missing_err.to_string().contains("Failed spawning"));

        let nonzero_err = run_systemctl_show(
            Path::new("/bin/false"),
            Duration::from_secs(1),
            "firewalld.service",
            &["LoadState", "ActiveState"],
        )
        .await
        .expect_err("non-zero systemctl show must fail closed");
        assert!(nonzero_err.to_string().contains("exited with status"));

        let timeout_err = run_systemctl_show(
            Path::new("/bin/sh"),
            Duration::from_millis(50),
            "firewalld.service",
            &["-c", "sleep 5"],
        )
        .await;
        // `/bin/sh show -p ...` exits non-zero immediately; use a real sleeping script for timeout.
        assert!(timeout_err.is_err());

        let tmp = tempfile::TempDir::new().unwrap();
        let slow_bin = tmp.path().join("slow-systemctl.sh");
        std::fs::write(&slow_bin, "#!/bin/sh\nsleep 5\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&slow_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let timed_out = run_systemctl_show(
            &slow_bin,
            Duration::from_millis(100),
            "firewalld.service",
            &["LoadState", "ActiveState"],
        )
        .await
        .expect_err("timed-out systemctl show must fail closed");
        assert!(timed_out.to_string().contains("Timed out"));
    }
}
