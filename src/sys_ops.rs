use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ListeningPort {
    pub protocol: String,
    pub port: u16,
    pub bind_addr: String,
    pub is_loopback: bool,
    pub process: Option<String>,
}

/// Narrow OS/D-Bus adapter separating pure orchestration logic from host side effects.
#[async_trait]
pub trait SystemOps: Send + Sync {
    // Kernel /proc/sys
    fn read_proc_sys(&self, key: &str) -> Option<String>;
    fn write_proc_sys(&self, key: &str, value: &str) -> Result<()>;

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
}

/// SSH *server* executables. The `ssh` client is deliberately not listed: an outgoing session
/// (or an `ssh -L` forward) is not remote administrative access to this host. OpenSSH >= 9.8
/// serves accepted connections from `sshd-session`/`sshd-auth`, not from `sshd` itself.
fn is_ssh_server_exe_name(name: &str) -> bool {
    let basename = name.rsplit('/').next().unwrap_or(name);
    matches!(
        basename,
        "sshd" | "sshd-session" | "sshd-auth" | "dropbear" | "dropbear_multi"
    )
}

/// Local TCP ports on which a (root-owned) SSH server executable is listening. Identity comes
/// from the trusted `/proc/<pid>/exe` basename only; `comm` can be set by any user with prctl.
fn ssh_server_listen_ports(
    inode_procs: &HashMap<u64, (String, Option<String>)>,
) -> std::collections::HashSet<u16> {
    let mut ports = std::collections::HashSet::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<_> = line.split_whitespace().collect();
            if cols.len() < 10 || cols[3] != "0A" {
                continue;
            }
            let Some((_, port_hex)) = cols[1].split_once(':') else {
                continue;
            };
            let Ok(port) = u16::from_str_radix(port_hex, 16) else {
                continue;
            };
            let server_owned = cols[9]
                .parse::<u64>()
                .ok()
                .and_then(|ino| inode_procs.get(&ino))
                .is_some_and(|(_, exe)| exe.as_deref().is_some_and(is_ssh_server_exe_name));
            if port != 0 && server_owned {
                ports.insert(port);
            }
        }
    }
    ports
}

enum ProcTcpTable {
    Present(String),
    /// The table does not exist (e.g. `/proc/net/tcp6` with `ipv6.disable=1`).
    Absent,
    /// The table exists but could not be read, so nothing can be said about it.
    Unreadable,
}

fn read_proc_tcp_table(path: &str) -> ProcTcpTable {
    match fs::read_to_string(path) {
        Ok(content) => ProcTcpTable::Present(content),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ProcTcpTable::Absent,
        Err(_) => ProcTcpTable::Unreadable,
    }
}

/// True when the TCP socket tables cannot be inspected, so SSH presence cannot be ruled out.
/// A missing IPv6 table is not a failure: the IPv6 stack is simply disabled.
fn tcp_tables_unreadable() -> bool {
    matches!(
        read_proc_tcp_table("/proc/net/tcp"),
        ProcTcpTable::Absent | ProcTcpTable::Unreadable
    ) || matches!(
        read_proc_tcp_table("/proc/net/tcp6"),
        ProcTcpTable::Unreadable
    )
}

struct TcpListenEntry {
    port: u16,
    loopback: bool,
    inode: Option<u64>,
}

/// Parses LISTEN (`0A`) rows of a `/proc/net/tcp*` table; rows with port 0 are skipped.
fn tcp_listen_entries(content: &str, is_v6: bool) -> Vec<TcpListenEntry> {
    let mut entries = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<_> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[3] != "0A" {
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
        let (_addr, loopback) = decode_proc_net_addr(addr_hex, is_v6);
        entries.push(TcpListenEntry {
            port,
            loopback,
            inode: cols.get(9).and_then(|v| v.parse::<u64>().ok()),
        });
    }
    entries
}

/// Non-loopback TCP listener ports whose owner could not be attributed to a trusted
/// executable (containers, untrusted install paths). An inbound connection to such a port may
/// be a remote SSH session served from an environment we cannot see into.
fn unknown_owner_listen_ports(
    inode_procs: &HashMap<u64, (String, Option<String>)>,
) -> std::collections::HashSet<u16> {
    let mut ports = std::collections::HashSet::new();
    for (path, is_v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let ProcTcpTable::Present(content) = read_proc_tcp_table(path) else {
            continue;
        };
        for entry in tcp_listen_entries(&content, is_v6) {
            if entry.loopback {
                continue;
            }
            let known = entry
                .inode
                .and_then(|ino| inode_procs.get(&ino))
                .is_some_and(|(_, exe)| exe.is_some());
            if !known {
                ports.insert(entry.port);
            }
        }
    }
    ports
}

/// Production implementation talking to `/proc/sys`, `systemctl`, `restorecon`, and system D-Bus.
pub struct LiveSystemOps;

#[async_trait]
impl SystemOps for LiveSystemOps {
    fn read_proc_sys(&self, key: &str) -> Option<String> {
        let proc_path = Path::new("/proc/sys").join(key.replace('.', "/"));
        fs::read_to_string(proc_path)
            .ok()
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
    }

    fn write_proc_sys(&self, key: &str, value: &str) -> Result<()> {
        let proc_path = Path::new("/proc/sys").join(key.replace('.', "/"));
        if !proc_path.exists() {
            bail!("Sysctl key '{}' does not exist in /proc/sys", key);
        }
        fs::write(&proc_path, format!("{}\n", value)).with_context(|| {
            format!(
                "Failed writing {}={} to {}",
                key,
                value,
                proc_path.display()
            )
        })?;
        let normalized_target = value.split_whitespace().collect::<Vec<_>>().join(" ");
        let verify = self.read_proc_sys(key).unwrap_or_default();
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

    async fn is_unit_active(&self, unit: &str) -> bool {
        let Ok(mut child) = Command::new("systemctl")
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
        let label = args.join(" ");
        let mut child = Command::new("systemctl")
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
        match tokio::time::timeout(
            Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
            Command::new("restorecon")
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
        let output = tokio::time::timeout(
            Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
            Command::new("systemd-analyze")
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
        let output = tokio::time::timeout(
            Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
            Command::new("systemd-analyze")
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
        let mut cmd = Command::new("systemctl");
        cmd.arg("show");
        for p in props {
            cmd.arg("-p").arg(p);
        }
        cmd.arg(unit).kill_on_drop(true);

        let output =
            tokio::time::timeout(Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS), cmd.output())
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

    async fn run_probe_command(&self, cmd: &str) -> Result<()> {
        let output = tokio::time::timeout(
            Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
            Command::new("sh")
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
                let proc_info = inode.and_then(|ino| inode_procs.get(&ino));
                let ssh_server_owned = proc_info
                    .is_some_and(|(_, exe)| exe.as_deref().is_some_and(is_ssh_server_exe_name));
                let owner_unknown =
                    proc_info.is_none() || proc_info.and_then(|(_, exe)| exe.as_deref()).is_none();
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
                server_port || ssh_server_owned || unknown_inbound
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
                let proc_info = inode.and_then(|ino| inode_procs.get(&ino));
                let process = proc_info.map(|(comm, _)| comm.clone());
                let exe_name = proc_info.and_then(|(_, exe)| exe.as_deref());
                // Skip ephemeral UDP client sockets owned by desktop browsers/clients (WebRTC/QUIC),
                // matching the real executable basename from /proc/<pid>/exe (not spoofable comm).
                if proto == "udp"
                    && port >= ephemeral_lo
                    && port <= ephemeral_hi
                    && exe_name.is_some_and(is_ephemeral_udp_client_proc)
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
        Path::new("/sys/firmware/efi").exists()
    }

    fn secure_boot_enabled(&self) -> Option<bool> {
        let efivars_dir = Path::new("/sys/firmware/efi/efivars");
        let canonical_sb = efivars_dir.join("SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
        let canonical_setup = efivars_dir.join("SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c");
        let sb_state = if let Ok(bytes) = fs::read(&canonical_sb) {
            parse_secure_boot_efivar_bytes(&bytes)
        } else {
            let entries = fs::read_dir(efivars_dir).ok()?;
            let mut found = None;
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_str().is_some_and(|n| n.starts_with("SecureBoot-")) {
                    if let Ok(bytes) = fs::read(entry.path()) {
                        if let Some(state) = parse_secure_boot_efivar_bytes(&bytes) {
                            found = Some(state);
                            break;
                        }
                    }
                }
            }
            found
        }?;
        if sb_state {
            if let Ok(setup_bytes) = fs::read(&canonical_setup) {
                if parse_secure_boot_efivar_bytes(&setup_bytes) == Some(true) {
                    return Some(false);
                }
            }
        }
        Some(sb_state)
    }

    fn tpm_present(&self) -> bool {
        ["/sys/class/tpm/tpm0", "/dev/tpmrm0", "/dev/tpm0"]
            .iter()
            .any(|p| Path::new(p).exists())
    }

    fn tpm_version(&self) -> Option<String> {
        if !self.tpm_present() {
            return None;
        }
        if let Ok(major) = fs::read_to_string("/sys/class/tpm/tpm0/tpm_version_major") {
            let trimmed = major.trim();
            if trimmed == "2" {
                return Some("2.0".to_string());
            }
            if trimmed == "1" {
                return Some("1.2".to_string());
            }
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        Some("unknown".to_string())
    }

    fn kernel_lockdown_mode(&self) -> Option<String> {
        let raw = fs::read_to_string("/sys/kernel/security/lockdown").ok()?;
        parse_lockdown_mode(&raw)
    }

    fn kernel_cmdline(&self) -> Option<String> {
        fs::read_to_string("/proc/cmdline")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn iommu_enabled(&self) -> Option<bool> {
        let groups_dir = Path::new("/sys/kernel/iommu_groups");
        if groups_dir.is_dir() {
            let has_groups = fs::read_dir(groups_dir)
                .ok()
                .is_some_and(|mut it| it.next().is_some());
            return Some(has_groups);
        }
        if let Some(cmd) = self.kernel_cmdline() {
            for tok in cmd.split_whitespace() {
                if matches!(tok, "intel_iommu=off" | "amd_iommu=off" | "iommu=off") {
                    return Some(false);
                }
            }
        }
        None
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
                let status = tokio::time::timeout(
                    Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
                    Command::new("firewall-cmd")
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
}

fn decode_proc_net_addr(hex: &str, is_v6: bool) -> (String, bool) {
    if !is_v6 {
        if let Ok(raw) = u32::from_str_radix(hex, 16) {
            let bytes = raw.to_ne_bytes();
            let ip = std::net::Ipv4Addr::from(bytes);
            return (ip.to_string(), ip.is_loopback());
        }
        return (hex.to_string(), false);
    }
    if hex.len() == 32 {
        let mut octets = [0u8; 16];
        let mut ok = true;
        for (word_idx, chunk) in hex.as_bytes().chunks(8).enumerate() {
            let Ok(s) = std::str::from_utf8(chunk) else {
                ok = false;
                break;
            };
            let Ok(word) = u32::from_str_radix(s, 16) else {
                ok = false;
                break;
            };
            let b = word.to_ne_bytes();
            octets[word_idx * 4..word_idx * 4 + 4].copy_from_slice(&b);
        }
        if ok {
            let ip = std::net::Ipv6Addr::from(octets);
            let is_lo = ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback());
            return (ip.to_string(), is_lo);
        }
    }
    (hex.to_string(), false)
}

fn map_socket_inodes_to_processes() -> HashMap<u64, (String, Option<String>)> {
    let mut map = HashMap::new();
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return map;
    };
    for entry in proc_entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let pid_dir = entry.path();
        let Ok(fd_entries) = fs::read_dir(pid_dir.join("fd")) else {
            continue;
        };
        let mut info_cache: Option<(String, Option<String>)> = None;
        for fd in fd_entries.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(target) = link.to_str() else {
                continue;
            };
            if let Some(ino_str) = target
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
            {
                if let Ok(ino) = ino_str.parse::<u64>() {
                    let proc_info = info_cache.get_or_insert_with(|| {
                        let comm = fs::read_to_string(pid_dir.join("comm"))
                            .map(|s| s.trim().to_string())
                            .unwrap_or_else(|_| format!("pid:{}", pid_str));
                        let exe_link = pid_dir.join("exe");
                        let exe_base = fs::read_link(&exe_link)
                            .ok()
                            .and_then(|p| trusted_system_exe_basename(&p, Some(&exe_link)));
                        (comm, exe_base)
                    });
                    map.insert(ino, proc_info.clone());
                }
            }
        }
    }
    map
}

fn read_ip_local_port_range() -> (u16, u16) {
    fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| {
            let mut nums = s.split_whitespace().filter_map(|t| t.parse::<u16>().ok());
            Some((nums.next()?, nums.next()?))
        })
        .unwrap_or((32768, 60999))
}

const TRUSTED_EXE_PREFIXES: [&str; 5] = ["/usr/", "/opt/", "/app/", "/snap/", "/var/lib/flatpak/"];

/// Returns the executable basename only when `exe_target` resides under a trusted system prefix
/// without `..` traversal and (when `exe_link` is provided) refers to a root-owned inode not
/// writable by group or others. Prevents user-controlled binaries like `~/bin/firefox` from
/// hiding UDP listeners from the posture report.
pub fn trusted_system_exe_basename(exe_target: &Path, exe_link: Option<&Path>) -> Option<String> {
    let raw = exe_target.to_str()?;
    let (full, is_deleted) = match raw.strip_suffix(" (deleted)") {
        Some(stripped) => (stripped, true),
        None => (raw, false),
    };
    let full_path = Path::new(full);
    if !full_path.is_absolute()
        || full_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || !TRUSTED_EXE_PREFIXES.iter().any(|pre| full.starts_with(pre))
    {
        return None;
    }
    if let Some(link) = exe_link {
        let meta = fs::metadata(link).ok()?;
        if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
            return None;
        }
        // If the path exists in the host mount namespace, ensure no symlink escapes the trusted
        // prefixes (container-private paths like Flatpak's `/app/...` are checked via inode above).
        if !is_deleted && full_path.exists() {
            let canon = fs::canonicalize(full_path).ok()?;
            let canon_str = canon.to_str()?;
            if !TRUSTED_EXE_PREFIXES
                .iter()
                .any(|pre| canon_str.starts_with(pre))
            {
                return None;
            }
        }
    }
    full_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)
}

fn is_ephemeral_udp_client_proc(comm: &str) -> bool {
    let lower = comm.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "firefox"
            | "firefox-bin"
            | "chromium"
            | "chrome"
            | "vivaldi-bin"
            | "brave"
            | "msedge"
            | "opera"
            | "epiphany"
            | "webprocess"
            | "webkitwebproces"
            | "isolated web co"
            | "socket process"
            | "steam"
            | "steamwebhelper"
            | "discord"
            | "telegram-deskto"
            | "thunderbird"
    )
}

pub fn parse_secure_boot_efivar_bytes(bytes: &[u8]) -> Option<bool> {
    // EFI variable payload in efivarfs starts with 4-byte attributes followed by 1-byte value
    if bytes.len() < 5 {
        return None;
    }
    Some(bytes[4] == 1)
}

pub fn parse_lockdown_mode(raw: &str) -> Option<String> {
    for token in raw.split_whitespace() {
        if let Some(inner) = token.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if !inner.is_empty() {
                return Some(inner.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod ipv6_mapped_loopback_tests {
    use super::{decode_proc_net_addr, parse_lockdown_mode, parse_secure_boot_efivar_bytes};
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

    #[test]
    fn parses_efivar_secure_boot_and_lockdown_modes() {
        // 4 bytes EFI attributes (0x00000006 LE) + 1 byte payload (1 = enabled, 0 = disabled)
        assert_eq!(parse_secure_boot_efivar_bytes(&[6, 0, 0, 0, 1]), Some(true));
        assert_eq!(
            parse_secure_boot_efivar_bytes(&[6, 0, 0, 0, 0]),
            Some(false)
        );
        assert_eq!(parse_secure_boot_efivar_bytes(&[6, 0, 0]), None);

        assert_eq!(
            parse_lockdown_mode("none [integrity] confidentiality\n").as_deref(),
            Some("integrity")
        );
        assert_eq!(
            parse_lockdown_mode("[none] integrity confidentiality").as_deref(),
            Some("none")
        );
        assert_eq!(parse_lockdown_mode(""), None);
    }
}

#[cfg(test)]
mod ssh_process_tests {
    use super::is_ssh_server_exe_name;

    #[test]
    fn detects_ssh_server_executables() {
        assert!(is_ssh_server_exe_name("sshd"));
        assert!(is_ssh_server_exe_name("/usr/sbin/sshd"));
        assert!(is_ssh_server_exe_name("sshd-session"));
        assert!(is_ssh_server_exe_name("/usr/libexec/openssh/sshd-auth"));
        assert!(is_ssh_server_exe_name("dropbear"));
        assert!(is_ssh_server_exe_name("dropbear_multi"));
    }

    #[test]
    fn ignores_ssh_clients_and_unrelated_processes() {
        assert!(!is_ssh_server_exe_name("ssh"));
        assert!(!is_ssh_server_exe_name("/usr/bin/ssh"));
        assert!(!is_ssh_server_exe_name("sshfs"));
        assert!(!is_ssh_server_exe_name("nginx"));
        assert!(!is_ssh_server_exe_name(""));
    }
}

#[cfg(test)]
mod tcp_table_tests {
    use super::tcp_listen_entries;

    const SAMPLE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 23456 1 0000000000000000 100 0 0 10 0\n   2: 0A00A8C0:C350 0100A8C0:0016 01 00000000:00000000 00:00000000 00000000  1000        0 34567 1 0000000000000000 20 4 30 10 -1\n   3: 00000000:0000 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 45678 1 0000000000000000 100 0 0 10 0\n";

    #[test]
    fn parses_only_listening_rows_with_nonzero_port() {
        let entries = tcp_listen_entries(SAMPLE, false);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].port, 22);
        assert!(!entries[0].loopback);
        assert_eq!(entries[0].inode, Some(12345));
        assert_eq!(entries[1].port, 631);
        assert!(entries[1].loopback);
    }

    #[test]
    fn established_outbound_rows_are_not_listeners() {
        let entries = tcp_listen_entries(SAMPLE, false);
        assert!(entries.iter().all(|e| e.port != 0xC350));
    }
}
