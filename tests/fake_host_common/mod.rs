//! In-memory `FakeHost` implementing `SystemOps` so real backend logic (`SysctlBackend`,
//! `FirewalldBackend`, `ResolvedBackend`, `SystemdUnitsBackend`) runs end-to-end without root,
//! `/proc/sys`, or system D-Bus.

use anyhow::{bail, Result};
use async_trait::async_trait;
use secure_profiled::sys_ops::{ListeningPort, SystemOps};
use secure_profiled::AppConfig;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

#[derive(Default)]
pub(crate) struct FakeHostState {
    /// Simulated `/proc/sys` keys. Missing keys behave as unsupported by the running kernel.
    pub(crate) proc_sys: BTreeMap<String, String>,
    pub(crate) network_interfaces: Vec<String>,
    /// Typed per-interface faults, keyed by `(interface, parameter)`. These keep the
    /// production NotFound-versus-other-I/O paths hermetic and distinguishable.
    pub(crate) interface_read_faults: BTreeMap<(String, String), std::io::ErrorKind>,
    pub(crate) interface_write_faults: BTreeMap<(String, String), std::io::ErrorKind>,
    pub(crate) interface_write_attempts: Vec<(String, String, String)>,
    pub(crate) proc_sys_write_attempts: Vec<(String, String)>,
    /// Keys that cannot be lowered at runtime once set to their one-way lock value.
    pub(crate) locked_sysctl: BTreeSet<String>,

    /// Systemd unit active flags (`firewalld.service`, `systemd-resolved.service`, ...).
    pub(crate) active_units: BTreeSet<String>,
    pub(crate) systemctl_calls: Vec<Vec<String>>,
    pub(crate) restorecon_calls: Vec<PathBuf>,

    pub(crate) run_root: PathBuf,
    pub(crate) etc_root: PathBuf,

    /// Live D-Bus properties exposed by `org.freedesktop.resolve1.Manager`.
    pub(crate) resolved_props: BTreeMap<String, String>,

    /// Simulated firewalld zones -> enabled services (runtime and permanent).
    pub(crate) fw_default_zone: String,
    /// Typed D-Bus faults returned by `firewalld_default_zone` before it starts succeeding
    /// again, in call order (TX-14 rollback retry tests). Stored as `zbus::Error` so tests
    /// inject the exact error shapes the real system bus produces; once the queue is
    /// drained the call succeeds unless `fw_default_zone_persistent_error` is set.
    pub(crate) fw_default_zone_error_script: VecDeque<zbus::Error>,
    /// When set, every `firewalld_default_zone` call keeps failing with a clone of this
    /// error after the script is drained (models a firewalld that never becomes ready).
    pub(crate) fw_default_zone_persistent_error: Option<zbus::Error>,
    pub(crate) fw_default_zone_calls: usize,
    pub(crate) fw_permanent_default_zone: String,
    pub(crate) fw_runtime_zones: BTreeMap<String, BTreeSet<String>>,
    pub(crate) fw_permanent_zones: BTreeMap<String, BTreeSet<String>>,
    pub(crate) fw_runtime_ports: BTreeMap<String, BTreeSet<String>>,
    pub(crate) fw_permanent_ports: BTreeMap<String, BTreeSet<String>>,
    /// Simulated default route and DNS resolution behavior for post-apply health checks.
    pub(crate) has_default_route: bool,
    pub(crate) dns_fails_when_dnssec_strict: bool,
    /// Simulated active remote SSH sessions and listening TCP ports.
    pub(crate) has_remote_ssh_session: bool,
    pub(crate) listening_ports: BTreeSet<u16>,
    /// Simulated verified host-root SSH listening ports (PR-1S / TX-02).
    pub(crate) verified_ssh_ports: BTreeSet<u16>,
    /// If set, `firewalld_add_runtime_service` returns an error for this service name.
    pub(crate) fail_fw_add_service: Option<String>,
    /// If set, `firewalld_add_runtime_port` returns an error for this `<port>/<proto>` spec.
    pub(crate) fail_fw_add_port: Option<String>,
    /// If set, `firewalld_add_permanent_service` returns an error for this service name.
    pub(crate) fail_fw_add_permanent: Option<String>,
    /// If set, `firewalld_add_permanent_port` returns an error for this `<port>/<proto>` spec.
    pub(crate) fail_fw_add_permanent_port: Option<String>,
    /// If set, `firewalld_remove_permanent_service` returns an error for this service name.
    pub(crate) fail_fw_remove_permanent: Option<String>,
    /// If set, `firewalld_remove_permanent_port` returns an error for this `<port>/<proto>` spec.
    pub(crate) fail_fw_remove_permanent_port: Option<String>,
    /// If set, `firewalld_set_default_zone` returns an error for this target zone.
    pub(crate) fail_fw_set_default_zone: Option<String>,
    /// Chronological trace of firewalld mutations to verify ordering (e.g. add_service before set_default_zone).
    pub(crate) fw_events: Vec<String>,
    /// Simulated vendor `sysctl.d` directory. `None` keeps tests independent of the real host's
    /// `/usr/lib/sysctl.d` (e.g. Debian/Ubuntu ship `99-protect-links.conf`).
    pub(crate) vendor_sysctl_dir: Option<PathBuf>,
    /// Simulated `systemd-analyze security --json=short <unit>` output.
    pub(crate) unit_security_json: BTreeMap<String, String>,
    /// Simulated `systemctl show` properties per unit.
    pub(crate) unit_properties: BTreeMap<String, BTreeMap<String, String>>,
    /// If set for a unit, `query_unit_properties(unit, ..)` returns this simulated error.
    pub(crate) fail_unit_queries: BTreeMap<String, String>,
    /// If set, simulated unit fails to start when `ProtectSystem=strict` is present in its drop-in.
    pub(crate) fail_unit_on_strict_protect_system: BTreeSet<String>,
    /// If set, `run_systemctl` fails when `args[0]` matches this subcommand.
    pub(crate) fail_systemctl_subcommand: Option<String>,
    /// Simulated UEFI Secure Boot state (`None` = non-UEFI / efivars unavailable).
    pub(crate) secure_boot: Option<bool>,
    /// Simulated TPM 2.0 device presence.
    pub(crate) tpm_present: bool,
    /// Simulated `/sys/kernel/security/lockdown` active mode (`none`, `integrity`, `confidentiality`).
    pub(crate) lockdown_mode: Option<String>,
    /// Simulated `/proc/cmdline`.
    pub(crate) kernel_cmdline: Option<String>,
    /// Simulated IOMMU DMA protection state.
    pub(crate) iommu_enabled: Option<bool>,
    /// Simulated `/sys/devices/system/cpu/vulnerabilities/*` map.
    pub(crate) cpu_vulnerabilities: BTreeMap<String, String>,
}

#[derive(Clone, Default)]
pub(crate) struct FakeHost {
    pub(crate) inner: Arc<Mutex<FakeHostState>>,
}

impl FakeHost {
    fn fedora_workstation() -> Self {
        let mut st = FakeHostState {
            fw_default_zone: "FedoraWorkstation".to_string(),
            fw_permanent_default_zone: "FedoraWorkstation".to_string(),
            has_default_route: true,
            secure_boot: Some(true),
            ..Default::default()
        };
        st.active_units.insert("firewalld.service".to_string());
        st.active_units
            .insert("systemd-resolved.service".to_string());

        for z in ["drop", "block", "public", "home", "FedoraWorkstation"] {
            st.fw_runtime_zones.insert(z.to_string(), BTreeSet::new());
            st.fw_permanent_zones.insert(z.to_string(), BTreeSet::new());
            st.fw_runtime_ports.insert(z.to_string(), BTreeSet::new());
            st.fw_permanent_ports.insert(z.to_string(), BTreeSet::new());
        }
        for svc in ["ssh", "mdns", "samba-client", "dhcpv6-client"] {
            st.fw_runtime_zones
                .get_mut("home")
                .unwrap()
                .insert(svc.to_string());
            st.fw_permanent_zones
                .get_mut("home")
                .unwrap()
                .insert(svc.to_string());
        }

        let defaults = [
            ("kernel.kptr_restrict", "0"),
            ("kernel.dmesg_restrict", "1"),
            ("kernel.randomize_va_space", "2"),
            ("kernel.yama.ptrace_scope", "1"),
            ("kernel.unprivileged_bpf_disabled", "2"),
            ("kernel.kexec_load_disabled", "0"),
            ("kernel.sysrq", "16"),
            ("user.max_user_namespaces", "62887"),
            ("vm.max_map_count", "1048576"),
            ("net.core.bpf_jit_harden", "0"),
            ("net.ipv4.conf.all.rp_filter", "1"),
            ("net.ipv4.conf.default.rp_filter", "1"),
            ("net.ipv4.conf.all.accept_redirects", "1"),
            ("net.ipv4.conf.default.accept_redirects", "1"),
            ("net.ipv4.conf.all.secure_redirects", "1"),
            ("net.ipv4.conf.default.secure_redirects", "1"),
            ("net.ipv6.conf.all.accept_redirects", "1"),
            ("net.ipv6.conf.default.accept_redirects", "1"),
            ("net.ipv4.tcp_syncookies", "1"),
            ("net.ipv4.tcp_rfc1337", "0"),
            ("net.mptcp.enabled", "1"),
            ("fs.protected_symlinks", "1"),
            ("fs.protected_hardlinks", "1"),
            ("fs.protected_fifos", "1"),
            ("fs.protected_regular", "1"),
            ("fs.suid_dumpable", "0"),
        ];
        for (k, v) in defaults {
            st.proc_sys.insert(k.to_string(), v.to_string());
        }

        st.resolved_props
            .insert("DNSSEC".to_string(), "allow-downgrade".to_string());
        st.resolved_props
            .insert("DNSOverTLS".to_string(), "no".to_string());
        st.resolved_props
            .insert("LLMNR".to_string(), "yes".to_string());
        st.resolved_props
            .insert("MulticastDNS".to_string(), "yes".to_string());

        Self {
            inner: Arc::new(Mutex::new(st)),
        }
    }
}

#[async_trait]
impl SystemOps for FakeHost {
    fn secure_boot_enabled(&self) -> Option<bool> {
        self.inner.lock().unwrap().secure_boot
    }

    fn tpm_present(&self) -> bool {
        self.inner.lock().unwrap().tpm_present
    }

    fn tpm_version(&self) -> Option<String> {
        if self.inner.lock().unwrap().tpm_present {
            Some("2.0".to_string())
        } else {
            None
        }
    }

    fn kernel_lockdown_mode(&self) -> Option<String> {
        self.inner.lock().unwrap().lockdown_mode.clone()
    }

    fn kernel_cmdline(&self) -> Option<String> {
        self.inner.lock().unwrap().kernel_cmdline.clone()
    }

    fn iommu_enabled(&self) -> Option<bool> {
        self.inner.lock().unwrap().iommu_enabled
    }

    fn cpu_vulnerabilities(&self) -> BTreeMap<String, String> {
        self.inner.lock().unwrap().cpu_vulnerabilities.clone()
    }

    fn read_proc_sys(&self, key: &str) -> Option<String> {
        self.inner.lock().unwrap().proc_sys.get(key).cloned()
    }

    fn network_interfaces(&self) -> Result<Vec<String>> {
        Ok(self.inner.lock().unwrap().network_interfaces.clone())
    }

    fn vendor_sysctl_dirs(&self) -> Vec<PathBuf> {
        self.inner
            .lock()
            .unwrap()
            .vendor_sysctl_dir
            .iter()
            .cloned()
            .collect()
    }

    fn write_proc_sys(&self, key: &str, value: &str) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        st.proc_sys_write_attempts
            .push((key.to_string(), value.to_string()));
        if !st.proc_sys.contains_key(key) {
            bail!("Sysctl key '{}' does not exist in /proc/sys", key);
        }
        if st.locked_sysctl.contains(key) {
            let cur = st.proc_sys.get(key).cloned().unwrap_or_default();
            if cur != value {
                bail!("EPERM writing {}={} (locked at {})", key, value, cur);
            }
        }
        st.proc_sys.insert(key.to_string(), value.to_string());
        if (key == "kernel.unprivileged_bpf_disabled" && value == "1")
            || (key == "kernel.kexec_load_disabled" && value == "1")
            || (key == "kernel.modules_disabled" && value == "1")
            || (key == "kernel.yama.ptrace_scope" && value == "3")
        {
            st.locked_sysctl.insert(key.to_string());
        }
        Ok(())
    }

    fn read_ipv4_interface_sysctl(
        &self,
        interface: &str,
        parameter: &str,
    ) -> Result<Option<String>> {
        let fault_key = (interface.to_string(), parameter.to_string());
        let key = format!("net.ipv4.conf.{interface}.{parameter}");
        let st = self.inner.lock().unwrap();
        if let Some(kind) = st.interface_read_faults.get(&fault_key).copied() {
            if kind == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(std::io::Error::new(kind, format!("injected read fault for {key}")).into());
        }
        Ok(st.proc_sys.get(&key).cloned())
    }

    fn write_ipv4_interface_sysctl(
        &self,
        interface: &str,
        parameter: &str,
        value: &str,
    ) -> Result<()> {
        let fault_key = (interface.to_string(), parameter.to_string());
        let key = format!("net.ipv4.conf.{interface}.{parameter}");
        let mut st = self.inner.lock().unwrap();
        st.interface_write_attempts.push((
            interface.to_string(),
            parameter.to_string(),
            value.to_string(),
        ));
        if let Some(kind) = st.interface_write_faults.get(&fault_key).copied() {
            return Err(
                std::io::Error::new(kind, format!("injected write fault for {key}")).into(),
            );
        }
        if !st.proc_sys.contains_key(&key) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Sysctl key '{key}' does not exist in /proc/sys"),
            )
            .into());
        }
        if st.locked_sysctl.contains(&key) {
            let cur = st.proc_sys.get(&key).cloned().unwrap_or_default();
            if cur != value {
                bail!("EPERM writing {}={} (locked at {})", key, value, cur);
            }
        }
        st.proc_sys.insert(key, value.to_string());
        Ok(())
    }

    fn selinux_enforce(&self) -> Result<Option<String>> {
        Ok(Some("1".to_string()))
    }

    async fn is_unit_active(&self, unit: &str) -> bool {
        self.inner.lock().unwrap().active_units.contains(unit)
    }

    async fn run_systemctl(&self, args: &[&str]) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        st.systemctl_calls
            .push(args.iter().map(|s| (*s).to_string()).collect());
        if let (Some(ref fail_cmd), Some(&first)) = (&st.fail_systemctl_subcommand, args.first()) {
            if fail_cmd == first {
                bail!("simulated systemctl failure for '{}'", first);
            }
        }
        if args.len() == 2 && args[0] == "reset-failed" && args[1] == "systemd-resolved.service" {
            if let Some(props) = st.unit_properties.get_mut("systemd-resolved.service") {
                if props.get("ActiveState").map(String::as_str) == Some("failed") {
                    props.insert("ActiveState".to_string(), "inactive".to_string());
                    props.insert("SubState".to_string(), "dead".to_string());
                }
            }
            return Ok(());
        }
        // Simulate systemd-resolved reloading/restarting its drop-ins
        if args.len() == 2
            && matches!(
                args[0],
                "reload" | "try-reload-or-restart" | "try-restart" | "restart"
            )
            && args[1] == "systemd-resolved.service"
        {
            if args[0] == "restart" {
                st.active_units
                    .insert("systemd-resolved.service".to_string());
                let props = st
                    .unit_properties
                    .entry("systemd-resolved.service".to_string())
                    .or_default();
                props.insert("ActiveState".to_string(), "active".to_string());
                props.insert("SubState".to_string(), "running".to_string());
            }
            st.resolved_props
                .insert("DNSSEC".to_string(), "allow-downgrade".to_string());
            st.resolved_props
                .insert("DNSOverTLS".to_string(), "no".to_string());
            st.resolved_props
                .insert("LLMNR".to_string(), "yes".to_string());
            st.resolved_props
                .insert("MulticastDNS".to_string(), "yes".to_string());
            for root_dir in [&st.etc_root.clone(), &st.run_root.clone()] {
                let dropin_dir = root_dir.join("systemd/resolved.conf.d");
                if let Ok(entries) = fs::read_dir(&dropin_dir) {
                    let mut files: Vec<_> = entries
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("conf"))
                        .collect();
                    files.sort();
                    for file in files {
                        if let Ok(content) = fs::read_to_string(&file) {
                            for line in content.lines() {
                                let trimmed = line.trim();
                                if let Some((k, v)) = trimmed.split_once('=') {
                                    let key = k.trim();
                                    if matches!(
                                        key,
                                        "DNSSEC" | "DNSOverTLS" | "LLMNR" | "MulticastDNS"
                                    ) {
                                        st.resolved_props
                                            .insert(key.to_string(), v.trim().to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn restorecon(&self, path: &Path) {
        self.inner
            .lock()
            .unwrap()
            .restorecon_calls
            .push(path.to_path_buf());
    }

    async fn analyze_unit_security_json(&self, unit: &str) -> Result<String> {
        self.inner
            .lock()
            .unwrap()
            .unit_security_json
            .get(unit)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("No mock security analysis for {}", unit))
    }

    async fn query_unit_properties(
        &self,
        unit: &str,
        _props: &[&str],
    ) -> Result<std::collections::HashMap<String, String>> {
        let st = self.inner.lock().unwrap();
        if let Some(msg) = st.fail_unit_queries.get(unit) {
            bail!("{}", msg);
        }
        let mut out = std::collections::HashMap::new();
        let default_active = if unit == "systemd-resolved.service" || unit == "firewalld.service" {
            if st.active_units.contains(unit) {
                "active"
            } else {
                "inactive"
            }
        } else {
            "active"
        };
        out.insert("LoadState".to_string(), "loaded".to_string());
        out.insert("ActiveState".to_string(), default_active.to_string());
        out.insert(
            "SubState".to_string(),
            if default_active == "active" {
                "running"
            } else {
                "dead"
            }
            .to_string(),
        );
        out.insert("Result".to_string(), "success".to_string());
        out.insert("NRestarts".to_string(), "0".to_string());
        out.insert("Type".to_string(), "notify".to_string());
        if let Some(custom) = st.unit_properties.get(unit) {
            for (k, v) in custom {
                out.insert(k.clone(), v.clone());
            }
        }
        // If a probe drop-in has ProtectSystem=strict and the unit is marked incompatible,
        // report ActiveState=failed so the advisor falls back to ProtectSystem="full".
        if st.fail_unit_on_strict_protect_system.contains(unit) {
            let probe = st.run_root.join(format!(
                "systemd/system/{}.d/90-secure-profiled-probe.conf",
                unit
            ));
            if let Ok(content) = fs::read_to_string(&probe) {
                if content.contains("ProtectSystem=strict") {
                    out.insert("ActiveState".to_string(), "failed".to_string());
                    out.insert("SubState".to_string(), "failed".to_string());
                }
            }
        }
        Ok(out)
    }

    async fn run_probe_command(&self, _cmd: &str) -> Result<()> {
        Ok(())
    }

    async fn resolved_live_properties(&self) -> std::collections::HashMap<String, String> {
        self.inner
            .lock()
            .unwrap()
            .resolved_props
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    async fn has_default_route(&self) -> Result<bool> {
        Ok(self.inner.lock().unwrap().has_default_route)
    }

    async fn resolve_dns_host(&self, host: &str) -> Result<()> {
        let st = self.inner.lock().unwrap();
        if st.dns_fails_when_dnssec_strict
            && st.resolved_props.get("DNSSEC").map(String::as_str) == Some("yes")
        {
            bail!("SERVFAIL resolving '{}' with strict DNSSEC=yes", host);
        }
        Ok(())
    }

    async fn has_active_remote_ssh_session(&self) -> bool {
        self.inner.lock().unwrap().has_remote_ssh_session
    }

    async fn is_tcp_port_listening(&self, port: u16) -> bool {
        self.inner.lock().unwrap().listening_ports.contains(&port)
    }

    async fn has_ssh_listener(&self) -> bool {
        let st = self.inner.lock().unwrap();
        st.listening_ports.contains(&22) || !st.verified_ssh_ports.is_empty()
    }

    async fn verified_ssh_listen_ports(&self) -> Vec<u16> {
        self.inner
            .lock()
            .unwrap()
            .verified_ssh_ports
            .iter()
            .copied()
            .collect()
    }

    async fn listening_ports(&self) -> Vec<ListeningPort> {
        let st = self.inner.lock().unwrap();
        let mut out: Vec<ListeningPort> = st
            .listening_ports
            .iter()
            .map(|&port| ListeningPort {
                protocol: "tcp".to_string(),
                port,
                bind_addr: "0.0.0.0".to_string(),
                is_loopback: false,
                process: match port {
                    22 => Some("sshd".to_string()),
                    9090 => Some("cockpit-tls".to_string()),
                    _ => Some("custom-daemon".to_string()),
                },
            })
            .collect();
        // Always include a loopback-only local listener to test SECURED classification
        out.push(ListeningPort {
            protocol: "tcp".to_string(),
            port: 5432,
            bind_addr: "127.0.0.1".to_string(),
            is_loopback: true,
            process: Some("postgres".to_string()),
        });
        out.sort();
        out
    }

    async fn firewalld_zones(&self) -> Result<Vec<String>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .fw_runtime_zones
            .keys()
            .cloned()
            .collect())
    }

    async fn firewalld_default_zone(&self) -> Result<String> {
        let mut st = self.inner.lock().unwrap();
        st.fw_default_zone_calls += 1;
        let fault = st.fw_default_zone_error_script.pop_front();
        let fault = fault.or_else(|| st.fw_default_zone_persistent_error.clone());
        if let Some(fault) = fault {
            return Err(anyhow::Error::new(fault));
        }
        Ok(st.fw_default_zone.clone())
    }

    async fn firewalld_set_default_zone(&self, zone: &str) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        if st.fail_fw_set_default_zone.as_deref() == Some(zone) {
            bail!("Simulated D-Bus failure setting default zone '{}'", zone);
        }
        if !st.fw_runtime_zones.contains_key(zone) {
            bail!("Unknown zone {}", zone);
        }
        st.fw_default_zone = zone.to_string();
        st.fw_permanent_default_zone = zone.to_string();
        st.fw_events.push(format!("set_default_zone:{}", zone));
        Ok(())
    }

    async fn firewalld_runtime_services(&self, zone: &str) -> Result<Vec<String>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .fw_runtime_zones
            .get(zone)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default())
    }

    async fn firewalld_add_runtime_service(
        &self,
        zone: &str,
        service: &str,
        timeout: u32,
    ) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        if st.fail_fw_add_service.as_deref() == Some(service) {
            bail!("simulated firewalld add_service failure for '{}'", service);
        }
        st.fw_runtime_zones
            .entry(zone.to_string())
            .or_default()
            .insert(service.to_string());
        st.fw_events
            .push(format!("add_runtime:{}:{}:{}", zone, service, timeout));
        Ok(())
    }

    async fn firewalld_remove_runtime_service(&self, zone: &str, service: &str) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        if let Some(svcs) = st.fw_runtime_zones.get_mut(zone) {
            svcs.remove(service);
        }
        st.fw_events
            .push(format!("remove_runtime:{}:{}", zone, service));
        Ok(())
    }

    async fn firewalld_permanent_services(&self, zone: &str) -> Result<Vec<String>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .fw_permanent_zones
            .get(zone)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default())
    }

    async fn firewalld_add_permanent_service(&self, zone: &str, service: &str) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        if st.fail_fw_add_permanent.as_deref() == Some(service) {
            bail!(
                "simulated firewalld permanent add failure for '{}'",
                service
            );
        }
        st.fw_permanent_zones
            .entry(zone.to_string())
            .or_default()
            .insert(service.to_string());
        st.fw_events.push(format!("add_perm:{}:{}", zone, service));
        Ok(())
    }

    async fn firewalld_remove_permanent_service(&self, zone: &str, service: &str) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        if st.fail_fw_remove_permanent.as_deref() == Some(service) {
            bail!(
                "simulated firewalld permanent remove failure for '{}'",
                service
            );
        }
        if let Some(svcs) = st.fw_permanent_zones.get_mut(zone) {
            svcs.remove(service);
        }
        st.fw_events
            .push(format!("remove_perm:{}:{}", zone, service));
        Ok(())
    }

    async fn firewalld_runtime_ports(&self, zone: &str) -> Result<Vec<String>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .fw_runtime_ports
            .get(zone)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default())
    }

    async fn firewalld_add_runtime_port(
        &self,
        zone: &str,
        port: &str,
        protocol: &str,
        timeout: i32,
    ) -> Result<()> {
        let spec = format!("{}/{}", port, protocol);
        let mut st = self.inner.lock().unwrap();
        if st.fail_fw_add_port.as_deref() == Some(spec.as_str()) {
            bail!("simulated firewalld add_port failure for '{}'", spec);
        }
        st.fw_runtime_ports
            .entry(zone.to_string())
            .or_default()
            .insert(spec.clone());
        st.fw_events
            .push(format!("add_runtime_port:{}:{}:{}", zone, spec, timeout));
        Ok(())
    }

    async fn firewalld_remove_runtime_port(
        &self,
        zone: &str,
        port: &str,
        protocol: &str,
    ) -> Result<()> {
        let spec = format!("{}/{}", port, protocol);
        let mut st = self.inner.lock().unwrap();
        if let Some(ports) = st.fw_runtime_ports.get_mut(zone) {
            ports.remove(&spec);
        }
        st.fw_events
            .push(format!("remove_runtime_port:{}:{}", zone, spec));
        Ok(())
    }

    async fn firewalld_permanent_ports(&self, zone: &str) -> Result<Vec<String>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .fw_permanent_ports
            .get(zone)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default())
    }

    async fn firewalld_add_permanent_port(
        &self,
        zone: &str,
        port: &str,
        protocol: &str,
    ) -> Result<()> {
        let spec = format!("{}/{}", port, protocol);
        let mut st = self.inner.lock().unwrap();
        if st.fail_fw_add_permanent_port.as_deref() == Some(spec.as_str()) {
            bail!(
                "simulated firewalld permanent add_port failure for '{}'",
                spec
            );
        }
        st.fw_permanent_ports
            .entry(zone.to_string())
            .or_default()
            .insert(spec.clone());
        st.fw_events
            .push(format!("add_perm_port:{}:{}", zone, spec));
        Ok(())
    }

    async fn firewalld_remove_permanent_port(
        &self,
        zone: &str,
        port: &str,
        protocol: &str,
    ) -> Result<()> {
        let spec = format!("{}/{}", port, protocol);
        let mut st = self.inner.lock().unwrap();
        if st.fail_fw_remove_permanent_port.as_deref() == Some(spec.as_str()) {
            bail!(
                "simulated firewalld permanent remove_port failure for '{}'",
                spec
            );
        }
        if let Some(ports) = st.fw_permanent_ports.get_mut(zone) {
            ports.remove(&spec);
        }
        st.fw_events
            .push(format!("remove_perm_port:{}:{}", zone, spec));
        Ok(())
    }
}

pub(crate) fn setup_host_env() -> (TempDir, AppConfig, FakeHost) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::set_permissions(
        root,
        <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let cfg = AppConfig {
        profiles_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles"),
        etc_profiles_dir: root.join("etc-profiles"),
        signatures_dir: root.join("signatures"),
        trusted_keys_dir: root.join("trusted-keys.d"),
        vendor_trusted_keys_dir: root.join("vendor-trusted-keys.d"),
        signature_policy: secure_profiled::signing::SignaturePolicy::Off,
        facts_export: true,
        facts_mode: 0o640,
        facts_group: None,
        state_dir: root.join("state"),
        run_root: root.join("run"),
        etc_root: root.join("etc"),
        dry_run_root: root.to_path_buf(),
        dry_run_mode: false,
        enable_watchdog: false,
    };
    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();
    fs::create_dir_all(&cfg.run_root).unwrap();
    fs::create_dir_all(&cfg.etc_root).unwrap();
    let host = FakeHost::fedora_workstation();
    {
        let mut st = host.inner.lock().unwrap();
        st.run_root = cfg.run_root.clone();
        st.etc_root = cfg.etc_root.clone();
    }
    (tmp, cfg, host)
}
