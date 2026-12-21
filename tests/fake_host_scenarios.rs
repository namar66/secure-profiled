//! In-memory `FakeHost` implementing `SystemOps` so real backend logic (`SysctlBackend`,
//! `FirewalldBackend`, `ResolvedBackend`, `SystemdUnitsBackend`) runs end-to-end without root,
//! `/proc/sys`, or system D-Bus.

use anyhow::{bail, Result};
use async_trait::async_trait;
use secure_profiled::backends::{AuditItem, AuditStatus, SystemPaths};
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::posture::{evaluate_posture, evaluate_posture_report, PostureStatus};
use secure_profiled::sys_ops::{ListeningPort, SystemOps};
use secure_profiled::{build_loader, build_tx_manager_with_ops, AppConfig};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

#[derive(Default)]
struct FakeHostState {
    /// Simulated `/proc/sys` keys. Missing keys behave as unsupported by the running kernel.
    proc_sys: BTreeMap<String, String>,
    /// Keys that cannot be lowered at runtime once set to their one-way lock value.
    locked_sysctl: BTreeSet<String>,

    /// Systemd unit active flags (`firewalld.service`, `systemd-resolved.service`, ...).
    active_units: BTreeSet<String>,
    systemctl_calls: Vec<Vec<String>>,
    restorecon_calls: Vec<PathBuf>,

    run_root: PathBuf,
    etc_root: PathBuf,

    /// Live D-Bus properties exposed by `org.freedesktop.resolve1.Manager`.
    resolved_props: BTreeMap<String, String>,

    /// Simulated firewalld zones -> enabled services (runtime and permanent).
    fw_default_zone: String,
    fw_runtime_zones: BTreeMap<String, BTreeSet<String>>,
    fw_permanent_zones: BTreeMap<String, BTreeSet<String>>,
    /// Simulated default route and DNS resolution behavior for post-apply health checks.
    has_default_route: bool,
    dns_fails_when_dnssec_strict: bool,
    /// Simulated active remote SSH sessions and listening TCP ports.
    has_remote_ssh_session: bool,
    listening_ports: BTreeSet<u16>,
    /// If set, `firewalld_add_runtime_service` returns an error for this service name.
    fail_fw_add_service: Option<String>,
    /// If set, `firewalld_add_permanent_service` returns an error for this service name.
    fail_fw_add_permanent: Option<String>,
    /// If set, `firewalld_remove_permanent_service` returns an error for this service name.
    fail_fw_remove_permanent: Option<String>,
    /// If set, `firewalld_set_default_zone` returns an error for this target zone.
    fail_fw_set_default_zone: Option<String>,
    /// Chronological trace of firewalld mutations to verify ordering (e.g. add_service before set_default_zone).
    fw_events: Vec<String>,
    /// Simulated vendor `sysctl.d` directory. `None` keeps tests independent of the real host's
    /// `/usr/lib/sysctl.d` (e.g. Debian/Ubuntu ship `99-protect-links.conf`).
    vendor_sysctl_dir: Option<PathBuf>,
    /// Simulated `systemd-analyze security --json=short <unit>` output.
    unit_security_json: BTreeMap<String, String>,
    /// Simulated `systemctl show` properties per unit.
    unit_properties: BTreeMap<String, BTreeMap<String, String>>,
    /// If set, simulated unit fails to start when `ProtectSystem=strict` is present in its drop-in.
    fail_unit_on_strict_protect_system: BTreeSet<String>,
    /// If set, `run_systemctl` fails when `args[0]` matches this subcommand.
    fail_systemctl_subcommand: Option<String>,
    /// Simulated UEFI Secure Boot state (`None` = non-UEFI / efivars unavailable).
    secure_boot: Option<bool>,
    /// Simulated TPM 2.0 device presence.
    tpm_present: bool,
    /// Simulated `/sys/kernel/security/lockdown` active mode (`none`, `integrity`, `confidentiality`).
    lockdown_mode: Option<String>,
    /// Simulated `/proc/cmdline`.
    kernel_cmdline: Option<String>,
    /// Simulated IOMMU DMA protection state.
    iommu_enabled: Option<bool>,
    /// Simulated `/sys/devices/system/cpu/vulnerabilities/*` map.
    cpu_vulnerabilities: BTreeMap<String, String>,
}

#[derive(Clone, Default)]
struct FakeHost {
    inner: Arc<Mutex<FakeHostState>>,
}

impl FakeHost {
    fn fedora_workstation() -> Self {
        let mut st = FakeHostState {
            fw_default_zone: "FedoraWorkstation".to_string(),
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
        // Simulate systemd-resolved reloading its drop-ins when restarted/reloaded
        if args.len() == 2
            && matches!(args[0], "reload" | "try-reload-or-restart" | "try-restart")
            && args[1] == "systemd-resolved.service"
        {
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
        let mut out = std::collections::HashMap::new();
        out.insert("ActiveState".to_string(), "active".to_string());
        out.insert("SubState".to_string(), "running".to_string());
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
        Ok(self.inner.lock().unwrap().fw_default_zone.clone())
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
}

fn setup_host_env() -> (TempDir, AppConfig, FakeHost) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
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

#[tokio::test]
async fn ipv6_disabled_and_locked_bpf_are_handled_cleanly_in_live_mode() {
    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        // Simulate ipv6.disable=1 (no net.ipv6.* keys in /proc/sys)
        st.proc_sys.retain(|k, _| !k.starts_with("net.ipv6."));
        // Simulate kernel.unprivileged_bpf_disabled already locked to 1
        st.proc_sys.insert(
            "kernel.unprivileged_bpf_disabled".to_string(),
            "1".to_string(),
        );
        st.locked_sysctl
            .insert("kernel.unprivileged_bpf_disabled".to_string());
    }

    let caps = SystemCapabilities::probe_with_ops(&cfg, &host).await;
    assert!(caps
        .sysctl
        .unsupported_keys
        .contains(&"net.ipv6.conf.all.accept_redirects".to_string()));
    assert_eq!(caps.sysctl.locked_keys.len(), 1);
    assert_eq!(
        caps.sysctl.locked_keys[0].key,
        "kernel.unprivileged_bpf_disabled"
    );

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (gaming, toml_str, sha) = loader.load_resolved("desktop-gaming").unwrap();

    let tx = mgr
        .begin_apply(&gaming, &toml_str, sha, Some(30))
        .await
        .unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    // Verify rendered /etc/sysctl.d/80-secure-profiled-managed.conf:
    // 1. Missing IPv6 keys must not be emitted.
    // 2. Higher distro default user.max_user_namespaces=62887 (>= 15000) must not be downgraded.
    // 3. One-way locked BPF=1 must persist target=2 (never permanent boot-time lock=1).
    let managed = fs::read_to_string(
        cfg.etc_root
            .join("sysctl.d/80-secure-profiled-managed.conf"),
    )
    .unwrap();
    assert!(!managed.contains("net.ipv6."));
    assert!(managed.contains("user.max_user_namespaces = 62887"));
    assert!(managed.contains("kernel.unprivileged_bpf_disabled = 2"));

    // Audit must pass with 0 drift (unsupported IPv6 keys are marked Unsupported, not Drift).
    let audit = mgr.audit(&gaming).await.unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|i| i.status == AuditStatus::Drift)
            .count(),
        0
    );
}

#[tokio::test]
async fn firewalld_zone_switch_cleans_previous_permanent_zone_and_protects_ssh() {
    let (_tmp, cfg, host) = setup_host_env();
    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));

    // 1. Apply and confirm desktop-gaming (zone = home, open_services = ["steam-streaming"])
    let (gaming, g_toml, g_sha) = loader.load_resolved("desktop-gaming").unwrap();
    let tx1 = mgr
        .begin_apply(&gaming, &g_toml, g_sha, Some(30))
        .await
        .unwrap();
    mgr.confirm(Some(&tx1.transaction_id)).await.unwrap();

    assert_eq!(host.inner.lock().unwrap().fw_default_zone, "home");
    assert!(host.inner.lock().unwrap().fw_permanent_zones["home"].contains("steam-streaming"));

    // 2. Switch to server-hardened (zone = drop, open_services = ["ssh"]) and confirm:
    //    - `ssh` must be added to `drop` BEFORE `set_default_zone("drop")`.
    //    - `steam-streaming` must be removed from permanent zone `home`.
    host.inner.lock().unwrap().fw_events.clear();
    let (server, s_toml, s_sha) = loader.load_resolved("server-hardened").unwrap();
    let tx2 = mgr
        .begin_apply(&server, &s_toml, s_sha, Some(60))
        .await
        .unwrap();
    mgr.confirm(Some(&tx2.transaction_id)).await.unwrap();

    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "drop");
        assert!(st.fw_permanent_zones["drop"].contains("ssh"));
        assert!(
            !st.fw_permanent_zones["home"].contains("steam-streaming"),
            "steam-streaming must be removed from previous permanent zone 'home'"
        );
        let add_idx = st
            .fw_events
            .iter()
            .position(|e| e.starts_with("add_runtime:drop:ssh:"))
            .expect("ssh added to drop");
        let switch_idx = st
            .fw_events
            .iter()
            .position(|e| e == "set_default_zone:drop")
            .expect("default zone switched to drop");
        assert!(
            add_idx < switch_idx,
            "ssh must be enabled in 'drop' before switching default_zone (events: {:?})",
            st.fw_events
        );
    }

    // 3. Failure safety: if adding a required service fails when switching back, default_zone
    //    must never be switched to an unconfigured zone.
    host.inner.lock().unwrap().fail_fw_add_service = Some("steam-streaming".to_string());
    let (gaming2, g_toml2, g_sha2) = loader.load_resolved("desktop-gaming").unwrap();
    assert!(mgr
        .begin_apply(&gaming2, &g_toml2, g_sha2, Some(30))
        .await
        .is_err());
    assert_eq!(
        host.inner.lock().unwrap().fw_default_zone,
        "drop",
        "failed add_service must abort before switching default_zone"
    );
}

#[tokio::test]
async fn resolved_audit_and_posture_reflect_live_dbus_overrides() {
    let (_tmp, cfg, host) = setup_host_env();
    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));

    let (server, s_toml, s_sha) = loader.load_resolved("server-hardened").unwrap();
    let tx = mgr
        .begin_apply(&server, &s_toml, s_sha, Some(60))
        .await
        .unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    // Simulate systemd-resolved picking up the configured values
    {
        let mut st = host.inner.lock().unwrap();
        st.resolved_props
            .insert("DNSSEC".to_string(), "yes".to_string());
        st.resolved_props
            .insert("DNSOverTLS".to_string(), "yes".to_string());
        st.resolved_props
            .insert("LLMNR".to_string(), "no".to_string());
        st.resolved_props
            .insert("MulticastDNS".to_string(), "no".to_string());
    }

    let clean_audit = mgr.audit(&server).await.unwrap();
    assert_eq!(
        clean_audit
            .iter()
            .filter(|i| i.status == AuditStatus::Drift)
            .count(),
        0
    );

    // Now simulate a rogue higher-priority drop-in overriding DNSSEC=no at runtime
    host.inner
        .lock()
        .unwrap()
        .resolved_props
        .insert("DNSSEC".to_string(), "no".to_string());

    let drifted_audit = mgr.audit(&server).await.unwrap();
    let dnssec_drift = drifted_audit
        .iter()
        .find(|i| i.subsystem == "resolved" && i.key == "DNSSEC")
        .expect("live DNSSEC audit item");
    assert_eq!(dnssec_drift.status, AuditStatus::Drift);

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };
    let posture = evaluate_posture(&paths, Some(&server)).await.unwrap();
    let dnssec_posture = posture
        .iter()
        .find(|i| i.subsystem == "resolved" && i.key == "DNSSEC")
        .unwrap();
    assert_eq!(dnssec_posture.status, PostureStatus::Vulnerable);
}

#[tokio::test]
async fn failed_health_check_triggers_automatic_rollback_before_confirm() {
    let (_tmp, cfg, host) = setup_host_env();
    // Simulate a profile that enforces strict DNSSEC=yes + verify_dns_host on a network
    // whose upstream resolver breaks DNSSEC (SERVFAIL).
    fs::write(
        cfg.etc_profiles_dir.join("strict-dns-checked.toml"),
        r#"
[meta]
name = "strict-dns-checked"
inherits = "base"

[network.resolved]
required = true
dnssec = "yes"

[checks]
verify_default_route = true
verify_dns_host = "fedoraproject.org"
"#,
    )
    .unwrap();

    host.inner.lock().unwrap().dns_fails_when_dnssec_strict = true;

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (prof, toml_str, sha) = loader.load_resolved("strict-dns-checked").unwrap();

    let err = mgr
        .begin_apply(&prof, &toml_str, sha, Some(30))
        .await
        .expect_err("DNS health check failure must abort apply and roll back");
    assert!(err.to_string().contains("fedoraproject.org"));

    // Transaction must be cleanly rolled back: no pending transaction, /run drop-in removed,
    // and live resolved DNSSEC reverted back to `allow-downgrade`.
    let state = mgr.load_state().unwrap();
    assert!(state.pending_transaction.is_none());
    assert!(!state.recovery_required);
    assert!(!cfg
        .run_root
        .join("systemd/resolved.conf.d/85-secure-profiled-pending.conf")
        .exists());
    assert_eq!(
        host.inner
            .lock()
            .unwrap()
            .resolved_props
            .get("DNSSEC")
            .map(String::as_str),
        Some("allow-downgrade")
    );

    // Also verify missing default route triggers immediate rollback
    host.inner.lock().unwrap().dns_fails_when_dnssec_strict = false;
    host.inner.lock().unwrap().has_default_route = false;

    let err_route = mgr
        .begin_apply(&prof, &toml_str, "sha-route".to_string(), Some(30))
        .await
        .expect_err("missing default route must abort apply and roll back");
    assert!(err_route.to_string().contains("default route"));
    assert!(mgr.load_state().unwrap().pending_transaction.is_none());
}

#[tokio::test]
async fn anti_lockout_preserves_active_ssh_and_cockpit_across_zone_switches() {
    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        st.active_units.insert("sshd.service".to_string());
        st.active_units.insert("cockpit.socket".to_string());
        st.has_remote_ssh_session = true;
        st.listening_ports.insert(22);
        st.listening_ports.insert(9090);
    }

    // Profile switches to strict `drop` zone without listing `ssh` or `cockpit` in `open_services`.
    // Because `preserve_ssh = true` and `preserve_cockpit = true` default to true, both must be
    // added to `drop` BEFORE `set_default_zone("drop")`.
    fs::write(
        cfg.etc_profiles_dir.join("lockdown-auto-mgmt.toml"),
        r#"
[meta]
name = "lockdown-auto-mgmt"
inherits = "base"

[network.firewall]
required = true
default_zone = "drop"
open_services = []
"#,
    )
    .unwrap();

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (prof, toml_str, sha) = loader.load_resolved("lockdown-auto-mgmt").unwrap();
    assert!(prof.network.firewall.preserve_ssh);
    assert!(prof.network.firewall.preserve_cockpit);

    // 1. Apply runtime first (before confirm) and verify rollback restores everything cleanly
    let tx_rb = mgr
        .begin_apply(&prof, &toml_str, sha.clone(), Some(30))
        .await
        .unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "drop");
        assert!(st.fw_runtime_zones["drop"].contains("ssh"));
        assert!(st.fw_runtime_zones["drop"].contains("cockpit"));
        let switch_idx = st
            .fw_events
            .iter()
            .position(|e| e == "set_default_zone:drop")
            .unwrap();
        let ssh_idx = st
            .fw_events
            .iter()
            .position(|e| e.starts_with("add_runtime:drop:ssh:"))
            .unwrap();
        let cockpit_idx = st
            .fw_events
            .iter()
            .position(|e| e.starts_with("add_runtime:drop:cockpit:"))
            .unwrap();
        assert!(ssh_idx < switch_idx && cockpit_idx < switch_idx);
    }
    mgr.rollback(Some(&tx_rb.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "FedoraWorkstation");
        assert!(!st.fw_runtime_zones["drop"].contains("ssh"));
        assert!(!st.fw_runtime_zones["drop"].contains("cockpit"));
    }

    // 2. Apply and confirm -> both `ssh` and `cockpit` must be persisted permanently in `drop`
    let tx_ok = mgr
        .begin_apply(&prof, &toml_str, sha, Some(30))
        .await
        .unwrap();
    mgr.confirm(Some(&tx_ok.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert!(st.fw_permanent_zones["drop"].contains("ssh"));
        assert!(st.fw_permanent_zones["drop"].contains("cockpit"));
    }
    let audit = mgr.audit(&prof).await.unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|i| i.status == AuditStatus::Drift)
            .count(),
        0
    );

    // 3. Explicit opt-out: `preserve_cockpit = false` closes cockpit while keeping `ssh` open
    fs::write(
        cfg.etc_profiles_dir.join("lockdown-no-cockpit.toml"),
        r#"
[meta]
name = "lockdown-no-cockpit"
inherits = "base"

[network.firewall]
required = true
default_zone = "drop"
open_services = []
preserve_cockpit = false
"#,
    )
    .unwrap();
    let (prof2, toml2, sha2) = loader.load_resolved("lockdown-no-cockpit").unwrap();
    let tx2 = mgr
        .begin_apply(&prof2, &toml2, sha2, Some(30))
        .await
        .unwrap();
    mgr.confirm(Some(&tx2.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert!(st.fw_permanent_zones["drop"].contains("ssh"));
        assert!(
            !st.fw_permanent_zones["drop"].contains("cockpit"),
            "cockpit must be closed when preserve_cockpit = false"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// sysctl.d shadow detection (what `systemd-sysctl` would apply after our managed drop-in)
// ---------------------------------------------------------------------------------------------

/// Applies `desktop-gaming`, then audits with the given vendor / `/etc` sysctl.d files in place.
/// An `etc` entry whose content is `@null` becomes a symlink to `/dev/null` (a mask).
async fn audit_with_sysctl_files(vendor: &[(&str, &str)], etc: &[(&str, &str)]) -> Vec<AuditItem> {
    let (tmp, cfg, host) = setup_host_env();
    let vendor_dir = tmp.path().join("vendor-sysctl.d");
    fs::create_dir_all(&vendor_dir).unwrap();
    host.inner.lock().unwrap().vendor_sysctl_dir = Some(vendor_dir.clone());

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (profile, toml_str, sha) = loader.load_resolved("desktop-gaming").unwrap();
    let tx = mgr
        .begin_apply(&profile, &toml_str, sha, Some(30))
        .await
        .unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    for (name, content) in vendor {
        fs::write(vendor_dir.join(name), content).unwrap();
    }
    let etc_dir = cfg.etc_root.join("sysctl.d");
    fs::create_dir_all(&etc_dir).unwrap();
    for (name, content) in etc {
        if *content == "@null" {
            std::os::unix::fs::symlink("/dev/null", etc_dir.join(name)).unwrap();
        } else {
            fs::write(etc_dir.join(name), content).unwrap();
        }
    }
    mgr.audit(&profile).await.unwrap()
}

fn symlinks_item(items: &[AuditItem]) -> &AuditItem {
    items
        .iter()
        .find(|i| i.key == "fs.protected_symlinks")
        .expect("fs.protected_symlinks audited")
}

#[tokio::test]
async fn later_sysctl_file_with_compliant_value_is_not_drift() {
    let items =
        audit_with_sysctl_files(&[("99-same.conf", "fs.protected_symlinks = 1\n")], &[]).await;
    let item = symlinks_item(&items);
    assert_eq!(
        item.status,
        AuditStatus::Pass,
        "same value cannot downgrade the rule: {:?}",
        item
    );
}

#[tokio::test]
async fn later_sysctl_file_with_conflicting_value_is_drift() {
    for line in [
        "fs.protected_symlinks = 0\n",
        "-fs.protected_symlinks=0\n",
        "fs/protected_symlinks = 0\n",
    ] {
        let items = audit_with_sysctl_files(&[("99-weak.conf", line)], &[]).await;
        let item = symlinks_item(&items);
        assert_eq!(
            item.status,
            AuditStatus::Drift,
            "line {:?}: {:?}",
            line,
            item
        );
        let note = item.note.clone().unwrap_or_default();
        assert!(
            note.contains("99-weak.conf") && note.contains("sets 0"),
            "note: {}",
            note
        );
    }
}

#[tokio::test]
async fn sysctl_files_ordered_before_ours_or_masked_do_not_shadow() {
    // 50-* is applied before our 80-* drop-in, so ours wins.
    let items =
        audit_with_sysctl_files(&[("50-early.conf", "fs.protected_symlinks = 0\n")], &[]).await;
    assert_eq!(symlinks_item(&items).status, AuditStatus::Pass);

    // A same-named file in /etc masked with /dev/null hides the vendor file entirely.
    let items = audit_with_sysctl_files(
        &[("99-weak.conf", "fs.protected_symlinks = 0\n")],
        &[("99-weak.conf", "@null")],
    )
    .await;
    assert_eq!(symlinks_item(&items).status, AuditStatus::Pass);

    // A same-named /etc file replaces (not merges with) the vendor file.
    let items = audit_with_sysctl_files(
        &[("99-weak.conf", "fs.protected_symlinks = 0\n")],
        &[(
            "99-weak.conf",
            "# nothing relevant here\nkernel.sysrq = 16\n",
        )],
    )
    .await;
    assert_eq!(symlinks_item(&items).status, AuditStatus::Pass);
}

#[tokio::test]
async fn last_writer_wins_across_sysctl_files() {
    let items = audit_with_sysctl_files(
        &[
            ("95-a.conf", "fs.protected_symlinks = 0\n"),
            ("99-b.conf", "fs.protected_symlinks = 1\n"),
        ],
        &[],
    )
    .await;
    assert_eq!(
        symlinks_item(&items).status,
        AuditStatus::Pass,
        "99-b restores a compliant value"
    );

    let items = audit_with_sysctl_files(
        &[
            ("95-a.conf", "fs.protected_symlinks = 1\n"),
            ("99-b.conf", "fs.protected_symlinks = 0\n"),
        ],
        &[],
    )
    .await;
    assert_eq!(
        symlinks_item(&items).status,
        AuditStatus::Drift,
        "99-b weakens the value last"
    );
}

#[tokio::test]
async fn posture_evaluates_listening_ports_and_weighted_scores() {
    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        st.active_units.insert("sshd.service".to_string());
        st.listening_ports.insert(22);
        st.listening_ports.insert(8080); // unexpected non-loopback port
    }

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (server, s_toml, s_sha) = loader.load_resolved("server-hardened").unwrap();
    let tx = mgr
        .begin_apply(&server, &s_toml, s_sha, Some(60))
        .await
        .unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    {
        let mut st = host.inner.lock().unwrap();
        st.resolved_props
            .insert("DNSSEC".to_string(), "yes".to_string());
        st.resolved_props
            .insert("DNSOverTLS".to_string(), "yes".to_string());
        st.resolved_props
            .insert("LLMNR".to_string(), "no".to_string());
        st.resolved_props
            .insert("MulticastDNS".to_string(), "no".to_string());
    }

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };

    let rep1 = evaluate_posture_report(&paths, Some(&server))
        .await
        .unwrap();
    let p_lo = rep1
        .items
        .iter()
        .find(|i| i.subsystem == "ports" && i.key == "tcp/5432")
        .unwrap();
    assert_eq!(p_lo.status, PostureStatus::Secured);

    let p_ssh = rep1
        .items
        .iter()
        .find(|i| i.subsystem == "ports" && i.key == "tcp/22")
        .unwrap();
    assert_eq!(p_ssh.status, PostureStatus::Expected);

    let p_8080 = rep1
        .items
        .iter()
        .find(|i| i.subsystem == "ports" && i.key == "tcp/8080")
        .unwrap();
    assert_eq!(p_8080.status, PostureStatus::Vulnerable);
    assert!(rep1.summary.profile_score.unwrap() < 100);
    assert!(rep1.summary.baseline_score <= rep1.summary.profile_score);

    // Close the unexpected external port 8080 -> profile_score reaches 100/100!
    host.inner.lock().unwrap().listening_ports.remove(&8080);
    let rep2 = evaluate_posture_report(&paths, Some(&server))
        .await
        .unwrap();
    assert_eq!(rep2.summary.vulnerable, 0);
    assert_eq!(rep2.summary.profile_score, Some(100));
}

// ---------------------------------------------------------------------------------------------
// firewalld: services that are already enabled must survive confirm untouched
// ---------------------------------------------------------------------------------------------

/// `ssh` is already enabled (runtime + permanent) in the `drop` zone that `server-hardened` selects.
fn host_with_ssh_already_in_drop() -> (TempDir, secure_profiled::AppConfig, FakeHost) {
    let (tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        st.fw_runtime_zones
            .get_mut("drop")
            .unwrap()
            .insert("ssh".to_string());
        st.fw_permanent_zones
            .get_mut("drop")
            .unwrap()
            .insert("ssh".to_string());
    }
    (tmp, cfg, host)
}

#[tokio::test]
async fn confirm_never_removes_an_already_enabled_firewalld_service() {
    let (_tmp, cfg, host) = host_with_ssh_already_in_drop();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (p, t, s) = build_loader(&cfg).load_resolved("server-hardened").unwrap();
    let tx = mgr.begin_apply(&p, &t, s, Some(60)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    let st = host.inner.lock().unwrap();
    assert!(
        !st.fw_events.iter().any(|e| e == "remove_runtime:drop:ssh"),
        "ssh was needlessly removed from the runtime zone: {:?}",
        st.fw_events
    );
    assert!(st.fw_runtime_zones["drop"].contains("ssh"));
    assert!(st.fw_permanent_zones["drop"].contains("ssh"));
}

#[tokio::test]
async fn failed_confirm_does_not_leave_ssh_disabled_in_the_zone() {
    let (_tmp, cfg, host) = host_with_ssh_already_in_drop();
    // Remove `ssh` from permanent `drop` so `persist_confirmed` actually invokes add_permanent_service.
    host.inner
        .lock()
        .unwrap()
        .fw_permanent_zones
        .get_mut("drop")
        .unwrap()
        .remove("ssh");
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (p, t, s) = build_loader(&cfg).load_resolved("server-hardened").unwrap();
    let tx = mgr.begin_apply(&p, &t, s, Some(60)).await.unwrap();

    // firewalld rejects permanent persistence right before confirm completes.
    host.inner.lock().unwrap().fail_fw_add_permanent = Some("ssh".to_string());
    assert!(
        mgr.confirm(Some(&tx.transaction_id)).await.is_err(),
        "confirm must report failure when permanent ssh persistence fails"
    );

    let st = host.inner.lock().unwrap();
    assert!(
        st.fw_runtime_zones["drop"].contains("ssh"),
        "ssh must still be enabled in 'drop' after failed confirm rollback (events: {:?})",
        st.fw_events
    );
}

// ---------------------------------------------------------------------------------------------
// advisor: systemd-analyze security parsing, SSH lockout safety, and live --probe fallback
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn advisor_analyzes_unit_and_falls_back_on_strict_protect_system_probe() {
    use secure_profiled::advisor::{
        analyze_unit, suggest_profile, AdvisorRole, AdvisorStrictness, ProbeOutcome,
        UnitProbeOptions,
    };

    let (_tmp, cfg, host) = setup_host_env();
    let sample_json = serde_json::json!([
        {"name": "PrivateTmp=", "description": "Private /tmp", "exposure": "0.2", "set": false},
        {"name": "ProtectSystem=", "description": "Protect OS tree", "exposure": "0.4", "set": false},
        {"name": "ProtectHome=", "description": "Protect /home", "exposure": "0.2", "set": false},
        {"name": "NoNewPrivileges=", "description": "No new privs", "exposure": "0.2", "set": false},
        {"name": "UMask=", "description": "File creation mask", "exposure": "0.1", "set": false},
        {"name": "RemoveIPC=", "description": "Not applicable", "exposure": null, "set": null},
        {"name": "LockPersonality=", "description": "Lock personality", "exposure": null, "set": true}
    ])
    .to_string();

    {
        let mut st = host.inner.lock().unwrap();
        st.unit_security_json
            .insert("nginx.service".to_string(), sample_json.clone());
        st.unit_security_json
            .insert("sshd.service".to_string(), sample_json);
        st.fail_unit_on_strict_protect_system
            .insert("nginx.service".to_string());
        st.listening_ports.insert(22);
        st.listening_ports.insert(80);
    }

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };

    // 1. SSH unit must never receive NoNewPrivileges or ProtectHome suggestions
    let ssh_rep = analyze_unit(
        &paths,
        "sshd.service",
        AdvisorStrictness::Strict,
        &UnitProbeOptions::default(),
    )
    .await
    .unwrap();
    assert!(!ssh_rep
        .suggestions
        .iter()
        .any(|s| matches!(s.directive.as_str(), "NoNewPrivileges" | "ProtectHome")));
    assert!(ssh_rep
        .suggestions
        .iter()
        .any(|s| s.directive == "PrivateTmp"));

    // 2. Live probe on nginx.service: ProtectSystem="strict" fails -> automatically falls back to "full"
    let nginx_rep = analyze_unit(
        &paths,
        "nginx.service",
        AdvisorStrictness::Strict,
        &UnitProbeOptions {
            run_probe: true,
            settle_millis: 0,
            test_cmd: Some("true".to_string()),
        },
    )
    .await
    .unwrap();
    let ps = nginx_rep
        .suggestions
        .iter()
        .find(|s| s.directive == "ProtectSystem")
        .expect("ProtectSystem suggestion");
    assert_eq!(ps.suggested_value.as_str(), Some("full"));
    assert_eq!(ps.probe_status, Some(ProbeOutcome::Passed));
    // Temporary probe drop-in must be cleaned up afterwards
    assert!(!cfg
        .run_root
        .join("systemd/system/nginx.service.d/90-secure-profiled-probe.conf")
        .exists());

    // 3. Profile suggestion detects live TCP/80 (http) and TCP/22 (ssh)
    let prof_rep = suggest_profile(&cfg, &paths, "auto-web", AdvisorRole::Server, "base")
        .await
        .unwrap();
    assert!(prof_rep.rendered_profile_toml.contains("\"http\""));
    assert!(prof_rep.rendered_profile_toml.contains("\"ssh\""));
}

// ---------------------------------------------------------------------------------------------
// firewalld permanent ownership & rollback on failed confirm
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn preexisting_permanent_firewalld_service_is_preserved_across_profile_switches() {
    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        // Admin previously enabled `http` permanently in `drop`, even though runtime `drop` lacks it
        st.fw_permanent_zones
            .get_mut("drop")
            .unwrap()
            .insert("http".to_string());
    }

    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);

    // 1. Apply and confirm `server-hardened` (zone = drop)
    let (srv, t1, s1) = loader.load_resolved("server-hardened").unwrap();
    let tx1 = mgr.begin_apply(&srv, &t1, s1, Some(60)).await.unwrap();
    mgr.confirm(Some(&tx1.transaction_id)).await.unwrap();

    // 2. Switch to `desktop-gaming` (zone = home) -> `http` in `drop` must remain untouched
    let (desk, t2, s2) = loader.load_resolved("desktop-gaming").unwrap();
    let tx2 = mgr.begin_apply(&desk, &t2, s2, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx2.transaction_id)).await.unwrap();

    let st = host.inner.lock().unwrap();
    assert!(
        st.fw_permanent_zones["drop"].contains("http"),
        "preexisting permanent service 'http' must never be removed when switching profiles"
    );
}

#[tokio::test]
async fn rollback_reverts_permanent_firewalld_services() {
    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);

    let (srv, t1, s1) = loader.load_resolved("server-hardened").unwrap();
    let tx1 = mgr.begin_apply(&srv, &t1, s1, Some(60)).await.unwrap();
    mgr.confirm(Some(&tx1.transaction_id)).await.unwrap();
    assert!(host.inner.lock().unwrap().fw_permanent_zones["drop"].contains("ssh"));

    // Simulate a subsequent `apply` followed by `rollback`: `ssh` in `drop` was preexisting
    // before the second transaction and must stay intact.
    let (desk, t2, s2) = loader.load_resolved("desktop-gaming").unwrap();
    let tx2 = mgr.begin_apply(&desk, &t2, s2, Some(30)).await.unwrap();
    mgr.rollback(Some(&tx2.transaction_id)).await.unwrap();

    let st = host.inner.lock().unwrap();
    assert!(st.fw_permanent_zones["drop"].contains("ssh"));
    assert!(!st.fw_permanent_zones["home"].contains("steam-streaming"));
}

// ---------------------------------------------------------------------------------------------
// critical recovery units & vendor ProtectSystem=strict exceptions
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn critical_recovery_units_and_vendor_strict_chronyd_are_guarded() {
    use secure_profiled::advisor::{analyze_unit, AdvisorStrictness, UnitProbeOptions};

    let (_tmp, cfg, host) = setup_host_env();
    let chrony_json = serde_json::json!([
        {"name": "NoNewPrivileges=", "description": "No new privs", "exposure": "0.2", "set": false},
        {"name": "ProtectClock=", "description": "Protect clock", "exposure": "0.2", "set": false},
        {"name": "PrivateDevices=", "description": "Private devices", "exposure": "0.2", "set": false},
        {"name": "RestrictRealtime=", "description": "Restrict realtime", "exposure": "0.1", "set": false},
        {"name": "UMask=", "description": "File creation mask", "exposure": "0.1", "set": false},
        {"name": "ProtectSystem=", "description": "Protect OS tree", "exposure": null, "set": true},
        {"name": "ProtectHome=", "description": "Protect /home", "exposure": null, "set": true},
        {"name": "PrivateTmp=", "description": "Private /tmp", "exposure": null, "set": true},
        {"name": "ProtectKernelTunables=", "description": "Protect tunables", "exposure": null, "set": true},
        {"name": "ProtectKernelModules=", "description": "Protect modules", "exposure": null, "set": true},
        {"name": "ProtectKernelLogs=", "description": "Protect kmsg", "exposure": null, "set": true},
        {"name": "ProtectControlGroups=", "description": "Protect cgroups", "exposure": null, "set": true},
        {"name": "LockPersonality=", "description": "Lock personality", "exposure": null, "set": true},
        {"name": "MemoryDenyWriteExecute=", "description": "W^X", "exposure": null, "set": true},
        {"name": "RestrictNamespaces=", "description": "Restrict namespaces", "exposure": null, "set": true},
        {"name": "RestrictSUIDSGID=", "description": "Restrict SUID", "exposure": null, "set": true}
    ])
    .to_string();

    {
        let mut st = host.inner.lock().unwrap();
        st.unit_security_json
            .insert("chronyd.service".to_string(), chrony_json);
        let mut props = BTreeMap::new();
        props.insert("ProtectSystem".to_string(), "strict".to_string());
        props.insert("NoNewPrivileges".to_string(), "no".to_string());
        props.insert("DevicePolicy".to_string(), "closed".to_string());
        st.unit_properties
            .insert("chronyd.service".to_string(), props);
    }

    // Profile targeting `emergency.service` or `rescue.service` must fail validation
    for crit in ["emergency.service", "rescue.service", "dbus.service"] {
        fs::write(
            cfg.etc_profiles_dir.join("bad-crit.toml"),
            format!(
                "[meta]\nname = \"bad-crit\"\n[services.hardening]\ntargets = [\"{}\"]\n[services.hardening.directives]\nPrivateTmp = true\n",
                crit
            ),
        )
        .unwrap();
        assert!(
            build_loader(&cfg).load_resolved("bad-crit").is_err(),
            "profile targeting critical unit '{}' must be rejected",
            crit
        );
    }

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };

    // Advisor must refuse analyzing `emergency.service`
    assert!(analyze_unit(
        &paths,
        "emergency.service",
        AdvisorStrictness::Strict,
        &UnitProbeOptions::default(),
    )
    .await
    .is_err());

    // Advisor on vendor ProtectSystem=strict `chronyd.service` skips ProtectClock & NoNewPrivileges
    let rep = analyze_unit(
        &paths,
        "chronyd.service",
        AdvisorStrictness::Strict,
        &UnitProbeOptions::default(),
    )
    .await
    .unwrap();
    assert!(!rep.suggestions.iter().any(|s| matches!(
        s.directive.as_str(),
        "ProtectClock" | "NoNewPrivileges" | "PrivateDevices" | "RestrictRealtime"
    )));
    assert!(rep.suggestions.iter().any(|s| s.directive == "UMask"));
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.contains("ProtectSystem=strict")));
    // With 1/5 unhardened controls, estimated exposure is ~2.0 (<= 4.0) -> recommend leaving untouched
    assert!(rep.recommend_leave_untouched);
    assert!(rep
        .rendered_toml_override
        .contains("leave this vendor unit unmodified"));
}

// ---------------------------------------------------------------------------------------------
// fail-closed firewalld rollback, posture live-firewall check, and last_transaction
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn failed_firewalld_permanent_rollback_enters_recovery_required() {
    use secure_profiled::transaction::TransactionOutcome;
    use std::os::unix::fs::PermissionsExt;

    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);

    // 1. Apply and confirm `server-hardened` (`ssh` added permanently to `drop`)
    let (srv, t1, s1) = loader.load_resolved("server-hardened").unwrap();
    let tx1 = mgr.begin_apply(&srv, &t1, s1, Some(60)).await.unwrap();
    mgr.confirm(Some(&tx1.transaction_id)).await.unwrap();

    // 2. Apply `desktop-gaming`, then cause `confirm` to fail in `SysctlBackend` AFTER
    //    `FirewalldBackend::persist_confirmed` already added `steam-streaming` permanently to `home`,
    //    while `firewalld_remove_permanent_service("home", "steam-streaming")` also fails during rollback.
    let (desk, t2, s2) = loader.load_resolved("desktop-gaming").unwrap();
    let tx2 = mgr.begin_apply(&desk, &t2, s2, Some(30)).await.unwrap();

    struct PermGuard(PathBuf);
    impl Drop for PermGuard {
        fn drop(&mut self) {
            fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755)).ok();
        }
    }
    let sysctl_dir = cfg.etc_root.join("sysctl.d");
    fs::set_permissions(&sysctl_dir, fs::Permissions::from_mode(0o555)).unwrap();
    let _perm_guard = PermGuard(sysctl_dir.clone());
    {
        let mut st = host.inner.lock().unwrap();
        st.fail_fw_remove_permanent = Some("steam-streaming".to_string());
    }

    let confirm_res = mgr.confirm(Some(&tx2.transaction_id)).await;
    drop(_perm_guard);

    assert!(
        confirm_res.is_err(),
        "confirm + rollback must fail closed when firewalld permanent revert fails"
    );

    let state = mgr.load_state().unwrap();
    assert!(state.recovery_required);
    let last = state.last_transaction.expect("last_transaction recorded");
    assert_eq!(last.outcome, TransactionOutcome::RollbackFailed);
    assert!(last
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("steam-streaming"));
}

#[tokio::test]
async fn posture_marks_profile_port_vulnerable_when_missing_from_live_firewalld() {
    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        st.fw_default_zone = "home".to_string();
        // Profile `desktop-gaming` allows `kdeconnect` (1716), but live firewalld `home` lacks it
        st.fw_runtime_zones.get_mut("home").unwrap().clear();
    }

    let loader = build_loader(&cfg);
    let (gaming, _, _) = loader.load_resolved("desktop-gaming").unwrap();

    {
        let mut st = host.inner.lock().unwrap();
        st.listening_ports.insert(1716);
    }

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };

    let rep = evaluate_posture_report(&paths, Some(&gaming))
        .await
        .unwrap();
    let kde = rep
        .items
        .iter()
        .find(|i| i.subsystem == "ports" && i.key == "tcp/1716")
        .unwrap();
    assert_eq!(
        kde.status,
        PostureStatus::Vulnerable,
        "port permitted in profile but absent from live firewalld must not be EXPECTED"
    );
}

// ---------------------------------------------------------------------------------------------
// structured audit journal (`history`) & support-bundle verification
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn audit_journal_records_apply_confirm_rollback_and_filters_by_since() {
    use secure_profiled::audit_log::{parse_since_duration, AuditActor};

    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host));
    let loader = build_loader(&cfg);

    let actor = AuditActor {
        uid: 1000,
        user: "martin".to_string(),
        source: "dbus".to_string(),
    };

    // 1. Apply and confirm `desktop-gaming`
    let (desk, t1, s1) = loader.load_resolved("desktop-gaming").unwrap();
    let tx1 = mgr
        .begin_apply_with_actor(&desk, &t1, s1, Some(30), &actor)
        .await
        .unwrap();
    mgr.confirm_with_actor(Some(&tx1.transaction_id), &actor)
        .await
        .unwrap();

    // 2. Apply `server-hardened` and explicitly roll back
    let (srv, t2, s2) = loader.load_resolved("server-hardened").unwrap();
    let tx2 = mgr
        .begin_apply_with_actor(&srv, &t2, s2, Some(60), &actor)
        .await
        .unwrap();
    mgr.rollback_with_actor(Some(&tx2.transaction_id), &actor)
        .await
        .unwrap();

    let seven_days = parse_since_duration("7d").unwrap();
    assert_eq!(seven_days, 7 * 86_400);

    let entries = mgr.read_audit_history(Some(seven_days)).unwrap();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0].action, "apply");
    assert_eq!(entries[0].profile, "desktop-gaming");
    assert_eq!(entries[0].uid, 1000);
    assert_eq!(entries[0].user, "martin");
    assert_eq!(entries[0].outcome, "success");

    assert_eq!(entries[1].action, "confirm");
    assert_eq!(entries[1].profile, "desktop-gaming");
    assert_eq!(entries[1].outcome, "success");

    assert_eq!(entries[2].action, "apply");
    assert_eq!(entries[2].profile, "server-hardened");
    assert_eq!(entries[2].outcome, "success");

    assert_eq!(entries[3].action, "rollback");
    assert_eq!(entries[3].profile, "server-hardened");
    assert_eq!(entries[3].outcome, "success");
}

// ---------------------------------------------------------------------------------------------
// v1.1.0-rc.1 P0 regression tests: transaction phase guards, firewalld rollback order,
// write-ahead manifest, idempotent units/resolved rollback, and empty resolved transition
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn confirm_rejects_snapshotted_transaction_before_runtime_applied() {
    use secure_profiled::transaction::{ActiveState, PendingTransaction, TransactionPhase};

    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host));

    // Simulate a transaction still in `Snapshotted` phase (while `apply_runtime` is in progress)
    let st = ActiveState {
        pending_transaction: Some(PendingTransaction {
            transaction_id: "tx-snapshotted-only".to_string(),
            target_profile: "desktop-gaming".to_string(),
            target_sha256: "deadbeef".to_string(),
            timeout_secs: 30,
            phase: TransactionPhase::Snapshotted,
            started_epoch_secs: 0,
        }),
        ..Default::default()
    };
    fs::create_dir_all(&cfg.state_dir).unwrap();
    fs::write(
        cfg.state_dir.join("state.json"),
        serde_json::to_string_pretty(&st).unwrap(),
    )
    .unwrap();

    let err = mgr
        .confirm(Some("tx-snapshotted-only"))
        .await
        .expect_err("confirm must reject a transaction still in Snapshotted phase");
    assert!(
        err.to_string().contains("Snapshotted"),
        "unexpected error message: {}",
        err
    );
}

#[tokio::test]
async fn corrupted_firewalld_manifest_fails_closed() {
    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host));
    let loader = build_loader(&cfg);

    fs::create_dir_all(&cfg.state_dir).unwrap();
    fs::write(
        cfg.state_dir.join("firewalld-owned.json"),
        "{corrupted-json",
    )
    .unwrap();

    let (desk, toml, sha) = loader.load_resolved("desktop-gaming").unwrap();
    let err = mgr
        .begin_apply(&desk, &toml, sha, Some(30))
        .await
        .expect_err("corrupted firewalld-owned.json must fail closed");
    assert!(
        err.to_string()
            .contains("Corrupted firewalld ownership manifest"),
        "unexpected error: {}",
        err
    );
}

#[tokio::test]
async fn transitioning_to_profile_without_resolved_removes_old_managed_dropin() {
    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host));
    let loader = build_loader(&cfg);

    // 1. Apply and confirm `base` (configures systemd-resolved)
    let (base, t1, s1) = loader.load_resolved("base").unwrap();
    let tx1 = mgr.begin_apply(&base, &t1, s1, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx1.transaction_id)).await.unwrap();
    let managed_resolved = cfg
        .etc_root
        .join("systemd/resolved.conf.d/80-secure-profiled-managed.conf");
    assert!(managed_resolved.exists());

    // 2. Create a profile without any `[network.resolved]` settings
    let no_res_toml = r#"
[meta]
name = "no-resolved"
description = "Profile without resolved configuration"
rollback_timeout = 30

[kernel.sysctl]
"kernel.kptr_restrict" = 1
"#;
    fs::write(cfg.etc_profiles_dir.join("no-resolved.toml"), no_res_toml).unwrap();
    let (no_res, t2, s2) = loader.load_resolved("no-resolved").unwrap();

    // Verify R-01: runtime apply immediately removes stale /etc drop-in and rollback restores it
    let tx_rb = mgr
        .begin_apply(&no_res, &t2, s2.clone(), Some(30))
        .await
        .unwrap();
    assert!(
        !managed_resolved.exists(),
        "stale 80-secure-profiled-managed.conf must be removed immediately during runtime apply"
    );
    mgr.rollback(Some(&tx_rb.transaction_id)).await.unwrap();
    assert!(
        managed_resolved.exists(),
        "rollback must restore previous 80-secure-profiled-managed.conf"
    );

    // Confirming permanently removes the stale drop-in
    let tx2 = mgr.begin_apply(&no_res, &t2, s2, Some(30)).await.unwrap();
    assert!(!managed_resolved.exists());
    mgr.confirm(Some(&tx2.transaction_id)).await.unwrap();
    assert!(
        !managed_resolved.exists(),
        "stale 80-secure-profiled-managed.conf must remain removed after confirm"
    );
}

#[tokio::test]
async fn firewalld_rollback_restores_default_zone_before_removing_services() {
    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);

    // Enable active remote SSH session so `ssh` is added to `drop` during `server-hardened`
    {
        let mut st = host.inner.lock().unwrap();
        st.has_remote_ssh_session = true;
    }

    let (srv, t1, s1) = loader.load_resolved("server-hardened").unwrap();
    let tx1 = mgr.begin_apply(&srv, &t1, s1, Some(60)).await.unwrap();

    // Clear recorded events before rollback so we inspect exact rollback ordering
    host.inner.lock().unwrap().fw_events.clear();
    mgr.rollback(Some(&tx1.transaction_id)).await.unwrap();

    let events = host.inner.lock().unwrap().fw_events.clone();
    let zone_idx = events
        .iter()
        .position(|e| e == "set_default_zone:FedoraWorkstation")
        .expect("default zone must be restored");
    if let Some(rem_idx) = events.iter().position(|e| e == "remove_runtime:drop:ssh") {
        assert!(
            zone_idx < rem_idx,
            "default zone must be restored BEFORE removing ssh from drop: {:?}",
            events
        );
    }
}

// ---------------------------------------------------------------------------------------------
// v1.1.0-rc.3 P1/P2 regression tests: parent meta.name enforcement, manually opened firewall
// service vs active profile, and global resolved drop-in ordering + /dev/null masks
// ---------------------------------------------------------------------------------------------

#[test]
fn enforce_rejects_renamed_signed_parent_profile() {
    use secure_profiled::signing::{generate_keypair, sign_profile_file, SignaturePolicy};

    let (_tmp, mut cfg, _host) = setup_host_env();
    cfg.signature_policy = SignaturePolicy::Enforce;

    let priv_key = cfg.state_dir.join("signing.key");
    let pub_key = cfg.trusted_keys_dir.join("admin.pub");
    generate_keypair(&priv_key, &pub_key).unwrap();

    // Sign `desktop-gaming` legitimately, then copy both `.toml` and `.toml.sig` to `base.toml`
    // in `etc_profiles_dir` to attempt a signed-parent substitution attack.
    let desk_src = cfg.profiles_dir.join("desktop-gaming.toml");
    let desk_copy = cfg.etc_profiles_dir.join("desktop-gaming.toml");
    fs::copy(&desk_src, &desk_copy).unwrap();
    let sig_copy = sign_profile_file(&desk_copy, &priv_key).unwrap();

    fs::copy(&desk_copy, cfg.etc_profiles_dir.join("base.toml")).unwrap();
    fs::copy(&sig_copy, cfg.etc_profiles_dir.join("base.toml.sig")).unwrap();

    // Sign child `cis-server-l1`
    let srv_src = cfg.profiles_dir.join("cis-server-l1.toml");
    let srv_copy = cfg.etc_profiles_dir.join("cis-server-l1.toml");
    fs::copy(&srv_src, &srv_copy).unwrap();
    sign_profile_file(&srv_copy, &priv_key).unwrap();

    let loader = build_loader(&cfg);
    let err = loader
        .load_resolved("cis-server-l1")
        .expect_err("renamed signed parent profile must be rejected");
    assert!(
        err.to_string().contains("meta.name"),
        "unexpected error: {}",
        err
    );
}

#[tokio::test]
async fn posture_marks_manually_opened_firewall_port_vulnerable_when_not_in_profile() {
    use secure_profiled::posture::{evaluate_posture_report, PostureStatus};
    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);

    let (base, t1, s1) = loader.load_resolved("base").unwrap();
    let tx1 = mgr.begin_apply(&base, &t1, s1, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx1.transaction_id)).await.unwrap();

    // Manually open `http` in firewalld runtime zone `public` without adding it to `base.toml`
    {
        let mut st = host.inner.lock().unwrap();
        st.fw_runtime_zones
            .entry("public".to_string())
            .or_default()
            .insert("http".to_string());
        st.listening_ports.insert(80);
    }

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };
    let rep = evaluate_posture_report(&paths, Some(&base)).await.unwrap();
    let http_item = rep
        .items
        .iter()
        .find(|i| i.subsystem == "ports" && i.key == "tcp/80")
        .expect("tcp/80 present");
    assert_eq!(http_item.status, PostureStatus::Vulnerable);
}

// ---------------------------------------------------------------------------------------------
// v1.1.0-rc.5 regression tests: idempotent retry after failed rollback reload,
// advisor --probe failure recovery, concurrent audit.jsonl rotation, and live unit property drift
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn units_and_resolved_rollback_retry_is_idempotent_after_failed_reload() {
    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);

    let unit_dir = cfg.etc_root.join("systemd/system");
    fs::create_dir_all(&unit_dir).unwrap();
    fs::write(unit_dir.join("nginx.service"), "").unwrap();
    let (srv, t1, s1) = loader.load_resolved("server-hardened").unwrap();
    let tx = mgr.begin_apply(&srv, &t1, s1, Some(60)).await.unwrap();

    // Simulate `systemctl daemon-reload` failing during the first rollback attempt
    {
        let mut st = host.inner.lock().unwrap();
        st.fail_systemctl_subcommand = Some("daemon-reload".to_string());
    }
    let err = mgr
        .rollback(Some(&tx.transaction_id))
        .await
        .expect_err("first rollback must fail on daemon-reload and enter RECOVERY_REQUIRED");
    assert!(err.to_string().contains("RECOVERY_REQUIRED"));
    assert!(mgr.load_state().unwrap().recovery_required);

    // Clear the transient systemctl fault and retry rollback: even though the drop-in files
    // were already unlinked during attempt #1, dirty markers must trigger daemon-reload + restart.
    {
        let mut st = host.inner.lock().unwrap();
        st.fail_systemctl_subcommand = None;
        st.systemctl_calls.clear();
    }
    mgr.rollback(Some(&tx.transaction_id))
        .await
        .expect("second rollback retry must succeed and clear RECOVERY_REQUIRED");
    assert!(!mgr.load_state().unwrap().recovery_required);

    let calls = host.inner.lock().unwrap().systemctl_calls.clone();
    assert!(
        calls
            .iter()
            .any(|c| c == &vec!["daemon-reload".to_string()]),
        "retry must still run daemon-reload: {:?}",
        calls
    );
    assert!(
        calls
            .iter()
            .any(|c| c == &vec!["try-restart".to_string(), "nginx.service".to_string()]),
        "retry must still restart nginx.service via units-dirty marker: {:?}",
        calls
    );
}

#[tokio::test]
async fn concurrent_audit_log_rotation_preserves_all_entries() {
    use secure_profiled::audit_log::{AuditActor, AuditLogger};

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().to_path_buf();

    // Seed audit.jsonl just below the 2 MiB rotation threshold
    let seed_logger = AuditLogger::new(state_dir.clone());
    let actor = AuditActor {
        uid: 1000,
        user: "martin".to_string(),
        source: "test".to_string(),
    };
    let big_detail = "x".repeat(4000);
    for _ in 0..520 {
        seed_logger
            .try_append(
                &actor,
                "audit",
                "base",
                None,
                "success",
                Some(big_detail.clone()),
            )
            .unwrap();
    }

    // Spawn two concurrent tasks that push the log past 2 MiB simultaneously
    let d1 = state_dir.clone();
    let d2 = state_dir.clone();
    let t1 = tokio::spawn(async move {
        let l = AuditLogger::new(d1);
        let a = AuditActor {
            uid: 1000,
            user: "worker1".to_string(),
            source: "dbus".to_string(),
        };
        for i in 0..25 {
            l.try_append(
                &a,
                "apply",
                "base",
                None,
                "success",
                Some(format!("w1-{}", i)),
            )
            .unwrap();
        }
    });
    let t2 = tokio::spawn(async move {
        let l = AuditLogger::new(d2);
        let a = AuditActor {
            uid: 0,
            user: "worker2".to_string(),
            source: "offline-cli".to_string(),
        };
        for i in 0..25 {
            l.try_append(
                &a,
                "confirm",
                "base",
                None,
                "success",
                Some(format!("w2-{}", i)),
            )
            .unwrap();
        }
    });
    t1.await.unwrap();
    t2.await.unwrap();

    let entries = seed_logger.read_entries(None).unwrap();
    let w1_count = entries.iter().filter(|e| e.user == "worker1").count();
    let w2_count = entries.iter().filter(|e| e.user == "worker2").count();
    assert_eq!(w1_count, 25);
    assert_eq!(w2_count, 25);
}

#[tokio::test]
async fn units_audit_detects_live_property_override_by_higher_priority_dropin() {
    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);

    let unit_dir = cfg.etc_root.join("systemd/system");
    fs::create_dir_all(&unit_dir).unwrap();
    fs::write(unit_dir.join("nginx.service"), "").unwrap();
    let (srv, t1, s1) = loader.load_resolved("server-hardened").unwrap();
    let tx = mgr.begin_apply(&srv, &t1, s1, Some(60)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    // Simulate a later 90-local.conf drop-in overriding `ProtectSystem=no` on `nginx.service`
    {
        let mut st = host.inner.lock().unwrap();
        st.unit_properties
            .entry("nginx.service".to_string())
            .or_default()
            .insert("ProtectSystem".to_string(), "no".to_string());
    }

    let items = mgr.audit(&srv).await.unwrap();
    let drift_item = items
        .iter()
        .find(|i| i.subsystem == "systemd-units" && i.key == "nginx.service:ProtectSystem")
        .expect("live ProtectSystem drift must be reported");
    assert!(!drift_item.compliant);
    assert_eq!(drift_item.actual, "no");
}

#[test]
fn ipv4_mapped_ipv6_loopback_addr_is_classified_as_loopback() {
    let addr: std::net::Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
    assert!(addr.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()));
    let ext: std::net::Ipv6Addr = "::ffff:192.0.2.10".parse().unwrap();
    assert!(!ext.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()));
}

#[test]
fn vendor_profiles_can_be_signed_and_verified_via_etc_signatures_dir() {
    use secure_profiled::signing::{
        detached_sig_target, generate_keypair, sign_profile_to_sig_path, SignaturePolicy,
    };
    use std::os::unix::fs::PermissionsExt;

    let (tmp, mut cfg, _host) = setup_host_env();
    // Simulate a read-only /usr/lib/secure-profiled/profiles directory
    let ro_vendor = tmp.path().join("ro-usr-profiles");
    fs::create_dir_all(&ro_vendor).unwrap();
    fs::copy(
        cfg.profiles_dir.join("base.toml"),
        ro_vendor.join("base.toml"),
    )
    .unwrap();
    fs::copy(
        cfg.profiles_dir.join("desktop-gaming.toml"),
        ro_vendor.join("desktop-gaming.toml"),
    )
    .unwrap();
    struct VendorPermGuard(PathBuf);
    impl Drop for VendorPermGuard {
        fn drop(&mut self) {
            fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755)).ok();
        }
    }
    fs::set_permissions(&ro_vendor, fs::Permissions::from_mode(0o555)).unwrap();
    let _ro_guard = VendorPermGuard(ro_vendor.clone());

    cfg.profiles_dir = ro_vendor.clone();
    cfg.signatures_dir = tmp.path().join("etc-signatures");
    cfg.signature_policy = SignaturePolicy::Enforce;

    let priv_key = cfg.state_dir.join("signing.key");
    let pub_key = cfg.trusted_keys_dir.join("admin.pub");
    generate_keypair(&priv_key, &pub_key).unwrap();

    // Sign both vendor profiles into `/etc/secure-profiled/signatures/` without writing to `/usr`
    sign_profile_to_sig_path(
        &ro_vendor.join("base.toml"),
        &priv_key,
        &detached_sig_target(
            &ro_vendor.join("base.toml"),
            &ro_vendor,
            &cfg.signatures_dir,
        ),
    )
    .unwrap();
    sign_profile_to_sig_path(
        &ro_vendor.join("desktop-gaming.toml"),
        &priv_key,
        &detached_sig_target(
            &ro_vendor.join("desktop-gaming.toml"),
            &ro_vendor,
            &cfg.signatures_dir,
        ),
    )
    .unwrap();

    let loader = build_loader(&cfg);
    let rep = loader.verify_profile_signatures("desktop-gaming").unwrap();
    assert!(rep.verified);
    assert!(loader.load_resolved("desktop-gaming").is_ok());

    drop(_ro_guard);
}

#[tokio::test]
async fn firewalld_rollback_preserves_ssh_if_restoring_default_zone_fails() {
    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);

    {
        let mut st = host.inner.lock().unwrap();
        st.has_remote_ssh_session = true;
    }

    let (srv, t1, s1) = loader.load_resolved("server-hardened").unwrap();
    let tx = mgr.begin_apply(&srv, &t1, s1, Some(60)).await.unwrap();

    // Inject failure when restoring the initial default zone during rollback
    {
        let mut st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "drop");
        assert!(st.fw_runtime_zones["drop"].contains("ssh"));
        st.fail_fw_set_default_zone = Some("FedoraWorkstation".to_string());
    }

    let rb_err = mgr.rollback(Some(&tx.transaction_id)).await.unwrap_err();
    assert!(
        rb_err.to_string().contains("RECOVERY_REQUIRED"),
        "expected RECOVERY_REQUIRED error, got: {rb_err}"
    );

    let st = host.inner.lock().unwrap();
    assert_eq!(st.fw_default_zone, "drop");
    assert!(
        st.fw_runtime_zones["drop"].contains("ssh"),
        "ssh must remain allowed in active 'drop' zone when restoring previous zone fails"
    );
}

#[tokio::test]
async fn firewalld_rollback_preserves_active_ssh_and_cockpit_in_same_default_zone() {
    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        // Initial default zone is `FedoraWorkstation` without `ssh` or `cockpit`
        assert_eq!(st.fw_default_zone, "FedoraWorkstation");
        assert!(!st.fw_runtime_zones["FedoraWorkstation"].contains("ssh"));
        assert!(!st.fw_runtime_zones["FedoraWorkstation"].contains("cockpit"));
        st.has_remote_ssh_session = true;
        st.active_units.insert("cockpit.socket".to_string());
        st.listening_ports.insert(9090);
    }

    // Target profile keeps the SAME default zone (`FedoraWorkstation`) without listing ssh/cockpit
    fs::write(
        cfg.etc_profiles_dir.join("same-zone-mgmt.toml"),
        r#"
[meta]
name = "same-zone-mgmt"
inherits = "base"

[network.firewall]
required = true
default_zone = "FedoraWorkstation"
open_services = ["mdns"]
"#,
    )
    .unwrap();

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (prof, toml_str, sha) = loader.load_resolved("same-zone-mgmt").unwrap();

    let tx1 = mgr
        .begin_apply(&prof, &toml_str, sha.clone(), Some(30))
        .await
        .unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert!(st.fw_runtime_zones["FedoraWorkstation"].contains("ssh"));
        assert!(st.fw_runtime_zones["FedoraWorkstation"].contains("cockpit"));
        assert!(st.fw_runtime_zones["FedoraWorkstation"].contains("mdns"));
    }

    // Roll back while remote SSH & Cockpit are still active -> ssh & cockpit stay open, mdns removed
    mgr.rollback(Some(&tx1.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "FedoraWorkstation");
        assert!(
            st.fw_runtime_zones["FedoraWorkstation"].contains("ssh"),
            "active remote SSH session must not be severed on same-zone rollback"
        );
        assert!(
            st.fw_runtime_zones["FedoraWorkstation"].contains("cockpit"),
            "active Cockpit console must not be severed on same-zone rollback"
        );
        assert!(!st.fw_runtime_zones["FedoraWorkstation"].contains("mdns"));
    }

    // Simulate a clean host state where SSH & Cockpit sessions are no longer active
    // (even if sshd.service remains enabled so apply temporarily opens ssh):
    // rolling back in the same zone removes ssh & cockpit cleanly.
    fs::remove_file(cfg.state_dir.join("firewalld-owned.json")).ok();
    {
        let mut st = host.inner.lock().unwrap();
        st.fw_runtime_zones
            .get_mut("FedoraWorkstation")
            .unwrap()
            .clear();
        st.has_remote_ssh_session = false;
        st.active_units.insert("sshd.service".to_string());
        st.active_units.remove("cockpit.socket");
        st.listening_ports.remove(&9090);
    }
    let tx2 = mgr
        .begin_apply(&prof, &toml_str, sha, Some(30))
        .await
        .unwrap();
    assert!(
        host.inner.lock().unwrap().fw_runtime_zones["FedoraWorkstation"].contains("ssh"),
        "apply should temporarily open ssh while sshd.service is active"
    );
    mgr.rollback(Some(&tx2.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert!(!st.fw_runtime_zones["FedoraWorkstation"].contains("ssh"));
        assert!(!st.fw_runtime_zones["FedoraWorkstation"].contains("cockpit"));
    }
}

#[tokio::test]
async fn boot_firmware_cmdline_secure_boot_and_cpu_mitigations_evaluated_in_doctor_posture_and_audit(
) {
    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        st.secure_boot = Some(false);
        st.tpm_present = true;
        st.lockdown_mode = Some("none".to_string());
        st.iommu_enabled = Some(false);
        st.kernel_cmdline = Some(
            "BOOT_IMAGE=/vmlinuz-7.3 ro root=UUID=1234 mitigations=off enforcing=0 lockdown=none"
                .to_string(),
        );
        st.cpu_vulnerabilities.insert(
            "spectre_v2".to_string(),
            "Mitigation: PTE Inversion; VMX: conditional cache flushes, SMT vulnerable".to_string(),
        );
        st.cpu_vulnerabilities
            .insert("meltdown".to_string(), "Not affected".to_string());
    }

    // 1. doctor (`SystemCapabilities::probe_with_ops`) surfaces cmdline flags & vulnerable CPU mitigations
    let caps = SystemCapabilities::probe_with_ops(&cfg, &host).await;
    assert!(caps.boot.uefi);
    assert_eq!(caps.boot.secure_boot, Some(false));
    assert!(caps.boot.tpm_present);
    assert_eq!(caps.boot.lockdown_mode.as_deref(), Some("none"));
    assert_eq!(caps.boot.iommu_enabled, Some(false));
    assert_eq!(caps.boot.cmdline_warnings.len(), 3);
    assert_eq!(caps.boot.vulnerable_cpu_mitigations.len(), 1);
    assert!(caps
        .warnings
        .iter()
        .any(|w| w.contains("CPU speculative execution mitigations")));
    assert!(caps
        .warnings
        .iter()
        .any(|w| w.contains("non-enforcing permissive mode")));

    // 2. posture flags secure_boot, kernel_lockdown, cmdline_hardening, cpu_mitigations, and iommu as VULNERABLE
    let loader = build_loader(&cfg);
    let (cis_l1, canon_cis, sha_cis) = loader.load_resolved("cis-server-l1").unwrap();
    assert!(cis_l1.meta.check_secure_boot);
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };
    let report = evaluate_posture_report(&paths, Some(&cis_l1))
        .await
        .unwrap();
    for key in [
        "secure_boot",
        "kernel_lockdown",
        "cmdline_hardening",
        "cpu_mitigations",
        "iommu",
    ] {
        let item = report
            .items
            .iter()
            .find(|i| i.key == key)
            .unwrap_or_else(|| panic!("missing posture item '{}'", key));
        assert_eq!(
            item.status,
            PostureStatus::Vulnerable,
            "key '{}' should be VULNERABLE",
            key
        );
    }

    // 3. audit reports firmware-passive/secure_boot DRIFT when cis-server-l1 is active and Secure Boot is off
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    mgr.begin_apply(&cis_l1, &canon_cis, sha_cis, Some(30))
        .await
        .unwrap();
    mgr.confirm(None).await.unwrap();
    let audit_items = mgr.audit(&cis_l1).await.unwrap();
    let sb_audit = audit_items
        .iter()
        .find(|i| i.subsystem == "firmware-passive" && i.key == "secure_boot")
        .expect("missing firmware-passive secure_boot audit item");
    assert_eq!(sb_audit.status, AuditStatus::Drift);
    assert_eq!(sb_audit.actual, "disabled");

    // 4. Switching to desktop-gaming documents Secure Boot trade-off -> posture marks secure_boot EXPECTED
    let (gaming, _, _) = loader.load_resolved("desktop-gaming").unwrap();
    assert!(!gaming.meta.check_secure_boot);
    let gaming_report = evaluate_posture_report(&paths, Some(&gaming))
        .await
        .unwrap();
    let gaming_sb = gaming_report
        .items
        .iter()
        .find(|i| i.subsystem == "firmware" && i.key == "secure_boot")
        .unwrap();
    assert_eq!(gaming_sb.status, PostureStatus::Expected);

    // 5. Enabling Secure Boot + integrity lockdown + clean cmdline + IOMMU -> SECURED & audit PASS
    {
        let mut st = host.inner.lock().unwrap();
        st.secure_boot = Some(true);
        st.lockdown_mode = Some("integrity".to_string());
        st.iommu_enabled = Some(true);
        st.kernel_cmdline =
            Some("BOOT_IMAGE=/vmlinuz-7.3 ro root=UUID=1234 rhgb quiet".to_string());
        st.cpu_vulnerabilities.insert(
            "spectre_v2".to_string(),
            "Mitigation: Enhanced IBRS".to_string(),
        );
    }
    let clean_report = evaluate_posture_report(&paths, Some(&cis_l1))
        .await
        .unwrap();
    for key in [
        "secure_boot",
        "kernel_lockdown",
        "cmdline_hardening",
        "cpu_mitigations",
        "iommu",
    ] {
        let item = clean_report.items.iter().find(|i| i.key == key).unwrap();
        assert_eq!(
            item.status,
            PostureStatus::Secured,
            "key '{}' should be SECURED",
            key
        );
    }
    let clean_audit = mgr.audit(&cis_l1).await.unwrap();
    let sb_pass = clean_audit
        .iter()
        .find(|i| i.subsystem == "firmware-passive" && i.key == "secure_boot")
        .unwrap();
    assert_eq!(sb_pass.status, AuditStatus::Pass);
}

#[tokio::test]
async fn wizard_builds_probes_and_saves_tailored_server_and_workstation_profiles() {
    use secure_profiled::advisor::{
        build_wizard_profile, AdvisorRole, AdvisorStrictness, WizardSpec,
    };

    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        st.secure_boot = Some(true);
        st.active_units.insert("nginx.service".to_string());
        st.listening_ports.insert(22);
        st.listening_ports.insert(443);
        st.unit_security_json.insert(
            "nginx.service".to_string(),
            r#"[
                {"name":"ProtectSystem=","exposure":0.4,"set":false},
                {"name":"PrivateTmp=","exposure":0.2,"set":false},
                {"name":"NoNewPrivileges=","exposure":0.2,"set":false}
            ]"#
            .to_string(),
        );
        let mut nginx_props = BTreeMap::new();
        nginx_props.insert("ActiveState".to_string(), "active".to_string());
        nginx_props.insert("SubState".to_string(), "running".to_string());
        nginx_props.insert("Result".to_string(), "success".to_string());
        nginx_props.insert("NRestarts".to_string(), "0".to_string());
        nginx_props.insert("Type".to_string(), "forking".to_string());
        st.unit_properties
            .insert("nginx.service".to_string(), nginx_props);
        st.fail_unit_on_strict_protect_system
            .insert("nginx.service".to_string());
    }

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };

    let spec = WizardSpec {
        name: "my-web-server".to_string(),
        description: Some("Custom hardened web server".to_string()),
        role: AdvisorRole::Server,
        inherits: "cis-server-l1".to_string(),
        firewall_zone: Some("drop".to_string()),
        open_services: Some(vec!["ssh".to_string(), "https".to_string()]),
        dnssec: None,
        dns_over_tls: None,
        multicast_dns: None,
        containers_or_flatpak: Some(true),
        check_secure_boot: Some(true),
        harden_units: vec!["nginx.service".to_string()],
        unit_strictness: AdvisorStrictness::Strict,
        probe_units: true,
        test_cmd: None,
        sysctl_overrides: Default::default(),
    };

    let report = build_wizard_profile(&cfg, &paths, &spec).await.unwrap();
    assert_eq!(report.name, "my-web-server");
    assert_eq!(report.unit_reports.len(), 1);
    assert!(report.unit_reports[0].probe_executed);

    // Save to etc_profiles_dir and verify ProfileLoader resolves & validates it cleanly
    let saved_path = cfg.etc_profiles_dir.join("my-web-server.toml");
    fs::write(&saved_path, &report.rendered_profile_toml).unwrap();

    let loader = build_loader(&cfg);
    let (resolved, _, _) = loader.load_resolved("my-web-server").unwrap();
    assert_eq!(resolved.meta.name, "my-web-server");
    assert!(resolved.meta.check_secure_boot);
    assert!(resolved
        .network
        .firewall
        .open_services
        .contains(&"https".to_string()));
    assert!(resolved
        .services
        .hardening
        .targets
        .contains(&"nginx.service".to_string()));
    let nginx_ov = resolved.services.overrides.get("nginx.service").unwrap();
    assert_eq!(
        nginx_ov.get("ProtectSystem").and_then(|v| v.as_str()),
        Some("full"),
        "wizard --probe-units must fall back from ProtectSystem=strict to full"
    );
}

#[tokio::test]
async fn exports_fleetdm_facts_json_and_supports_idempotent_auto_confirm() {
    use secure_profiled::audit_log::AuditActor;
    use secure_profiled::facts::{
        default_facts_path, export_host_facts_file_with_paths, HostSecurityFacts,
    };

    let (tmp, cfg, host) = setup_host_env();
    let loader = build_loader(&cfg);
    let (prof, canonical, sha256) = loader.load_resolved("laptop-mobile").unwrap();

    // Populate all sysctl keys referenced by `laptop-mobile` on FakeHost so none are `Unsupported`
    {
        let mut st = host.inner.lock().unwrap();
        for k in prof.kernel.sysctl.keys() {
            st.proc_sys
                .entry(k.clone())
                .or_insert_with(|| "0".to_string());
        }
    }

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));

    // First apply + confirm
    let actor = AuditActor::current_process("test");
    let pending = mgr
        .begin_apply_with_actor(&prof, &canonical, sha256.clone(), Some(30), &actor)
        .await
        .unwrap();
    mgr.confirm_with_actor(Some(&pending.transaction_id), &actor)
        .await
        .unwrap();

    let facts_path = default_facts_path(&cfg.run_root);
    let facts = export_host_facts_file_with_paths(&cfg, &mgr, &paths, &facts_path)
        .await
        .unwrap();

    assert_eq!(facts.schema_version, 1);
    assert_eq!(facts.active_profile.as_deref(), Some("laptop-mobile"));
    assert_eq!(facts.audit_compliant, Some(true));
    assert_eq!(facts.audit_drifted, 0);
    assert_eq!(facts.audit_unsupported, 0);
    assert_eq!(facts.secure_boot_enabled, Some(true));
    assert!(facts.profile_score.is_some());

    // Verify file is written with default 0640 permissions (owner rw, group r, others none)
    let meta = std::fs::metadata(&facts_path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(meta.permissions().mode() & 0o777, 0o640);

    let parsed: HostSecurityFacts =
        serde_json::from_str(&std::fs::read_to_string(&facts_path).unwrap()).unwrap();
    assert_eq!(parsed.active_profile.as_deref(), Some("laptop-mobile"));

    // Idempotent check: system already matches `laptop-mobile` with 0 drift -> no-op
    let state_before = mgr.load_state().unwrap();
    assert_eq!(
        state_before.active_profile.as_deref(),
        Some("laptop-mobile")
    );
    assert!(state_before.pending_transaction.is_none());
    let audit_items = mgr.audit(&prof).await.unwrap();
    assert!(audit_items
        .iter()
        .all(|i| i.status != secure_profiled::backends::AuditStatus::Drift));

    // Introduce runtime drift and verify re-apply + auto-confirm remediates it
    host.inner
        .lock()
        .unwrap()
        .proc_sys
        .insert("kernel.kptr_restrict".to_string(), "0".to_string());
    let drifted_facts = export_host_facts_file_with_paths(&cfg, &mgr, &paths, &facts_path)
        .await
        .unwrap();
    assert_eq!(drifted_facts.audit_compliant, Some(false));
    assert_eq!(drifted_facts.audit_drifted, 1);

    let pending2 = mgr
        .begin_apply_with_actor(&prof, &canonical, sha256, Some(30), &actor)
        .await
        .unwrap();
    mgr.confirm_with_actor(Some(&pending2.transaction_id), &actor)
        .await
        .unwrap();
    let healed_facts = export_host_facts_file_with_paths(&cfg, &mgr, &paths, &facts_path)
        .await
        .unwrap();
    assert_eq!(healed_facts.audit_compliant, Some(true));
    assert_eq!(healed_facts.audit_drifted, 0);
    drop(tmp);
}

#[tokio::test]
async fn facts_reports_state_corruption_and_unsupported_audit_controls_accurately() {
    use secure_profiled::audit_log::AuditActor;
    use secure_profiled::facts::{
        collect_host_facts_with_paths, default_facts_path, export_host_facts_file_with_paths,
    };

    let (tmp, cfg, host) = setup_host_env();
    // Simulate a kernel that lacks `net.core.bpf_jit_harden`
    host.inner
        .lock()
        .unwrap()
        .proc_sys
        .remove("net.core.bpf_jit_harden");

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host));
    let loader = build_loader(&cfg);
    let (prof, canonical, sha256) = loader.load_resolved("cis-server-l1").unwrap();

    let actor = AuditActor::current_process("test");
    let pending = mgr
        .begin_apply_with_actor(&prof, &canonical, sha256, Some(30), &actor)
        .await
        .unwrap();
    mgr.confirm_with_actor(Some(&pending.transaction_id), &actor)
        .await
        .unwrap();

    let facts_path = default_facts_path(&cfg.run_root);
    let facts = export_host_facts_file_with_paths(&cfg, &mgr, &paths, &facts_path)
        .await
        .unwrap();
    assert_eq!(facts.audit_drifted, 0);
    assert!(facts.audit_unsupported >= 1);
    assert!(facts
        .audit_unsupported_keys
        .iter()
        .any(|k| k == "sysctl:net.core.bpf_jit_harden"));
    assert_eq!(facts.audit_compliant, Some(false));

    // Corrupt `state.json` and verify `collect_host_facts_with_paths` surfaces `state_error` instead of silent clean status
    std::fs::write(cfg.state_dir.join("state.json"), "{corrupted-json").unwrap();
    let corrupt_facts = collect_host_facts_with_paths(&cfg, &mgr, &paths)
        .await
        .unwrap();
    assert!(corrupt_facts.state_error.is_some());
    assert_eq!(corrupt_facts.audit_compliant, None);
    drop(tmp);
}

#[test]
fn iommu_passthrough_and_candidate_profile_validation_behave_securely() {
    use secure_profiled::capabilities::cmdline_has_iommu_passthrough;

    assert!(cmdline_has_iommu_passthrough(
        "BOOT_IMAGE=/vmlinuz ro iommu=pt quiet"
    ));
    assert!(!cmdline_has_iommu_passthrough(
        "BOOT_IMAGE=/vmlinuz ro intel_iommu=on quiet"
    ));

    let (_tmp, cfg, _host) = setup_host_env();
    let loader = build_loader(&cfg);
    let bad_toml = r#"
[meta]
name = "broken-child"
inherits = "nonexistent-parent"
"#;
    assert!(loader
        .validate_candidate_profile("broken-child", bad_toml)
        .is_err());
}

#[tokio::test]
async fn dbus_wizard_and_save_custom_profile_enforce_authorization_and_fail_closed() {
    use secure_profiled::advisor::{AdvisorRole, AdvisorStrictness, WizardSpec};
    use secure_profiled::dbus_service::{SecureProfileService, OBJECT_PATH};
    use tokio::sync::RwLock;

    let msg = zbus::message::Message::method_call(OBJECT_PATH, "SuggestWizardProfile")
        .build(&("{}",))
        .unwrap();
    let hdr = msg.header();

    // 1. Enforcing Polkit mode (`session_bus = false`):
    //    `GetCapabilities`, `SuggestWizardProfile` with `probe_units: true`, and
    //    `SaveCustomProfile` must all enter the Polkit authorization gate (failing closed
    //    when D-Bus bus connection / Polkit authority is unavailable).
    let (_tmp1, cfg1, host1) = setup_host_env();
    let cell1 = Arc::new(std::sync::OnceLock::new());
    let svc1 = SecureProfileService::new(
        cell1,
        false,
        cfg1.clone(),
        build_loader(&cfg1),
        Arc::new(RwLock::new(build_tx_manager_with_ops(
            &cfg1,
            Arc::new(host1),
        ))),
    );

    let cap_res = svc1.get_capabilities(hdr.clone()).await;
    assert!(
        cap_res.is_err(),
        "GetCapabilities must enforce POLKIT_ACTION_READ"
    );

    let probe_spec = WizardSpec {
        name: "unauth-probe".to_string(),
        role: AdvisorRole::Server,
        inherits: "base".to_string(),
        probe_units: true,
        ..Default::default()
    };
    let probe_res = svc1
        .suggest_wizard_profile(hdr.clone(), serde_json::to_string(&probe_spec).unwrap())
        .await;
    assert!(
        probe_res.is_err(),
        "SuggestWizardProfile with probe_units=true must require POLKIT_ACTION_APPLY"
    );

    // 2. Dry-run / authorized D-Bus mode (`session_bus = true`):
    //    - `test_cmd` must still be rejected with `InvalidArgs`
    //    - `SaveCustomProfile` must fail closed on corrupted `state.json`
    //    - `SaveCustomProfile` must refuse overwriting active/pending profiles
    //    - `SaveCustomProfile` must accept a valid child profile using `targets_remove`
    let (_tmp2, cfg2, host2) = setup_host_env();
    let cell2 = Arc::new(std::sync::OnceLock::new());
    let mgr2 = Arc::new(RwLock::new(build_tx_manager_with_ops(
        &cfg2,
        Arc::new(host2),
    )));
    let svc2 = SecureProfileService::new(cell2, true, cfg2.clone(), build_loader(&cfg2), mgr2);

    let rce_spec = WizardSpec {
        name: "rce-attempt".to_string(),
        role: AdvisorRole::Server,
        inherits: "base".to_string(),
        probe_units: true,
        test_cmd: Some("touch /tmp/pwned".to_string()),
        unit_strictness: AdvisorStrictness::Balanced,
        ..Default::default()
    };
    let rce_res = svc2
        .suggest_wizard_profile(hdr.clone(), serde_json::to_string(&rce_spec).unwrap())
        .await;
    assert!(
        rce_res
            .unwrap_err()
            .to_string()
            .contains("test_cmd is not accepted over D-Bus"),
        "test_cmd must be rejected over D-Bus"
    );

    let child_toml = r#"
[meta]
name = "custom-child"
description = "Child profile removing bluetooth from inherited targets"
inherits = "cis-workstation-l1"

[services.hardening]
targets_remove = ["bluetooth.service"]
"#;

    // Corrupt state.json -> SaveCustomProfile must fail closed
    fs::create_dir_all(&cfg2.state_dir).unwrap();
    fs::write(cfg2.state_dir.join("state.json"), "{broken").unwrap();
    let corrupt_save = svc2
        .save_custom_profile(
            hdr.clone(),
            "custom-child".to_string(),
            child_toml.to_string(),
            false,
        )
        .await;
    assert!(
        corrupt_save.is_err(),
        "SaveCustomProfile must fail closed when state.json is corrupted"
    );
    fs::remove_file(cfg2.state_dir.join("state.json")).unwrap();

    // Valid save succeeds and resolves cleanly
    let saved_path = svc2
        .save_custom_profile(
            hdr.clone(),
            "custom-child".to_string(),
            child_toml.to_string(),
            false,
        )
        .await
        .unwrap();
    assert!(Path::new(&saved_path).exists());

    // Apply `custom-child` -> attempting to overwrite while pending must fail closed
    let _tx_id = svc2
        .apply_profile(hdr.clone(), "custom-child".to_string(), 30)
        .await
        .unwrap();
    let overwrite_pending = svc2
        .save_custom_profile(
            hdr,
            "custom-child".to_string(),
            child_toml.to_string(),
            false,
        )
        .await;
    assert!(
        overwrite_pending.is_err(),
        "SaveCustomProfile must refuse overwriting a pending profile"
    );
}

#[test]
fn cli_apply_auto_confirm_is_idempotent_and_remediates_drift() {
    use secure_profiled::facts::{default_facts_path, HostSecurityFacts};
    use std::process::Command;

    let (_tmp, cfg, _host) = setup_host_env();
    let host_aslr = fs::read_to_string("/proc/sys/kernel/randomize_va_space")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(2);
    let prof_toml = format!(
        r#"
[meta]
name = "cli-auto-test"
description = "Offline CLI --auto-confirm verification profile"
rollback_timeout = 30

[kernel.sysctl]
"kernel.randomize_va_space" = {}
"#,
        host_aslr
    );
    fs::write(cfg.etc_profiles_dir.join("cli-auto-test.toml"), prof_toml).unwrap();

    let bin = env!("CARGO_BIN_EXE_secureprofilectl");
    let base_args = [
        "--offline",
        "--no-watchdog",
        "--profiles-dir",
        cfg.profiles_dir.to_str().unwrap(),
        "--etc-profiles-dir",
        cfg.etc_profiles_dir.to_str().unwrap(),
        "--state-dir",
        cfg.state_dir.to_str().unwrap(),
        "--run-root",
        cfg.run_root.to_str().unwrap(),
        "--etc-root",
        cfg.etc_root.to_str().unwrap(),
    ];

    // 1. First invocation: applies and confirms `cli-auto-test`
    let out1 = Command::new(bin)
        .args(base_args)
        .args(["apply", "cli-auto-test", "--auto-confirm"])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "first apply --auto-confirm failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(stdout1.contains("Applied and auto-confirmed offline profile 'cli-auto-test'"));

    let managed_sysctl = cfg
        .etc_root
        .join("sysctl.d/80-secure-profiled-managed.conf");
    assert!(managed_sysctl.exists());

    // 2. Second invocation: system already matches with 0 drift -> idempotent no-op
    let out2 = Command::new(bin)
        .args(base_args)
        .args(["apply", "cli-auto-test", "--auto-confirm"])
        .output()
        .unwrap();
    assert!(out2.status.success());
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        stdout2.contains("already active and compliant (0 drift); no changes applied"),
        "expected idempotent no-op message, got: {}",
        stdout2
    );

    // 3. Introduce conflicting sysctl drop-in drift -> third invocation re-applies & re-confirms
    let conflicting_sysctl = cfg.etc_root.join("sysctl.d/99-drift.conf");
    fs::write(&conflicting_sysctl, "kernel.randomize_va_space = 0\n").unwrap();
    let out3 = Command::new(bin)
        .args(base_args)
        .args(["apply", "cli-auto-test", "--auto-confirm"])
        .output()
        .unwrap();
    assert!(out3.status.success());
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    assert!(stdout3.contains("Applied and auto-confirmed offline profile 'cli-auto-test'"));

    // While 99-drift.conf remains on disk, facts.json reports audit_compliant = Some(false)
    let facts_drifted_raw = fs::read_to_string(default_facts_path(&cfg.run_root)).unwrap();
    let facts_drifted: HostSecurityFacts = serde_json::from_str(&facts_drifted_raw).unwrap();
    assert_eq!(facts_drifted.audit_compliant, Some(false));

    // Remove the conflicting drop-in and refresh facts -> audit_compliant becomes Some(true)
    fs::remove_file(&conflicting_sysctl).unwrap();
    let out4 = Command::new(bin)
        .args(base_args)
        .args(["apply", "cli-auto-test", "--auto-confirm"])
        .output()
        .unwrap();
    assert!(out4.status.success());

    let facts_raw = fs::read_to_string(default_facts_path(&cfg.run_root)).unwrap();
    let facts: HostSecurityFacts = serde_json::from_str(&facts_raw).unwrap();
    assert_eq!(facts.state_status, "ok");
    assert_eq!(facts.active_profile.as_deref(), Some("cli-auto-test"));
    assert_eq!(facts.audit_compliant, Some(true));
}

#[tokio::test]
async fn facts_surfaces_missing_active_profile_and_empty_audit_accurately() {
    use secure_profiled::audit_log::AuditActor;
    use secure_profiled::facts::collect_host_facts_with_paths;

    let (_tmp, cfg, host) = setup_host_env();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host));

    // Create a minimal profile with 0 enforceable controls (empty audit)
    let empty_toml = r#"
[meta]
name = "empty-prof"
description = "Profile with no controls"
"#;
    fs::write(cfg.etc_profiles_dir.join("empty-prof.toml"), empty_toml).unwrap();
    let loader = build_loader(&cfg);
    let (prof, canonical, sha256) = loader.load_resolved("empty-prof").unwrap();
    let actor = AuditActor::current_process("test");
    let pending = mgr
        .begin_apply_with_actor(&prof, &canonical, sha256, Some(30), &actor)
        .await
        .unwrap();
    mgr.confirm_with_actor(Some(&pending.transaction_id), &actor)
        .await
        .unwrap();

    let empty_facts = collect_host_facts_with_paths(&cfg, &mgr, &paths)
        .await
        .unwrap();
    assert_eq!(empty_facts.state_status, "ok");
    assert_eq!(empty_facts.audit_compliant, None);

    // Delete the active profile file -> facts must report `state_status = "error"` and `audit_compliant = Some(false)`
    fs::remove_file(cfg.etc_profiles_dir.join("empty-prof.toml")).unwrap();
    let broken_facts = collect_host_facts_with_paths(&cfg, &mgr, &paths)
        .await
        .unwrap();
    assert_eq!(broken_facts.state_status, "error");
    assert!(broken_facts.state_error.is_some());
    assert_eq!(broken_facts.audit_compliant, Some(false));
}

#[tokio::test]
async fn save_custom_profile_blocks_vendor_shadowing_parent_overwrite_and_session_bus_etc_writes() {
    use secure_profiled::dbus_service::{SecureProfileService, OBJECT_PATH};
    use tokio::sync::RwLock;

    let msg = zbus::message::Message::method_call(OBJECT_PATH, "SaveCustomProfile")
        .build(&("", "", false))
        .unwrap();
    let hdr = msg.header();

    let (_tmp, cfg, host) = setup_host_env();
    let cell = Arc::new(std::sync::OnceLock::new());
    let mgr = Arc::new(RwLock::new(build_tx_manager_with_ops(&cfg, Arc::new(host))));
    let svc = SecureProfileService::new(cell, true, cfg.clone(), build_loader(&cfg), mgr);

    // 1. Refuses shadowing a vendor profile name (`base`)
    let shadow_toml = r#"
[meta]
name = "base"
description = "Attempt to shadow vendor base profile"
"#;
    let shadow_res = svc
        .save_custom_profile(
            hdr.clone(),
            "base".to_string(),
            shadow_toml.to_string(),
            false,
        )
        .await;
    assert!(
        shadow_res
            .unwrap_err()
            .to_string()
            .contains("belongs to a vendor profile"),
        "SaveCustomProfile must refuse shadowing vendor profiles"
    );

    // 2. Create custom parent + child in /etc, apply child, and verify overwriting the parent fails
    let parent_toml = r#"
[meta]
name = "custom-parent"
description = "Custom base layer"
"#;
    let child_toml = r#"
[meta]
name = "custom-leaf"
description = "Custom leaf layer"
inherits = "custom-parent"
"#;
    svc.save_custom_profile(
        hdr.clone(),
        "custom-parent".to_string(),
        parent_toml.to_string(),
        false,
    )
    .await
    .unwrap();
    svc.save_custom_profile(
        hdr.clone(),
        "custom-leaf".to_string(),
        child_toml.to_string(),
        false,
    )
    .await
    .unwrap();

    let _tx = svc
        .apply_profile(hdr.clone(), "custom-leaf".to_string(), 30)
        .await
        .unwrap();
    let overwrite_parent = svc
        .save_custom_profile(
            hdr.clone(),
            "custom-parent".to_string(),
            parent_toml.to_string(),
            false,
        )
        .await;
    assert!(
        overwrite_parent
            .unwrap_err()
            .to_string()
            .contains("active or pending profile or one of its parents"),
        "SaveCustomProfile must refuse overwriting a parent in the pending inheritance chain"
    );

    // 3. Session-bus dry-run mode targeting real `/etc` must fail closed on persistent writes
    let mut sys_etc_cfg = cfg.clone();
    sys_etc_cfg.etc_root = PathBuf::from("/etc");
    let sys_svc = SecureProfileService::new(
        Arc::new(std::sync::OnceLock::new()),
        true,
        sys_etc_cfg.clone(),
        build_loader(&sys_etc_cfg),
        Arc::new(RwLock::new(secure_profiled::build_tx_manager(&sys_etc_cfg))),
    );
    let dry_save = sys_svc
        .save_custom_profile(
            hdr,
            "should-not-write".to_string(),
            r#"[meta]
name = "should-not-write"
description = "blocked"
"#
            .to_string(),
            false,
        )
        .await;
    assert!(
        dry_save
            .unwrap_err()
            .to_string()
            .contains("Refusing persistent /etc write in --session-bus dry-run mode"),
        "session_bus dry-run mode must not write to real /etc"
    );
}

#[tokio::test]
async fn facts_export_respects_custom_mode_and_can_be_disabled() {
    use secure_profiled::facts::{default_facts_path, export_host_facts_file_with_paths};
    use secure_profiled::{parse_facts_mode, validate_facts_group_name};
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    assert_eq!(secure_profiled::default_facts_mode(), 0o640);
    assert_eq!(parse_facts_mode("0644").unwrap(), 0o644);
    assert_eq!(parse_facts_mode("640").unwrap(), 0o640);
    assert_eq!(parse_facts_mode("0o600").unwrap(), 0o600);
    assert!(parse_facts_mode("4755").is_err());
    assert!(parse_facts_mode("0000").is_err());
    assert!(parse_facts_mode("invalid").is_err());

    assert!(validate_facts_group_name("osquery").is_ok());
    assert!(validate_facts_group_name("wheel").is_ok());
    assert!(validate_facts_group_name("-bad").is_err());
    assert!(validate_facts_group_name("bad;group").is_err());

    let (_tmp, mut cfg, host) = setup_host_env();
    cfg.facts_mode = 0o640;
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };
    let mgr = build_tx_manager_with_ops(&cfg, paths.ops.clone());
    let facts_path = default_facts_path(&cfg.run_root);

    export_host_facts_file_with_paths(&cfg, &mgr, &paths, &facts_path)
        .await
        .unwrap();
    let mode = fs::metadata(&facts_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);

    let bin = env!("CARGO_BIN_EXE_secureprofilectl");
    let out = Command::new(bin)
        .args([
            "--offline",
            "--no-watchdog",
            "--facts-export",
            "false",
            "--profiles-dir",
            cfg.profiles_dir.to_str().unwrap(),
            "--etc-profiles-dir",
            cfg.etc_profiles_dir.to_str().unwrap(),
            "--state-dir",
            cfg.state_dir.to_str().unwrap(),
            "--run-root",
            cfg.run_root.to_str().unwrap(),
            "--etc-root",
            cfg.etc_root.to_str().unwrap(),
            "export-facts",
            "--if-enabled",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        !facts_path.exists(),
        "stale facts.json must be removed when facts_export=false"
    );
}

#[tokio::test]
async fn repair_diagnoses_and_safely_recovers_orphans_state_manifest_and_recovery_mode() {
    use secure_profiled::repair::{run_repair, CheckHealth, RepairOptions};
    use std::process::Command;

    let (_tmp, cfg, host) = setup_host_env();
    let (prof, canonical, sha) = build_loader(&cfg).load_resolved("laptop-mobile").unwrap();
    // Populate all sysctl keys referenced by `laptop-mobile` so live audit has 0 Unsupported
    // controls and `--fix-safe` is permitted to clear orphaned dirty markers.
    {
        let mut st = host.inner.lock().unwrap();
        for k in prof.kernel.sysctl.keys() {
            st.proc_sys
                .entry(k.clone())
                .or_insert_with(|| "0".to_string());
        }
    }
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };
    let mgr = build_tx_manager_with_ops(&cfg, paths.ops.clone());

    // Apply & confirm `laptop-mobile` cleanly first
    let pending = mgr
        .begin_apply(&prof, &canonical, sha, Some(30))
        .await
        .unwrap();
    mgr.confirm(Some(&pending.transaction_id)).await.unwrap();

    // Inject safe-to-clean orphans + remove firewalld-owned.json
    fs::write(cfg.state_dir.join("state.json.tmp.99999"), "partial").unwrap();
    fs::write(cfg.state_dir.join("resolved-dirty.flag"), "1").unwrap();
    let watchdog_dir = cfg.run_root.join("systemd/system");
    fs::create_dir_all(&watchdog_dir).unwrap();
    fs::write(
        watchdog_dir.join("secure-profile-rollback-orphan123.timer"),
        "[Timer]\n",
    )
    .unwrap();
    fs::remove_file(cfg.state_dir.join("firewalld-owned.json")).unwrap();

    // 1. Default read-only scan reports findings without mutating
    let scan = run_repair(&cfg, &mgr, &paths, &RepairOptions::default())
        .await
        .unwrap();
    assert_eq!(scan.state, CheckHealth::Ok);
    assert_eq!(scan.firewalld_manifest, CheckHealth::Missing);
    assert!(scan.repairable);
    assert!(scan
        .suggested_actions
        .contains(&"sudo secureprofilectl --offline repair --fix-safe".to_string()));
    assert!(scan.suggested_actions.contains(
        &"sudo secureprofilectl --offline repair --rebuild-firewalld-manifest".to_string()
    ));
    assert!(cfg.state_dir.join("state.json.tmp.99999").exists());

    // 2. `--fix-safe` cleans stale tmp, dirty markers, and orphaned watchdog units
    let after_safe = run_repair(
        &cfg,
        &mgr,
        &paths,
        &RepairOptions {
            fix_safe: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(!cfg.state_dir.join("state.json.tmp.99999").exists());
    assert!(!cfg.state_dir.join("resolved-dirty.flag").exists());
    assert!(!cfg
        .run_root
        .join("systemd/system/secure-profile-rollback-orphan123.timer")
        .exists());
    assert!(!after_safe.actions_taken.is_empty());

    // 3. `--rebuild-firewalld-manifest` reconstructs firewalld-owned.json with reconstructed=true
    let after_fw = run_repair(
        &cfg,
        &mgr,
        &paths,
        &RepairOptions {
            rebuild_firewalld_manifest: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(after_fw.firewalld_manifest, CheckHealth::Ok);
    let fw_raw = fs::read_to_string(cfg.state_dir.join("firewalld-owned.json")).unwrap();
    let fw_json: serde_json::Value = serde_json::from_str(&fw_raw).unwrap();
    assert_eq!(fw_json["reconstructed"], serde_json::json!(true));
    assert_eq!(fw_json["ownership_verified"], serde_json::json!(false));
    assert_eq!(fw_json["owned_runtime_services"], serde_json::json!([]));
    assert_eq!(fw_json["owned_permanent_services"], serde_json::json!([]));
    assert_eq!(fw_json["managed_zone"], serde_json::json!("public"));

    // 4. Corrupt state.json and rebuild it from /etc managed drop-ins via `--rebuild-state`
    fs::write(cfg.state_dir.join("state.json"), "{corrupted-json").unwrap();
    let corrupt_scan = run_repair(&cfg, &mgr, &paths, &RepairOptions::default())
        .await
        .unwrap();
    assert_eq!(corrupt_scan.state, CheckHealth::Error);

    let rebuilt = run_repair(
        &cfg,
        &mgr,
        &paths,
        &RepairOptions {
            rebuild_state: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(rebuilt.state, CheckHealth::Ok);
    assert_eq!(rebuilt.active_profile.as_deref(), Some("laptop-mobile"));

    // 5. `--exit-recovery` clears recovery_required when live audit passes
    let mut st = mgr.load_state().unwrap();
    st.recovery_required = true;
    st.recovery_reason = Some("Simulated manual recovery".to_string());
    fs::write(
        cfg.state_dir.join("state.json"),
        serde_json::to_string_pretty(&st).unwrap(),
    )
    .unwrap();

    let exited = run_repair(
        &cfg,
        &mgr,
        &paths,
        &RepairOptions {
            exit_recovery: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(exited.recovery_required, Some(false));
    assert!(!exited.repairable);

    // 6. CLI `secureprofilectl --offline repair --json` smoke check
    let bin = env!("CARGO_BIN_EXE_secureprofilectl");
    let out = Command::new(bin)
        .args([
            "--offline",
            "--no-watchdog",
            "--profiles-dir",
            cfg.profiles_dir.to_str().unwrap(),
            "--etc-profiles-dir",
            cfg.etc_profiles_dir.to_str().unwrap(),
            "--state-dir",
            cfg.state_dir.to_str().unwrap(),
            "--run-root",
            cfg.run_root.to_str().unwrap(),
            "--etc-root",
            cfg.etc_root.to_str().unwrap(),
            "repair",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let cli_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(cli_json["state"], serde_json::json!("ok"));
    assert_eq!(cli_json["repairable"], serde_json::json!(false));
}

#[test]
fn import_oscap_arf_parses_failed_rules_into_valid_profile() {
    let (_dir, cfg, _host) = setup_host_env();
    let arf_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<arf:asset-report-collection xmlns:arf="http://scap.nist.gov/schema/asset-reporting-format/1.1"
    xmlns:xccdf="http://checklists.nist.gov/xccdf/1.2">
  <arf:reports>
    <arf:report id="xccdf1">
      <arf:content>
        <xccdf:TestResult id="xccdf_org.open-scap_testresult_default-profile">
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_kernel_kptr_restrict">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_fs_protected_fifos">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_set_firewalld_default_zone">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_configure_systemd_resolved_dnssec">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_selinux_state">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sshd_set_idle_timeout">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_kernel_dmesg_restrict">
            <xccdf:result>pass</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_grub2_password">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_some_na_rule">
            <xccdf:result>notapplicable</xccdf:result>
          </xccdf:rule-result>
        </xccdf:TestResult>
      </arf:content>
    </arf:report>
  </arf:reports>
</arf:asset-report-collection>"#;

    let opts = secure_profiled::oscap::OscapImportOptions {
        profile_name: "oscap-hardened".to_string(),
        inherits: Some("base".to_string()),
        include_passed: false,
        deduplicate_inherited: true,
        test_result_id: None,
    };
    let report =
        secure_profiled::oscap::import_oscap_arf_str(&cfg, "arf.xml", arf_xml, &opts).unwrap();

    assert_eq!(report.total_rule_results, 9);
    assert_eq!(report.evaluated_failures, 7);
    assert_eq!(report.evaluated_passes, 1);
    assert_eq!(report.mapped_controls.len(), 6);
    assert_eq!(report.unmapped_rules.len(), 1);
    assert_eq!(
        report.unmapped_rules[0].rule_id,
        "xccdf_org.ssgproject.content_rule_grub2_password"
    );

    let parsed: secure_profiled::profile::Profile =
        toml::from_str(&report.rendered_profile_toml).unwrap();
    assert_eq!(parsed.meta.name, "oscap-hardened");
    assert_eq!(parsed.meta.inherits.as_deref(), Some("base"));
    assert!(!parsed.checks.verify_default_route);
    assert!(parsed.meta.check_selinux_enforcing);
    assert_eq!(
        parsed.network.firewall.default_zone.as_deref(),
        Some("drop")
    );
    assert_eq!(parsed.network.resolved.dnssec.as_deref(), Some("yes"));
    assert!(parsed.kernel.sysctl.contains_key("kernel.kptr_restrict"));
    assert!(parsed.kernel.sysctl.contains_key("fs.protected_fifos"));
    // Passed rule `kernel.dmesg_restrict` must not be imported when include_passed=false
    assert!(!parsed.kernel.sysctl.contains_key("kernel.dmesg_restrict"));
    // SSH lockout guard must be present
    assert!(parsed
        .services
        .hardening
        .targets
        .contains(&"@ssh-server".to_string()));
    assert_eq!(
        parsed
            .services
            .overrides
            .get("sshd.service")
            .and_then(|m| m.get("NoNewPrivileges"))
            .and_then(|v| v.as_bool()),
        Some(false)
    );
}

#[tokio::test]
async fn resolved_extended_options_render_reset_dns_and_detect_shadowing() {
    use std::os::unix::fs::PermissionsExt;

    let (_tmp, cfg, host) = setup_host_env();
    let res_conf_dir = cfg.etc_root.join("systemd");
    let dropin_dir = res_conf_dir.join("resolved.conf.d");
    fs::create_dir_all(&dropin_dir).unwrap();
    fs::set_permissions(&dropin_dir, fs::Permissions::from_mode(0o750)).unwrap();
    fs::write(
        res_conf_dir.join("resolved.conf"),
        "[Resolve]\nDNS=8.8.8.8\nCache=yes\n",
    )
    .unwrap();

    let prof_toml = r#"
[meta]
name = "resolved-ext-live"
description = "Extended systemd-resolved options test"
inherits = "base"

[network.resolved]
resolve_unicast_single_label = "no"
cache = "no-negative"
cache_from_localhost = "no"
read_etc_hosts = "yes"
dns_stub_listener = "no"
dns = ["9.9.9.9#dns.quad9.net"]
fallback_dns = []
"#;
    fs::write(
        cfg.etc_profiles_dir.join("resolved-ext-live.toml"),
        prof_toml,
    )
    .unwrap();

    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host));
    let (prof, canon, sha) = build_loader(&cfg)
        .load_resolved("resolved-ext-live")
        .unwrap();
    let tx = mgr.begin_apply(&prof, &canon, sha, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    let managed_path = cfg
        .etc_root
        .join("systemd/resolved.conf.d/80-secure-profiled-managed.conf");
    assert_eq!(
        fs::metadata(&dropin_dir).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(
        fs::metadata(&managed_path).unwrap().permissions().mode() & 0o777,
        0o644
    );
    let managed = fs::read_to_string(&managed_path).unwrap();
    assert!(managed.contains("ResolveUnicastSingleLabel=no\n"));
    assert!(managed.contains("Cache=no-negative\n"));
    assert!(managed.contains("CacheFromLocalhost=no\n"));
    assert!(managed.contains("ReadEtcHosts=yes\n"));
    assert!(managed.contains("DNSStubListener=no\n"));
    assert!(managed.contains("DNS=\nDNS=9.9.9.9#dns.quad9.net\n"));
    assert!(managed.contains("FallbackDNS=\n"));

    let clean_audit = mgr.audit(&prof).await.unwrap();
    assert_eq!(
        clean_audit
            .iter()
            .filter(|i| i.status == AuditStatus::Drift)
            .count(),
        0
    );
    assert!(clean_audit.iter().any(|i| i.subsystem == "resolved"
        && i.key == "DNS"
        && i.actual == "9.9.9.9#dns.quad9.net"
        && i.status == AuditStatus::Pass));
    assert!(clean_audit.iter().any(|i| i.subsystem == "resolved"
        && i.key == "FallbackDNS"
        && i.actual.is_empty()
        && i.status == AuditStatus::Pass));

    let override_file = cfg
        .etc_root
        .join("systemd/resolved.conf.d/99-override.conf");
    fs::write(
        &override_file,
        "[Resolve]\nResolveUnicastSingleLabel=yes\nDNS=1.1.1.1\n",
    )
    .unwrap();
    let drifted_audit = mgr.audit(&prof).await.unwrap();
    assert!(drifted_audit.iter().any(|i| i.subsystem == "resolved"
        && i.key == "ResolveUnicastSingleLabel"
        && i.actual == "yes"
        && i.status == AuditStatus::Drift));
    assert!(drifted_audit.iter().any(|i| i.subsystem == "resolved"
        && i.key == "DNS"
        && i.actual == "9.9.9.9#dns.quad9.net 1.1.1.1"
        && i.status == AuditStatus::Drift));
}
