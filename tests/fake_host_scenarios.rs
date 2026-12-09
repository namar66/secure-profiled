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
    /// Chronological trace of firewalld mutations to verify ordering (e.g. add_service before set_default_zone).
    fw_events: Vec<String>,
    /// Simulated vendor `sysctl.d` directory. `None` keeps tests independent of the real host's
    /// `/usr/lib/sysctl.d` (e.g. Debian/Ubuntu ship `99-protect-links.conf`).
    vendor_sysctl_dir: Option<PathBuf>,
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
            ("net.ipv6.conf.all.accept_redirects", "1"),
            ("net.ipv6.conf.default.accept_redirects", "1"),
            ("net.ipv4.tcp_syncookies", "1"),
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
        st.resolved_props.insert("LLMNR".to_string(), "yes".to_string());
        st.resolved_props
            .insert("MulticastDNS".to_string(), "yes".to_string());

        Self {
            inner: Arc::new(Mutex::new(st)),
        }
    }
}

#[async_trait]
impl SystemOps for FakeHost {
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

    async fn is_unit_active(&self, unit: &str) -> bool {
        self.inner.lock().unwrap().active_units.contains(unit)
    }

    async fn run_systemctl(&self, args: &[&str]) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        st.systemctl_calls
            .push(args.iter().map(|s| (*s).to_string()).collect());
        // Simulate systemd-resolved reloading its drop-ins when restarted/reloaded
        if args.len() == 2
            && matches!(args[0], "reload" | "try-reload-or-restart")
            && args[1] == "systemd-resolved.service"
        {
            st.resolved_props
                .insert("DNSSEC".to_string(), "allow-downgrade".to_string());
            st.resolved_props
                .insert("DNSOverTLS".to_string(), "no".to_string());
            st.resolved_props.insert("LLMNR".to_string(), "yes".to_string());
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
        st.fw_permanent_zones
            .entry(zone.to_string())
            .or_default()
            .insert(service.to_string());
        st.fw_events.push(format!("add_perm:{}:{}", zone, service));
        Ok(())
    }

    async fn firewalld_remove_permanent_service(&self, zone: &str, service: &str) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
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
        trusted_keys_dir: root.join("trusted-keys.d"),
        vendor_trusted_keys_dir: root.join("vendor-trusted-keys.d"),
        signature_policy: secure_profiled::signing::SignaturePolicy::Off,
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
        st.proc_sys
            .insert("kernel.unprivileged_bpf_disabled".to_string(), "1".to_string());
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

    let tx = mgr.begin_apply(&gaming, &toml_str, sha, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    // Verify rendered /etc/sysctl.d/80-secure-profiled-managed.conf:
    // 1. Missing IPv6 keys must not be emitted.
    // 2. Higher distro default user.max_user_namespaces=62887 (>= 15000) must not be downgraded.
    // 3. One-way locked BPF=1 must persist target=2 (never permanent boot-time lock=1).
    let managed = fs::read_to_string(cfg.etc_root.join("sysctl.d/80-secure-profiled-managed.conf"))
        .unwrap();
    assert!(!managed.contains("net.ipv6."));
    assert!(managed.contains("user.max_user_namespaces = 62887"));
    assert!(managed.contains("kernel.unprivileged_bpf_disabled = 2"));

    // Audit must pass with 0 drift (unsupported IPv6 keys are marked Unsupported, not Drift).
    let audit = mgr.audit(&gaming).await.unwrap();
    assert_eq!(
        audit.iter().filter(|i| i.status == AuditStatus::Drift).count(),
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
    let tx1 = mgr.begin_apply(&gaming, &g_toml, g_sha, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx1.transaction_id)).await.unwrap();

    assert_eq!(
        host.inner.lock().unwrap().fw_default_zone,
        "home"
    );
    assert!(host.inner.lock().unwrap().fw_permanent_zones["home"].contains("steam-streaming"));

    // 2. Switch to server-hardened (zone = drop, open_services = ["ssh"]) and confirm:
    //    - `ssh` must be added to `drop` BEFORE `set_default_zone("drop")`.
    //    - `steam-streaming` must be removed from permanent zone `home`.
    host.inner.lock().unwrap().fw_events.clear();
    let (server, s_toml, s_sha) = loader.load_resolved("server-hardened").unwrap();
    let tx2 = mgr.begin_apply(&server, &s_toml, s_sha, Some(60)).await.unwrap();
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
    let tx = mgr.begin_apply(&server, &s_toml, s_sha, Some(60)).await.unwrap();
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
        host.inner.lock().unwrap().resolved_props.get("DNSSEC").map(String::as_str),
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
    let tx_rb = mgr.begin_apply(&prof, &toml_str, sha.clone(), Some(30)).await.unwrap();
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
    let tx_ok = mgr.begin_apply(&prof, &toml_str, sha, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx_ok.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert!(st.fw_permanent_zones["drop"].contains("ssh"));
        assert!(st.fw_permanent_zones["drop"].contains("cockpit"));
    }
    let audit = mgr.audit(&prof).await.unwrap();
    assert_eq!(
        audit.iter().filter(|i| i.status == AuditStatus::Drift).count(),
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
    let tx2 = mgr.begin_apply(&prof2, &toml2, sha2, Some(30)).await.unwrap();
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
    let tx = mgr.begin_apply(&profile, &toml_str, sha, Some(30)).await.unwrap();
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
    let items = audit_with_sysctl_files(&[("99-same.conf", "fs.protected_symlinks = 1\n")], &[]).await;
    let item = symlinks_item(&items);
    assert_eq!(item.status, AuditStatus::Pass, "same value cannot downgrade the rule: {:?}", item);
}

#[tokio::test]
async fn later_sysctl_file_with_conflicting_value_is_drift() {
    for line in ["fs.protected_symlinks = 0\n", "-fs.protected_symlinks=0\n", "fs/protected_symlinks = 0\n"] {
        let items = audit_with_sysctl_files(&[("99-weak.conf", line)], &[]).await;
        let item = symlinks_item(&items);
        assert_eq!(item.status, AuditStatus::Drift, "line {:?}: {:?}", line, item);
        let note = item.note.clone().unwrap_or_default();
        assert!(note.contains("99-weak.conf") && note.contains("sets 0"), "note: {}", note);
    }
}

#[tokio::test]
async fn sysctl_files_ordered_before_ours_or_masked_do_not_shadow() {
    // 50-* is applied before our 80-* drop-in, so ours wins.
    let items = audit_with_sysctl_files(&[("50-early.conf", "fs.protected_symlinks = 0\n")], &[]).await;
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
        &[("99-weak.conf", "# nothing relevant here\nkernel.sysrq = 16\n")],
    )
    .await;
    assert_eq!(symlinks_item(&items).status, AuditStatus::Pass);
}

#[tokio::test]
async fn last_writer_wins_across_sysctl_files() {
    let items = audit_with_sysctl_files(
        &[("95-a.conf", "fs.protected_symlinks = 0\n"), ("99-b.conf", "fs.protected_symlinks = 1\n")],
        &[],
    )
    .await;
    assert_eq!(symlinks_item(&items).status, AuditStatus::Pass, "99-b restores a compliant value");

    let items = audit_with_sysctl_files(
        &[("95-a.conf", "fs.protected_symlinks = 1\n"), ("99-b.conf", "fs.protected_symlinks = 0\n")],
        &[],
    )
    .await;
    assert_eq!(symlinks_item(&items).status, AuditStatus::Drift, "99-b weakens the value last");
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
    let tx = mgr.begin_apply(&server, &s_toml, s_sha, Some(60)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    {
        let mut st = host.inner.lock().unwrap();
        st.resolved_props.insert("DNSSEC".to_string(), "yes".to_string());
        st.resolved_props.insert("DNSOverTLS".to_string(), "yes".to_string());
        st.resolved_props.insert("LLMNR".to_string(), "no".to_string());
        st.resolved_props.insert("MulticastDNS".to_string(), "no".to_string());
    }

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };

    let rep1 = evaluate_posture_report(&paths, Some(&server)).await.unwrap();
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
    assert!(rep1.summary.profile_score < 100);
    assert!(rep1.summary.baseline_score <= rep1.summary.profile_score);

    // Close the unexpected external port 8080 -> profile_score reaches 100/100!
    host.inner.lock().unwrap().listening_ports.remove(&8080);
    let rep2 = evaluate_posture_report(&paths, Some(&server)).await.unwrap();
    assert_eq!(rep2.summary.vulnerable, 0);
    assert_eq!(rep2.summary.profile_score, 100);
}

// ---------------------------------------------------------------------------------------------
// firewalld: services that are already enabled must survive confirm untouched
// ---------------------------------------------------------------------------------------------

/// `ssh` is already enabled (runtime + permanent) in the `drop` zone that `server-hardened` selects.
fn host_with_ssh_already_in_drop() -> (TempDir, secure_profiled::AppConfig, FakeHost) {
    let (tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        st.fw_runtime_zones.get_mut("drop").unwrap().insert("ssh".to_string());
        st.fw_permanent_zones.get_mut("drop").unwrap().insert("ssh".to_string());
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
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (p, t, s) = build_loader(&cfg).load_resolved("server-hardened").unwrap();
    let tx = mgr.begin_apply(&p, &t, s, Some(60)).await.unwrap();

    // firewalld starts rejecting add_service right before the profile is persisted.
    host.inner.lock().unwrap().fail_fw_add_service = Some("ssh".to_string());
    mgr.confirm(Some(&tx.transaction_id)).await.ok();

    let st = host.inner.lock().unwrap();
    assert!(
        st.fw_runtime_zones["drop"].contains("ssh"),
        "ssh must still be enabled in 'drop' however confirm ended (events: {:?})",
        st.fw_events
    );
}
