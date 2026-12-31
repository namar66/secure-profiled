mod fake_host_common;

use fake_host_common::setup_host_env;
use secure_profiled::backends::resolved::ResolvedBackend;
use secure_profiled::backends::{AuditStatus, SubsystemBackend, SystemPaths};
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::posture::{evaluate_posture, evaluate_posture_report, PostureStatus};
use secure_profiled::{build_loader, build_tx_manager_with_ops};
use std::fs;
use std::sync::Arc;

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
        dry_run_root: cfg.dry_run_root.clone(),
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
        dry_run_root: cfg.dry_run_root.clone(),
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
        dry_run_root: cfg.dry_run_root.clone(),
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

#[tokio::test]
async fn desktop_gaming_bpf_jit_hardening_stays_visible_without_profile_override() {
    use secure_profiled::backends::sysctl::SysctlBackend;

    let (_tmp, cfg, host) = setup_host_env();
    let loader = build_loader(&cfg);
    let (gaming, _, _) = loader.load_resolved("desktop-gaming").unwrap();
    let key = "net.core.bpf_jit_harden";
    assert!(!gaming.kernel.sysctl.contains_key(key));

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };
    for (live, expected) in [
        ("0", PostureStatus::Vulnerable),
        ("1", PostureStatus::Vulnerable),
        ("2", PostureStatus::Secured),
    ] {
        host.inner
            .lock()
            .unwrap()
            .proc_sys
            .insert(key.to_string(), live.to_string());
        let report = evaluate_posture_report(&paths, Some(&gaming))
            .await
            .unwrap();
        let item = report
            .items
            .iter()
            .find(|item| item.subsystem == "sysctl" && item.key == key)
            .unwrap();
        assert_eq!(
            item.status, expected,
            "unexpected posture for {key}={live}: {:?}",
            item.status
        );
    }

    let backend = SysctlBackend;
    let diff = backend.diff(&gaming, &paths).await.unwrap();
    assert!(!diff.iter().any(|item| item.key == key));
    let audit = backend.audit(&gaming, &paths).await.unwrap();
    assert!(!audit
        .iter()
        .any(|item| item.subsystem == "sysctl" && item.key == key));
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
        dry_run_root: cfg.dry_run_root.clone(),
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

#[test]
fn ipv4_mapped_ipv6_loopback_addr_is_classified_as_loopback() {
    let addr: std::net::Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
    assert!(addr.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()));
    let ext: std::net::Ipv6Addr = "::ffff:192.0.2.10".parse().unwrap();
    assert!(!ext.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()));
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
        dry_run_root: cfg.dry_run_root.clone(),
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

#[tokio::test]
async fn resolved_rollback_recovers_failed_service_and_respects_previously_active() {
    use secure_profiled::backends::resolved::ResolvedBackend;
    use secure_profiled::backends::{SubsystemBackend, SystemPaths};

    let (_tmp, cfg, host) = setup_host_env();
    let prof_toml = r#"
[meta]
name = "res-tx06"
description = "Resolved TX-06 rollback test"
inherits = "base"

[network.resolved]
required = false
dnssec = "yes"
"#;
    fs::write(cfg.etc_profiles_dir.join("res-tx06.toml"), prof_toml).unwrap();

    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (prof, canon, sha) = build_loader(&cfg).load_resolved("res-tx06").unwrap();

    // 1. Service was active before apply -> crashes to `failed` -> rollback runs reset-failed + restart
    let tx1 = mgr
        .begin_apply(&prof, &canon, sha.clone(), Some(30))
        .await
        .unwrap();
    let snap1 = cfg.state_dir.join("snapshots").join(&tx1.transaction_id);
    assert!(snap1.join("resolved-snapshot.json").exists());
    assert!(snap1.join("resolved-snapshot.flag").exists());
    {
        let mut st = host.inner.lock().unwrap();
        st.active_units.remove("systemd-resolved.service");
        st.unit_properties
            .entry("systemd-resolved.service".to_string())
            .or_default()
            .insert("ActiveState".to_string(), "failed".to_string());
        st.systemctl_calls.clear();
    }

    mgr.rollback(Some(&tx1.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert!(
            st.active_units.contains("systemd-resolved.service"),
            "rollback must bring previously active systemd-resolved back to active"
        );
        let reset_idx = st
            .systemctl_calls
            .iter()
            .position(|c| c == &vec!["reset-failed", "systemd-resolved.service"])
            .expect("rollback must call systemctl reset-failed");
        let restart_idx = st
            .systemctl_calls
            .iter()
            .position(|c| c == &vec!["restart", "systemd-resolved.service"])
            .expect("rollback must call systemctl restart");
        assert!(reset_idx < restart_idx);
    }

    // 2. Service was inactive before apply -> rollback must NOT start it
    {
        let mut st = host.inner.lock().unwrap();
        st.active_units.remove("systemd-resolved.service");
        st.unit_properties.remove("systemd-resolved.service");
        st.systemctl_calls.clear();
    }
    let tx2 = mgr.begin_apply(&prof, &canon, sha, Some(30)).await.unwrap();
    mgr.rollback(Some(&tx2.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert!(!st.active_units.contains("systemd-resolved.service"));
        assert!(
            !st.systemctl_calls
                .iter()
                .any(|c| c.first().map(String::as_str) == Some("restart")),
            "rollback must not start previously inactive systemd-resolved: {:?}",
            st.systemctl_calls
        );
    }

    // 3. Legacy snapshot (flag only, no resolved-snapshot.json):
    //    - inactive optional service -> succeeds without starting it
    //    - failed service -> fails closed instead of guessing
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };
    let legacy_snap = cfg.state_dir.join("snapshots/legacy-tx");
    fs::create_dir_all(&legacy_snap).unwrap();
    fs::write(legacy_snap.join("resolved-snapshot.flag"), "1\n").unwrap();
    let run_pending = cfg
        .run_root
        .join("systemd/resolved.conf.d/85-secure-profiled-pending.conf");
    fs::create_dir_all(run_pending.parent().unwrap()).unwrap();
    fs::write(&run_pending, "[Resolve]\nDNSSEC=yes\n").unwrap();

    // Legacy + inactive -> Ok without starting
    host.inner.lock().unwrap().systemctl_calls.clear();
    ResolvedBackend
        .rollback(&paths, &legacy_snap)
        .await
        .unwrap();
    assert!(!run_pending.exists());
    assert!(!host
        .inner
        .lock()
        .unwrap()
        .active_units
        .contains("systemd-resolved.service"));

    // Legacy + failed -> Err (fail-closed)
    fs::create_dir_all(run_pending.parent().unwrap()).unwrap();
    fs::write(&run_pending, "[Resolve]\nDNSSEC=yes\n").unwrap();
    host.inner
        .lock()
        .unwrap()
        .unit_properties
        .entry("systemd-resolved.service".to_string())
        .or_default()
        .insert("ActiveState".to_string(), "failed".to_string());
    let legacy_err = ResolvedBackend
        .rollback(&paths, &legacy_snap)
        .await
        .expect_err("legacy snapshot with failed resolved must fail closed");
    assert!(legacy_err.to_string().contains("previously_active"));
}

#[tokio::test]
async fn resolved_confirm_fails_closed_when_optional_service_stops_with_pending_dropin() {
    let (_tmp, cfg, host) = setup_host_env();
    let prof_toml = r#"
[meta]
name = "res-tx15"
description = "Resolved TX-15 orphan pending drop-in test"
inherits = "base"

[network.resolved]
required = false
dnssec = "yes"
"#;
    fs::write(cfg.etc_profiles_dir.join("res-tx15.toml"), prof_toml).unwrap();

    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (prof, canon, sha) = build_loader(&cfg).load_resolved("res-tx15").unwrap();

    // Apply while systemd-resolved is active -> creates run_pending
    let tx = mgr.begin_apply(&prof, &canon, sha, Some(30)).await.unwrap();
    let run_pending = cfg
        .run_root
        .join("systemd/resolved.conf.d/85-secure-profiled-pending.conf");
    let etc_managed = cfg
        .etc_root
        .join("systemd/resolved.conf.d/80-secure-profiled-managed.conf");
    assert!(run_pending.exists());
    assert!(!etc_managed.exists());

    // Stop systemd-resolved before confirm -> confirm must fail closed and rollback cleans run_pending
    host.inner
        .lock()
        .unwrap()
        .active_units
        .remove("systemd-resolved.service");
    let err = mgr
        .confirm(Some(&tx.transaction_id))
        .await
        .expect_err("confirm must fail closed when optional resolved stops with pending drop-in");
    assert!(
        err.to_string().contains("pending drop-in"),
        "unexpected error: {}",
        err
    );
    assert!(
        !run_pending.exists(),
        "failed confirm rollback must remove orphaned pending drop-in"
    );
    assert!(!etc_managed.exists());
    assert!(mgr.load_state().unwrap().active_profile.is_none());
}

#[tokio::test]
async fn optional_resolved_fails_closed_when_unit_state_probe_errors() {
    let (_tmp, cfg, host) = setup_host_env();
    let prof_toml = r#"
[meta]
name = "res-probe-err"
description = "Optional resolved must fail closed on unit-state probe error"
inherits = "base"

[network.resolved]
required = false
dnssec = "yes"
"#;
    fs::write(cfg.etc_profiles_dir.join("res-probe-err.toml"), prof_toml).unwrap();

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };
    let (prof, _, _) = build_loader(&cfg).load_resolved("res-probe-err").unwrap();
    let snap_dir = cfg.state_dir.join("snapshots/res-probe-err");
    fs::create_dir_all(&snap_dir).unwrap();

    // 1. Probe failure during capture_snapshot must fail closed and NEVER write previously_active=false
    host.inner.lock().unwrap().fail_unit_queries.insert(
        "systemd-resolved.service".to_string(),
        "Failed spawning systemctl show for 'systemd-resolved.service'".to_string(),
    );
    let snap_err = ResolvedBackend
        .capture_snapshot(&prof, &paths, &snap_dir)
        .await
        .expect_err("optional resolved capture_snapshot must fail closed on probe error");
    assert!(
        snap_err.to_string().contains("systemd-resolved.service"),
        "unexpected error: {snap_err}"
    );
    assert!(
        !snap_dir.join("resolved-snapshot.json").exists(),
        "failed probe must not record a false previously_active=false snapshot"
    );

    // 2. Probe failure during persist_confirmed must also fail closed
    let confirm_err = ResolvedBackend
        .persist_confirmed(&prof, &paths, &snap_dir)
        .await
        .expect_err("optional resolved persist_confirmed must fail closed on probe error");
    assert!(
        confirm_err.to_string().contains("systemd-resolved.service"),
        "unexpected error: {confirm_err}"
    );
}

#[tokio::test]
async fn legacy_resolved_noop_rollback_fails_closed_on_failed_unreadable_and_not_found() {
    let (_tmp, cfg, host) = setup_host_env();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };

    // Flag-only legacy snapshot with NO run_pending, NO managed drop-in, NO dirty marker (no-op rollback)
    let legacy_snap = cfg.state_dir.join("snapshots/legacy-noop");
    fs::create_dir_all(&legacy_snap).unwrap();
    fs::write(legacy_snap.join("resolved-snapshot.flag"), "1\n").unwrap();

    host.inner
        .lock()
        .unwrap()
        .active_units
        .remove("systemd-resolved.service");

    // 1. No-op legacy + ActiveState=failed -> fail closed
    host.inner
        .lock()
        .unwrap()
        .unit_properties
        .entry("systemd-resolved.service".to_string())
        .or_default()
        .insert("ActiveState".to_string(), "failed".to_string());
    let failed_err = ResolvedBackend
        .rollback(&paths, &legacy_snap)
        .await
        .expect_err("no-op legacy rollback must fail closed when resolved is failed");
    assert!(failed_err.to_string().contains("previously_active"));

    // 2. No-op legacy + LoadState=not-found & ActiveState=inactive -> fail closed (fresh dirty=false)
    let clear_dirty_flag = |path: &std::path::Path| match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => panic!("failed clearing dirty flag {}: {}", path.display(), e),
    };
    let dirty_flag = cfg.state_dir.join("resolved-dirty.flag");
    clear_dirty_flag(&dirty_flag);
    assert!(!dirty_flag.exists());
    {
        let mut st = host.inner.lock().unwrap();
        let entry = st
            .unit_properties
            .entry("systemd-resolved.service".to_string())
            .or_default();
        entry.insert("LoadState".to_string(), "not-found".to_string());
        entry.insert("ActiveState".to_string(), "inactive".to_string());
    }
    let not_found_err = ResolvedBackend
        .rollback(&paths, &legacy_snap)
        .await
        .expect_err("no-op legacy rollback must fail closed when LoadState=not-found");
    assert!(not_found_err.to_string().contains("NotFound"));

    // 3. No-op legacy + unreadable / query failure -> fail closed (fresh dirty=false)
    clear_dirty_flag(&dirty_flag);
    assert!(!dirty_flag.exists());
    {
        let mut st = host.inner.lock().unwrap();
        st.unit_properties.remove("systemd-resolved.service");
        st.fail_unit_queries.insert(
            "systemd-resolved.service".to_string(),
            "Timed out querying properties for 'systemd-resolved.service'".to_string(),
        );
    }
    let query_err = ResolvedBackend
        .rollback(&paths, &legacy_snap)
        .await
        .expect_err("no-op legacy rollback must fail closed when unit state is unreadable");
    assert!(query_err.to_string().contains("systemd-resolved.service"));

    // 4. No-op legacy + LoadState=loaded & ActiveState=inactive -> succeeds without starting service
    clear_dirty_flag(&dirty_flag);
    assert!(!dirty_flag.exists());
    {
        let mut st = host.inner.lock().unwrap();
        st.fail_unit_queries.remove("systemd-resolved.service");
        st.systemctl_calls.clear();
    }
    ResolvedBackend
        .rollback(&paths, &legacy_snap)
        .await
        .expect("no-op legacy rollback with loaded+inactive unit should succeed");
    assert!(
        host.inner.lock().unwrap().systemctl_calls.is_empty(),
        "must not start an intentionally inactive service"
    );

    // 5. Modern snapshot with previously_active=true + LoadState=not-found -> fail closed without blind restart
    clear_dirty_flag(&dirty_flag);
    assert!(!dirty_flag.exists());
    let modern_snap = cfg.state_dir.join("snapshots/modern-not-found");
    fs::create_dir_all(&modern_snap).unwrap();
    fs::write(
        modern_snap.join("resolved-snapshot.json"),
        r#"{"previously_active": true}"#,
    )
    .unwrap();
    {
        let mut st = host.inner.lock().unwrap();
        let entry = st
            .unit_properties
            .entry("systemd-resolved.service".to_string())
            .or_default();
        entry.insert("LoadState".to_string(), "not-found".to_string());
        entry.insert("ActiveState".to_string(), "inactive".to_string());
        st.systemctl_calls.clear();
    }
    let modern_err = ResolvedBackend
        .rollback(&paths, &modern_snap)
        .await
        .expect_err("previously_active=true with LoadState=not-found must fail closed");
    assert!(modern_err.to_string().contains("not-found"));
    assert!(
        host.inner.lock().unwrap().systemctl_calls.is_empty(),
        "must not blindly invoke systemctl restart when LoadState=not-found"
    );
}

#[tokio::test]
async fn optional_resolved_confirm_fails_closed_on_dangling_symlink_and_pending_metadata_error() {
    let (_tmp, cfg, host) = setup_host_env();
    let prof_toml = r#"
[meta]
name = "res-tx15-meta"
description = "Resolved TX-15 symlink and metadata error test"
inherits = "base"

[network.resolved]
required = false
dnssec = "yes"
"#;
    fs::write(cfg.etc_profiles_dir.join("res-tx15-meta.toml"), prof_toml).unwrap();

    host.inner
        .lock()
        .unwrap()
        .active_units
        .remove("systemd-resolved.service");

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };
    let (prof, _, _) = build_loader(&cfg).load_resolved("res-tx15-meta").unwrap();
    let snap_dir = cfg.state_dir.join("snapshots/res-tx15-meta");
    fs::create_dir_all(&snap_dir).unwrap();

    let run_pending = cfg
        .run_root
        .join("systemd/resolved.conf.d/85-secure-profiled-pending.conf");
    fs::create_dir_all(run_pending.parent().unwrap()).unwrap();

    // 1. Dangling symlink at run_pending: Path::exists() returns false, but symlink_metadata catches it!
    std::os::unix::fs::symlink("/nonexistent/dangling-target", &run_pending).unwrap();
    assert!(!run_pending.exists());
    let symlink_err = ResolvedBackend
        .persist_confirmed(&prof, &paths, &snap_dir)
        .await
        .expect_err("dangling symlink at run_pending must fail closed in TX-15");
    assert!(symlink_err.to_string().contains("pending drop-in"));

    // 2. Metadata error (ENOTDIR: resolved.conf.d is a regular file, works for both root and non-root)
    fs::remove_file(&run_pending).unwrap();
    let parent_dir = run_pending.parent().unwrap();
    fs::remove_dir(parent_dir).unwrap();
    fs::write(parent_dir, "not a directory").unwrap();
    assert!(!run_pending.exists());
    let meta_err = ResolvedBackend
        .persist_confirmed(&prof, &paths, &snap_dir)
        .await
        .expect_err("metadata error inspecting run_pending must fail closed in TX-15");
    assert!(meta_err
        .to_string()
        .contains("Failed inspecting pending drop-in"));

    // 3. No-settings confirm path must also fail closed on run_pending metadata error
    let no_settings_toml = r#"
[meta]
name = "res-no-settings"
description = "Profile without resolved settings"
"#;
    fs::write(
        cfg.etc_profiles_dir.join("res-no-settings.toml"),
        no_settings_toml,
    )
    .unwrap();
    let (no_settings_prof, _, _) = build_loader(&cfg).load_resolved("res-no-settings").unwrap();
    let no_settings_err = ResolvedBackend
        .persist_confirmed(&no_settings_prof, &paths, &snap_dir)
        .await
        .expect_err("no-settings confirm must fail closed on run_pending metadata error");
    assert!(no_settings_err
        .to_string()
        .contains("Failed inspecting pending drop-in"));
}

#[tokio::test]
async fn resolved_rollback_fails_closed_on_pending_metadata_error_and_handles_dangling_symlink() {
    use secure_profiled::transaction::{TransactionOutcome, TransactionPhase};

    let prof_a_toml = r#"
[meta]
name = "res-r5-a"
description = "Profile A with resolved DNSSEC allow-downgrade"
inherits = "base"

[network.resolved]
required = false
dnssec = "allow-downgrade"
"#;
    let prof_b_toml = r#"
[meta]
name = "res-r5-b"
description = "Profile B with resolved DNSSEC yes"
inherits = "base"

[network.resolved]
required = false
dnssec = "yes"
"#;

    // 1. Metadata failure during rollback after apply B:
    //    rollback must fail closed into RECOVERY_REQUIRED (never RolledBack) and keep snapshot.
    {
        let (_tmp, cfg, host) = setup_host_env();
        fs::write(cfg.etc_profiles_dir.join("res-r5-a.toml"), prof_a_toml).unwrap();
        fs::write(cfg.etc_profiles_dir.join("res-r5-b.toml"), prof_b_toml).unwrap();

        let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
        let loader = build_loader(&cfg);

        // Confirm profile A
        let (prof_a, canon_a, sha_a) = loader.load_resolved("res-r5-a").unwrap();
        let tx_a = mgr
            .begin_apply(&prof_a, &canon_a, sha_a, Some(30))
            .await
            .unwrap();
        mgr.confirm(Some(&tx_a.transaction_id)).await.unwrap();

        // Apply profile B -> writes run_pending and clears dirty marker
        let (prof_b, canon_b, sha_b) = loader.load_resolved("res-r5-b").unwrap();
        let tx_b = mgr
            .begin_apply(&prof_b, &canon_b, sha_b, Some(30))
            .await
            .unwrap();
        let run_pending = cfg
            .run_root
            .join("systemd/resolved.conf.d/85-secure-profiled-pending.conf");
        assert!(run_pending.exists());

        // Inject ENOTDIR metadata failure on run_pending path (works for both root and non-root)
        let parent_dir = run_pending.parent().unwrap();
        fs::remove_file(&run_pending).unwrap();
        fs::remove_dir(parent_dir).unwrap();
        fs::write(parent_dir, "not a directory").unwrap();
        assert!(!run_pending.exists());

        let rb_err = mgr
            .rollback(Some(&tx_b.transaction_id))
            .await
            .expect_err("rollback must fail closed when run_pending metadata errors");
        assert!(
            rb_err.to_string().contains("RECOVERY_REQUIRED"),
            "unexpected rollback error: {rb_err}"
        );
        assert!(
            rb_err
                .to_string()
                .contains("Failed inspecting pending drop-in"),
            "expected metadata error context: {rb_err}"
        );

        let state = mgr.load_state().unwrap();
        assert!(state.recovery_required);
        let pending = state
            .pending_transaction
            .expect("pending transaction must remain in RecoveryRequired");
        assert_eq!(pending.transaction_id, tx_b.transaction_id);
        assert_eq!(pending.phase, TransactionPhase::RecoveryRequired);
        let last = state.last_transaction.expect("last_transaction recorded");
        assert_eq!(last.transaction_id, tx_b.transaction_id);
        assert_eq!(last.outcome, TransactionOutcome::RollbackFailed);
        assert!(
            cfg.state_dir
                .join("snapshots")
                .join(&tx_b.transaction_id)
                .is_dir(),
            "snapshot directory must be preserved for recovery"
        );
        // Live resolved is still running unconfirmed profile B before recovery retry
        assert_eq!(
            host.inner
                .lock()
                .unwrap()
                .resolved_props
                .get("DNSSEC")
                .map(String::as_str),
            Some("yes"),
            "live resolved must still reflect profile B prior to recovery retry"
        );

        // Remove ENOTDIR fault (run_pending is absent and /etc already matches A) and retry the same tx_id:
        // persisted dirty marker must force a live reload so live resolved returns to profile A.
        fs::remove_file(parent_dir).unwrap();
        host.inner.lock().unwrap().systemctl_calls.clear();
        mgr.rollback(Some(&tx_b.transaction_id)).await.unwrap();

        assert!(
            host.inner
                .lock()
                .unwrap()
                .systemctl_calls
                .iter()
                .any(|c| c == &["reload", "systemd-resolved.service"]),
            "recovery retry must reload systemd-resolved even when run_pending is already absent: {:?}",
            host.inner.lock().unwrap().systemctl_calls
        );
        assert_eq!(
            host.inner
                .lock()
                .unwrap()
                .resolved_props
                .get("DNSSEC")
                .map(String::as_str),
            Some("allow-downgrade"),
            "recovery retry must restore live profile A configuration"
        );
        let recovered = mgr.load_state().unwrap();
        assert!(!recovered.recovery_required);
        assert!(recovered.pending_transaction.is_none());
        assert_eq!(
            recovered.last_transaction.unwrap().outcome,
            TransactionOutcome::RolledBack
        );
    }

    // 2. Rollback removes run_pending on attempt 1, then fails BEFORE reload (unit-state probe error):
    //    attempt 1 enters RECOVERY_REQUIRED while live resolved still has B; retry must still reload back to A.
    {
        let (_tmp, cfg, host) = setup_host_env();
        fs::write(cfg.etc_profiles_dir.join("res-r5-a.toml"), prof_a_toml).unwrap();
        fs::write(cfg.etc_profiles_dir.join("res-r5-b.toml"), prof_b_toml).unwrap();

        let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
        let loader = build_loader(&cfg);

        let (prof_a, canon_a, sha_a) = loader.load_resolved("res-r5-a").unwrap();
        let tx_a = mgr
            .begin_apply(&prof_a, &canon_a, sha_a, Some(30))
            .await
            .unwrap();
        mgr.confirm(Some(&tx_a.transaction_id)).await.unwrap();

        let (prof_b, canon_b, sha_b) = loader.load_resolved("res-r5-b").unwrap();
        let tx_b = mgr
            .begin_apply(&prof_b, &canon_b, sha_b, Some(30))
            .await
            .unwrap();
        let run_pending = cfg
            .run_root
            .join("systemd/resolved.conf.d/85-secure-profiled-pending.conf");
        assert!(run_pending.exists());
        assert_eq!(
            host.inner
                .lock()
                .unwrap()
                .resolved_props
                .get("DNSSEC")
                .map(String::as_str),
            Some("yes")
        );

        // Inject probe failure after run_pending removal and before reload
        host.inner.lock().unwrap().fail_unit_queries.insert(
            "systemd-resolved.service".to_string(),
            "Timed out querying properties for 'systemd-resolved.service'".to_string(),
        );
        let rb_err = mgr
            .rollback(Some(&tx_b.transaction_id))
            .await
            .expect_err("rollback must fail closed when unit-state probe fails before reload");
        assert!(rb_err.to_string().contains("RECOVERY_REQUIRED"));
        // run_pending was already removed on attempt 1, but live resolved still runs B!
        assert!(!run_pending.exists());
        assert_eq!(
            host.inner
                .lock()
                .unwrap()
                .resolved_props
                .get("DNSSEC")
                .map(String::as_str),
            Some("yes")
        );

        // Clear probe failure and retry same tx_id: must reload live resolved back to profile A
        {
            let mut st = host.inner.lock().unwrap();
            st.fail_unit_queries.remove("systemd-resolved.service");
            st.systemctl_calls.clear();
        }
        mgr.rollback(Some(&tx_b.transaction_id)).await.unwrap();
        assert!(
            host.inner
                .lock()
                .unwrap()
                .systemctl_calls
                .iter()
                .any(|c| c == &["reload", "systemd-resolved.service"]),
            "recovery retry after post-unlink failure must reload systemd-resolved: {:?}",
            host.inner.lock().unwrap().systemctl_calls
        );
        assert_eq!(
            host.inner
                .lock()
                .unwrap()
                .resolved_props
                .get("DNSSEC")
                .map(String::as_str),
            Some("allow-downgrade"),
            "recovery retry must restore live profile A configuration"
        );
        let recovered = mgr.load_state().unwrap();
        assert!(!recovered.recovery_required);
        assert!(recovered.pending_transaction.is_none());
        assert_eq!(
            recovered.last_transaction.unwrap().outcome,
            TransactionOutcome::RolledBack
        );
    }

    // 3. Dangling symlink at run_pending during rollback after apply B:
    //    Path::exists() is false, but symlink_metadata catches it, removes the symlink, and reloads.
    {
        let (_tmp, cfg, host) = setup_host_env();
        fs::write(cfg.etc_profiles_dir.join("res-r5-a.toml"), prof_a_toml).unwrap();
        fs::write(cfg.etc_profiles_dir.join("res-r5-b.toml"), prof_b_toml).unwrap();

        let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
        let loader = build_loader(&cfg);

        let (prof_a, canon_a, sha_a) = loader.load_resolved("res-r5-a").unwrap();
        let tx_a = mgr
            .begin_apply(&prof_a, &canon_a, sha_a, Some(30))
            .await
            .unwrap();
        mgr.confirm(Some(&tx_a.transaction_id)).await.unwrap();

        let (prof_b, canon_b, sha_b) = loader.load_resolved("res-r5-b").unwrap();
        let tx_b = mgr
            .begin_apply(&prof_b, &canon_b, sha_b, Some(30))
            .await
            .unwrap();
        let run_pending = cfg
            .run_root
            .join("systemd/resolved.conf.d/85-secure-profiled-pending.conf");
        fs::remove_file(&run_pending).unwrap();
        std::os::unix::fs::symlink("/nonexistent/dangling-pending", &run_pending).unwrap();
        assert!(!run_pending.exists());

        host.inner.lock().unwrap().systemctl_calls.clear();
        mgr.rollback(Some(&tx_b.transaction_id)).await.unwrap();

        assert!(
            fs::symlink_metadata(&run_pending).is_err(),
            "rollback must remove dangling symlink at run_pending"
        );
        assert!(
            host.inner
                .lock()
                .unwrap()
                .systemctl_calls
                .iter()
                .any(|c| c == &["reload", "systemd-resolved.service"]),
            "rollback removing dangling run_pending must reload systemd-resolved: {:?}",
            host.inner.lock().unwrap().systemctl_calls
        );
    }
}

#[tokio::test]
async fn legacy_flag_only_recovery_with_clean_dirty_marker_still_reloads_live_state() {
    use secure_profiled::transaction::{TransactionOutcome, TransactionPhase};

    let prof_a_toml = r#"
[meta]
name = "res-r7-a"
description = "Profile A with resolved DNSSEC allow-downgrade"
inherits = "base"

[network.resolved]
required = false
dnssec = "allow-downgrade"
"#;
    let prof_b_toml = r#"
[meta]
name = "res-r7-b"
description = "Profile B with resolved DNSSEC yes"
inherits = "base"

[network.resolved]
required = false
dnssec = "yes"
"#;

    // 1. One-attempt flag-only legacy rollback with live B, run_pending absent, /etc == A + backup,
    //    NO dirty marker, active systemd-resolved -> must still reload and restore live A.
    {
        let (_tmp, cfg, host) = setup_host_env();
        fs::write(cfg.etc_profiles_dir.join("res-r7-a.toml"), prof_a_toml).unwrap();
        fs::write(cfg.etc_profiles_dir.join("res-r7-b.toml"), prof_b_toml).unwrap();

        let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
        let loader = build_loader(&cfg);

        let (prof_a, canon_a, sha_a) = loader.load_resolved("res-r7-a").unwrap();
        let tx_a = mgr
            .begin_apply(&prof_a, &canon_a, sha_a, Some(30))
            .await
            .unwrap();
        mgr.confirm(Some(&tx_a.transaction_id)).await.unwrap();

        let (prof_b, canon_b, sha_b) = loader.load_resolved("res-r7-b").unwrap();
        let tx_b = mgr
            .begin_apply(&prof_b, &canon_b, sha_b, Some(30))
            .await
            .unwrap();

        // Simulate pre-upgrade legacy state: flag-only snapshot (no resolved-snapshot.json),
        // run_pending already unlinked, /etc == A matches resolved-etc.conf, dirty marker absent,
        // while live resolved is still running B (DNSSEC=yes).
        let snap_dir = cfg.state_dir.join("snapshots").join(&tx_b.transaction_id);
        fs::remove_file(snap_dir.join("resolved-snapshot.json")).unwrap();
        assert!(snap_dir.join("resolved-snapshot.flag").exists());
        assert!(snap_dir.join("resolved-etc.conf").exists());

        let run_pending = cfg
            .run_root
            .join("systemd/resolved.conf.d/85-secure-profiled-pending.conf");
        fs::remove_file(&run_pending).unwrap();
        assert!(!run_pending.exists());

        let dirty_flag = cfg.state_dir.join("resolved-dirty.flag");
        assert!(!dirty_flag.exists());
        assert_eq!(
            host.inner
                .lock()
                .unwrap()
                .resolved_props
                .get("DNSSEC")
                .map(String::as_str),
            Some("yes")
        );

        host.inner.lock().unwrap().systemctl_calls.clear();
        mgr.rollback(Some(&tx_b.transaction_id)).await.unwrap();

        assert!(
            host.inner
                .lock()
                .unwrap()
                .systemctl_calls
                .iter()
                .any(|c| c == &["reload", "systemd-resolved.service"]),
            "one-attempt legacy rollback with dirty=false must still reload active systemd-resolved: {:?}",
            host.inner.lock().unwrap().systemctl_calls
        );
        assert_eq!(
            host.inner
                .lock()
                .unwrap()
                .resolved_props
                .get("DNSSEC")
                .map(String::as_str),
            Some("allow-downgrade"),
            "one-attempt legacy rollback must restore live profile A"
        );
        assert!(!dirty_flag.exists());
        let state = mgr.load_state().unwrap();
        assert!(!state.recovery_required);
        assert!(state.pending_transaction.is_none());
        assert_eq!(
            state.last_transaction.unwrap().outcome,
            TransactionOutcome::RolledBack
        );
    }

    // 2. Simulated pre-upgrade base rollback failure -> RecoveryRequired with dirty=false ->
    //    upgrade retry must reload active systemd-resolved and restore live A before RolledBack.
    {
        let (_tmp, cfg, host) = setup_host_env();
        fs::write(cfg.etc_profiles_dir.join("res-r7-a.toml"), prof_a_toml).unwrap();
        fs::write(cfg.etc_profiles_dir.join("res-r7-b.toml"), prof_b_toml).unwrap();

        let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
        let loader = build_loader(&cfg);

        let (prof_a, canon_a, sha_a) = loader.load_resolved("res-r7-a").unwrap();
        let tx_a = mgr
            .begin_apply(&prof_a, &canon_a, sha_a, Some(30))
            .await
            .unwrap();
        mgr.confirm(Some(&tx_a.transaction_id)).await.unwrap();

        let (prof_b, canon_b, sha_b) = loader.load_resolved("res-r7-b").unwrap();
        let tx_b = mgr
            .begin_apply(&prof_b, &canon_b, sha_b, Some(30))
            .await
            .unwrap();

        // Simulate base-version rollback failing after unlinking run_pending and before mark_dirty:
        // flag-only snapshot + RecoveryRequired in state.json + dirty=false + live B.
        let snap_dir = cfg.state_dir.join("snapshots").join(&tx_b.transaction_id);
        fs::remove_file(snap_dir.join("resolved-snapshot.json")).unwrap();
        let run_pending = cfg
            .run_root
            .join("systemd/resolved.conf.d/85-secure-profiled-pending.conf");
        fs::remove_file(&run_pending).unwrap();

        let state_path = cfg.state_dir.join("state.json");
        let mut st_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        st_json["recovery_required"] = serde_json::json!(true);
        st_json["recovery_reason"] =
            serde_json::json!("simulated base etc_bak read error before mark_dirty");
        st_json["pending_transaction"]["phase"] = serde_json::json!("RecoveryRequired");
        fs::write(&state_path, serde_json::to_string_pretty(&st_json).unwrap()).unwrap();

        let pre_state = mgr.load_state().unwrap();
        assert!(pre_state.recovery_required);
        assert_eq!(
            pre_state.pending_transaction.unwrap().phase,
            TransactionPhase::RecoveryRequired
        );
        assert!(!cfg.state_dir.join("resolved-dirty.flag").exists());
        assert_eq!(
            host.inner
                .lock()
                .unwrap()
                .resolved_props
                .get("DNSSEC")
                .map(String::as_str),
            Some("yes")
        );

        host.inner.lock().unwrap().systemctl_calls.clear();
        mgr.rollback(Some(&tx_b.transaction_id)).await.unwrap();

        assert!(
            host.inner
                .lock()
                .unwrap()
                .systemctl_calls
                .iter()
                .any(|c| c == &["reload", "systemd-resolved.service"]),
            "upgrade recovery retry must reload active systemd-resolved: {:?}",
            host.inner.lock().unwrap().systemctl_calls
        );
        assert_eq!(
            host.inner
                .lock()
                .unwrap()
                .resolved_props
                .get("DNSSEC")
                .map(String::as_str),
            Some("allow-downgrade"),
            "upgrade recovery retry must restore live profile A"
        );
        let post_state = mgr.load_state().unwrap();
        assert!(!post_state.recovery_required);
        assert!(post_state.pending_transaction.is_none());
        assert_eq!(
            post_state.last_transaction.unwrap().outcome,
            TransactionOutcome::RolledBack
        );
    }
}
