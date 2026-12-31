mod fake_host_common;

use fake_host_common::setup_host_env;
use secure_profiled::backends::{AuditItem, AuditStatus, SystemPaths};
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::{build_loader, build_tx_manager_with_ops};
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;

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
async fn oneof_confirm_preserves_compliant_live_value_for_reboot() {
    let (_tmp, cfg, host) = setup_host_env();
    host.inner
        .lock()
        .unwrap()
        .proc_sys
        .insert("kernel.kptr_restrict".to_string(), "2".to_string());

    let name = "oneof-persistence";
    let raw = r#"
[meta]
name = "oneof-persistence"
rollback_timeout = 30

[kernel.sysctl]
"kernel.kptr_restrict" = { one_of = [1, 2] }
"#;
    fs::write(cfg.etc_profiles_dir.join(format!("{name}.toml")), raw).unwrap();

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (profile, toml, sha) = loader.load_resolved(name).unwrap();
    let tx = mgr
        .begin_apply(&profile, &toml, sha, Some(30))
        .await
        .unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    assert_eq!(
        host.inner
            .lock()
            .unwrap()
            .proc_sys
            .get("kernel.kptr_restrict")
            .map(String::as_str),
        Some("2")
    );
    let managed = fs::read_to_string(
        cfg.etc_root
            .join("sysctl.d/80-secure-profiled-managed.conf"),
    )
    .unwrap();
    assert!(
        managed.contains("kernel.kptr_restrict = 2\n"),
        "compliant live value was not preserved for reboot:\n{managed}"
    );
}

#[tokio::test]
async fn legacy_range_audit_enforces_finite_key_domain() {
    let (_tmp, cfg, host) = setup_host_env();
    let name = "legacy-finite-domain";
    let raw = r#"
[meta]
name = "legacy-finite-domain"

[kernel.sysctl]
"kernel.randomize_va_space" = { min = 1 }
"kernel.kexec_load_disabled" = { max = 1 }
"#;
    fs::write(cfg.etc_profiles_dir.join(format!("{name}.toml")), raw).unwrap();
    let (profile, _, _) = build_loader(&cfg).load_resolved(name).unwrap();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));

    {
        let mut state = host.inner.lock().unwrap();
        state
            .proc_sys
            .insert("kernel.randomize_va_space".to_string(), "3".to_string());
        state
            .proc_sys
            .insert("kernel.kexec_load_disabled".to_string(), "-1".to_string());
    }
    let audit = mgr.audit(&profile).await.unwrap();
    for key in ["kernel.randomize_va_space", "kernel.kexec_load_disabled"] {
        let item = audit
            .iter()
            .find(|item| item.subsystem == "sysctl" && item.key == key)
            .unwrap();
        assert_eq!(item.status, AuditStatus::Drift, "{key}");
    }

    {
        let mut state = host.inner.lock().unwrap();
        state
            .proc_sys
            .insert("kernel.randomize_va_space".to_string(), "2".to_string());
        state
            .proc_sys
            .insert("kernel.kexec_load_disabled".to_string(), "0".to_string());
    }
    let audit = mgr.audit(&profile).await.unwrap();
    for key in ["kernel.randomize_va_space", "kernel.kexec_load_disabled"] {
        let item = audit
            .iter()
            .find(|item| item.subsystem == "sysctl" && item.key == key)
            .unwrap();
        assert_eq!(item.status, AuditStatus::Pass, "{key}");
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
        dry_run_root: cfg.dry_run_root.clone(),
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
        dry_run_root: cfg.dry_run_root.clone(),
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

#[tokio::test]
async fn facts_surfaces_missing_active_profile_and_empty_audit_accurately() {
    use secure_profiled::audit_log::AuditActor;
    use secure_profiled::facts::collect_host_facts_with_paths;

    let (_tmp, cfg, host) = setup_host_env();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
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
        dry_run_root: cfg.dry_run_root.clone(),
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
        dry_run_root: cfg.dry_run_root.clone(),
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

mod recovery_required_tests {
    use super::*;
    use crate::fake_host_common::FakeHost;
    use secure_profiled::repair::{run_repair, RepairOptions};
    use secure_profiled::transaction::{TransactionManager, TransactionPhase};
    use secure_profiled::AppConfig;

    struct RecoveryFixture {
        _tmp: TempDir,
        cfg: AppConfig,
        host: FakeHost,
        paths: SystemPaths,
        mgr: TransactionManager,
        pending_id: String,
    }

    async fn fixture(confirmed_profile: bool) -> RecoveryFixture {
        let (tmp, cfg, host) = setup_host_env();
        let (profile, canonical, sha) = build_loader(&cfg).load_resolved("laptop-mobile").unwrap();
        {
            let mut state = host.inner.lock().unwrap();
            for key in profile.kernel.sysctl.keys() {
                state
                    .proc_sys
                    .entry(key.clone())
                    .or_insert_with(|| "0".to_string());
            }
        }
        let paths = SystemPaths {
            state_dir: cfg.state_dir.clone(),
            run_root: cfg.run_root.clone(),
            etc_root: cfg.etc_root.clone(),
            dry_run_root: cfg.dry_run_root.clone(),
            dry_run_mode: false,
            ops: Arc::new(host.clone()),
        };
        let mgr = build_tx_manager_with_ops(&cfg, paths.ops.clone());
        let pending = if confirmed_profile {
            let first = mgr
                .begin_apply(&profile, &canonical, sha.clone(), Some(30))
                .await
                .unwrap();
            mgr.confirm(Some(&first.transaction_id)).await.unwrap();
            mgr.begin_apply(&profile, &canonical, sha, Some(30))
                .await
                .unwrap()
        } else {
            mgr.begin_apply(&profile, &canonical, sha, Some(30))
                .await
                .unwrap()
        };
        let pending_id = pending.transaction_id.clone();
        let mut state = mgr.load_state().unwrap();
        state.pending_transaction.as_mut().unwrap().phase = TransactionPhase::RecoveryRequired;
        state.recovery_required = true;
        state.recovery_reason = Some("Simulated failed rollback".to_string());
        fs::write(
            cfg.state_dir.join("state.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .unwrap();

        let watchdog_dir = cfg.run_root.join("systemd/transient");
        fs::create_dir_all(&watchdog_dir).unwrap();
        for suffix in ["", "-confirm"] {
            for extension in ["timer", "service"] {
                let unit = format!(
                    "secure-profile-rollback-{}{}.{}",
                    pending_id, suffix, extension
                );
                fs::write(watchdog_dir.join(unit), "[Unit]\n").unwrap();
            }
        }

        RecoveryFixture {
            _tmp: tmp,
            cfg,
            host,
            paths,
            mgr,
            pending_id,
        }
    }

    fn exit_options() -> RepairOptions {
        RepairOptions {
            exit_recovery: true,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn exit_recovery_clears_verified_pending_transaction_and_watchdog() {
        let fixture = fixture(true).await;
        let combined = run_repair(
            &fixture.cfg,
            &fixture.mgr,
            &fixture.paths,
            &RepairOptions {
                fix_safe: true,
                ..exit_options()
            },
        )
        .await
        .unwrap_err();
        assert!(format!("{combined:#}").contains("Refusing mutating repair"));
        assert!(fixture
            .mgr
            .load_state()
            .unwrap()
            .pending_transaction
            .is_some());

        let report = run_repair(&fixture.cfg, &fixture.mgr, &fixture.paths, &exit_options())
            .await
            .unwrap();
        assert_eq!(report.recovery_required, Some(false));
        assert_eq!(report.pending_transaction_id, None);
        assert!(report.orphaned_watchdogs.is_empty());
        let state = fixture.mgr.load_state().unwrap();
        assert!(state.pending_transaction.is_none());
        assert!(!state.recovery_required);
        assert!(state.recovery_reason.is_none());
        assert_eq!(state.active_profile.as_deref(), Some("laptop-mobile"));

        let host = fixture.host.inner.lock().unwrap();
        let stop_calls = host
            .systemctl_calls
            .iter()
            .filter(|args| {
                args.first().map(String::as_str) == Some("stop")
                    && args
                        .get(1)
                        .is_some_and(|unit| unit.contains(&fixture.pending_id))
            })
            .count();
        assert_eq!(stop_calls, 4);
    }

    #[tokio::test]
    async fn exit_recovery_without_active_profile_preserves_explicit_rollback() {
        let fixture = fixture(false).await;
        let err = run_repair(&fixture.cfg, &fixture.mgr, &fixture.paths, &exit_options())
            .await
            .unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("no previously active profile exists"));
        assert!(message.contains("secureprofilectl rollback --transaction"));
        assert!(message.contains(&fixture.pending_id));
        let state = fixture.mgr.load_state().unwrap();
        assert!(state.recovery_required);
        assert_eq!(
            state
                .pending_transaction
                .as_ref()
                .map(|pending| pending.transaction_id.as_str()),
            Some(fixture.pending_id.as_str())
        );
        assert!(!fixture
            .host
            .inner
            .lock()
            .unwrap()
            .systemctl_calls
            .iter()
            .any(|args| args.first().map(String::as_str) == Some("stop")));

        fixture
            .mgr
            .rollback(Some(&fixture.pending_id))
            .await
            .unwrap();
        let state = fixture.mgr.load_state().unwrap();
        assert!(state.pending_transaction.is_none());
        assert!(!state.recovery_required);
    }

    #[tokio::test]
    async fn drift_preserves_pending_recovery_and_watchdog() {
        let fixture = fixture(true).await;
        fixture
            .host
            .inner
            .lock()
            .unwrap()
            .proc_sys
            .insert("kernel.kptr_restrict".to_string(), "0".to_string());
        let err = run_repair(&fixture.cfg, &fixture.mgr, &fixture.paths, &exit_options())
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("live system still has"));
        let state = fixture.mgr.load_state().unwrap();
        assert!(state.recovery_required);
        assert!(state.pending_transaction.is_some());
        assert!(fixture
            .cfg
            .run_root
            .join("systemd/transient")
            .join(format!(
                "secure-profile-rollback-{}.timer",
                fixture.pending_id
            ))
            .exists());
        assert!(!fixture
            .host
            .inner
            .lock()
            .unwrap()
            .systemctl_calls
            .iter()
            .any(|args| {
                args.first().map(String::as_str) == Some("stop")
                    && args
                        .get(1)
                        .is_some_and(|unit| unit.contains(&fixture.pending_id))
            }));
    }

    #[tokio::test]
    async fn watchdog_cleanup_failure_preserves_recovery_state() {
        let fixture = fixture(true).await;
        fixture.host.inner.lock().unwrap().fail_systemctl_subcommand = Some("stop".to_string());
        let err = run_repair(&fixture.cfg, &fixture.mgr, &fixture.paths, &exit_options())
            .await
            .unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("watchdog cleanup failed"));
        assert!(message.contains("Failed stopping recovery watchdog unit"));
        let state = fixture.mgr.load_state().unwrap();
        assert!(state.recovery_required);
        assert!(state.pending_transaction.is_some());
        assert!(fixture
            .cfg
            .run_root
            .join("systemd/transient")
            .join(format!(
                "secure-profile-rollback-{}.timer",
                fixture.pending_id
            ))
            .exists());

        fixture.host.inner.lock().unwrap().fail_systemctl_subcommand = None;
        let report = run_repair(&fixture.cfg, &fixture.mgr, &fixture.paths, &exit_options())
            .await
            .unwrap();
        assert_eq!(report.recovery_required, Some(false));
        assert_eq!(report.pending_transaction_id, None);
    }
}

#[test]
fn parse_facts_mode_rejects_execute_and_group_world_write_bits() {
    for valid in ["0600", "0640", "0644", "0400", "0440", "0444", "640"] {
        assert!(
            secure_profiled::parse_facts_mode(valid).is_ok(),
            "expected '{}' to be accepted",
            valid
        );
    }
    for invalid in [
        "0666", "0777", "0660", "0642", "0750", "0700", "0620", "0602", "4640", "0000", "0200",
    ] {
        assert!(
            secure_profiled::parse_facts_mode(invalid).is_err(),
            "expected '{}' to be rejected",
            invalid
        );
    }
}

#[tokio::test]
async fn export_host_facts_refuses_symlinks_and_applies_mode_via_fd() {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    let (_tmp, mut cfg, host) = setup_host_env();
    cfg.facts_mode = 0o640;
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };

    // 1. Refuse writing to an existing target symlink (and preserve its target untouched)
    let victim = cfg.run_root.join("victim.txt");
    fs::write(&victim, "untouched").unwrap();
    let sym_target = cfg.run_root.join("facts-symlink.json");
    symlink(&victim, &sym_target).unwrap();
    let sym_err =
        secure_profiled::facts::export_host_facts_file_with_paths(&cfg, &mgr, &paths, &sym_target)
            .await
            .expect_err("export-facts must refuse symlink output path");
    assert!(
        format!("{sym_err:#}").contains("symlink"),
        "unexpected symlink error: {sym_err:#}"
    );
    assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");

    // 2. Refuse writing through a symlinked parent directory
    let real_dir = cfg.run_root.join("real-facts-dir");
    fs::create_dir_all(&real_dir).unwrap();
    let link_dir = cfg.run_root.join("link-facts-dir");
    symlink(&real_dir, &link_dir).unwrap();
    let via_link = link_dir.join("facts.json");
    let parent_err =
        secure_profiled::facts::export_host_facts_file_with_paths(&cfg, &mgr, &paths, &via_link)
            .await
            .expect_err("export-facts must refuse symlinked parent directory");
    let parent_err_msg = format!("{parent_err:#}");
    assert!(
        parent_err_msg.contains("link-facts-dir")
            && (parent_err_msg.contains("symlink") || parent_err_msg.contains("Not a directory")),
        "unexpected symlinked parent error: {parent_err_msg}"
    );
    assert!(!real_dir.join("facts.json").exists());

    // 3. Normal live write applies exact 0640 mode and optional group via fchown without chgrp
    let gid = fs::metadata(&real_dir).unwrap().gid();
    let group_name = std::process::Command::new("/usr/bin/getent")
        .args(["group", &gid.to_string()])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.split(':').next().map(str::to_string));
    cfg.facts_group = group_name;
    let ok_out = real_dir.join("facts.json");
    secure_profiled::facts::export_host_facts_file_with_paths(&cfg, &mgr, &paths, &ok_out)
        .await
        .unwrap();
    let meta = fs::symlink_metadata(&ok_out).unwrap();
    assert!(meta.file_type().is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o640);
    assert_eq!(meta.gid(), gid);
}

#[test]
fn atomic_write_respects_umask_parity_and_setgid_parent_group() {
    use rustix::fs::{chown, Gid};
    use rustix::process::{getegid, getgroups};
    use secure_profiled::backends::{atomic_write_synced_with_mode, SafeDirectFileTarget};
    use secure_profiled::dry_run::DryRunRoot;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let tmp = TempDir::new().unwrap();

    // 1. R5: live `atomic_write_synced_with_mode(..., None, None)` matches DryRunRoot::atomic_write
    //    default `0644 & !umask` permissions (never widens past restrictive umask).
    let live_file = tmp.path().join("live-default.txt");
    atomic_write_synced_with_mode(&live_file, "live", None, None).unwrap();
    let dry_tmp = TempDir::new().unwrap();
    fs::set_permissions(dry_tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let dry_root = DryRunRoot::create(dry_tmp.path()).unwrap();
    let dry_file = dry_tmp.path().join("dry-default.txt");
    dry_root
        .atomic_write(&dry_file, b"dry", None, None)
        .unwrap();
    let live_mode = fs::symlink_metadata(&live_file)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let dry_mode = fs::symlink_metadata(&dry_file)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        live_mode, dry_mode,
        "live and dry-run default mode must match under process umask"
    );

    // Subprocess check under restrictive `umask 077` using the real CLI binary writing state.json
    // via `atomic_write_synced_and_root(..., None, None)`: mode must be 0600, NOT 0644!
    let umask_dir = tmp.path().join("umask077");
    let etc_dir = umask_dir.join("etc");
    let state_dir = umask_dir.join("state");
    let run_dir = umask_dir.join("run");
    let etc_prof_dir = umask_dir.join("etc-profiles");
    let vendor_prof_dir = umask_dir.join("vendor-profiles");
    let sigs_dir = umask_dir.join("signatures");
    let keys_dir = umask_dir.join("keys");
    for d in [
        &etc_dir.join("sysctl.d"),
        &state_dir,
        &run_dir,
        &etc_prof_dir,
        &vendor_prof_dir,
        &sigs_dir,
        &keys_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(
        etc_prof_dir.join("umask-prof.toml"),
        "[meta]\nname = \"umask-prof\"\ndescription = \"Umask test\"\n",
    )
    .unwrap();
    fs::write(
        etc_dir.join("sysctl.d/80-secure-profiled-managed.conf"),
        "# Managed by secure-profiled (profile: umask-prof)\n",
    )
    .unwrap();
    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");
    let out = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("umask 077 && exec \"$@\"")
        .arg("sh")
        .arg(ctl)
        .args([
            "--offline",
            "--no-watchdog",
            "--signature-policy",
            "off",
            "--facts-export",
            "false",
            "--profiles-dir",
            vendor_prof_dir.to_str().unwrap(),
            "--etc-profiles-dir",
            etc_prof_dir.to_str().unwrap(),
            "--signatures-dir",
            sigs_dir.to_str().unwrap(),
            "--trusted-keys-dir",
            keys_dir.to_str().unwrap(),
            "--vendor-trusted-keys-dir",
            keys_dir.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--run-root",
            run_dir.to_str().unwrap(),
            "--etc-root",
            etc_dir.to_str().unwrap(),
            "repair",
            "--rebuild-state",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "repair --rebuild-state under umask 077 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rebuilt_state = state_dir.join("state.json");
    let rebuilt_mode = fs::symlink_metadata(&rebuilt_state)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        rebuilt_mode, 0o600,
        "atomic_write_synced_with_mode(..., None, None) under umask 077 must produce 0600, got {:04o}",
        rebuilt_mode
    );

    // 2. R4: setgid parent directory owned by a different group A must NOT cause fchown to be
    //    skipped when the requested facts_group matches the process EGID B.
    let egid = getegid();
    let egid_group_name = std::process::Command::new("/usr/bin/getent")
        .args(["group", &egid.as_raw().to_string()])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.split(':').next().map(str::to_string));
    if let Some(ref grp_name) = egid_group_name {
        let setgid_dir = tmp.path().join("setgid-parent");
        fs::create_dir_all(&setgid_dir).unwrap();
        for other_gid in getgroups()
            .unwrap_or_default()
            .into_iter()
            .filter(|g| *g != egid)
        {
            if chown(&setgid_dir, None, Some(Gid::from_raw(other_gid.as_raw()))).is_ok() {
                break;
            }
        }
        fs::set_permissions(&setgid_dir, fs::Permissions::from_mode(0o2755)).unwrap();

        let target_path = setgid_dir.join("facts.json");
        let target = SafeDirectFileTarget::open(&target_path, None).unwrap();
        target
            .atomic_write_with_group(b"{\"ok\":true}\n", 0o640, Some(grp_name))
            .unwrap();
        let meta = fs::symlink_metadata(&target_path).unwrap();
        assert_eq!(
            meta.gid(),
            egid.as_raw(),
            "published file in setgid parent must have requested group GID {} (not inherited parent GID)",
            egid.as_raw()
        );
        assert_eq!(meta.permissions().mode() & 0o777, 0o640);
    }
}
