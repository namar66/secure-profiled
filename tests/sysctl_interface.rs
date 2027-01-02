mod fake_host_common;

use fake_host_common::{setup_host_env, FakeHost};
use secure_profiled::backends::sysctl::SysctlBackend;
use secure_profiled::backends::{SubsystemBackend, SystemPaths};
use secure_profiled::profile::Profile;
use secure_profiled::{build_loader, build_tx_manager_with_ops, AppConfig};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;

#[tokio::test]
async fn non_loopback_interface_sysctls_are_applied_and_restored() {
    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut state = host.inner.lock().unwrap();
        state.network_interfaces = vec![
            "lo".to_string(),
            "enp2s0".to_string(),
            "eth0.100".to_string(),
        ];
        for key in [
            "net.ipv4.conf.all.log_martians",
            "net.ipv4.conf.default.log_martians",
        ] {
            state.proc_sys.insert(key.to_string(), "0".to_string());
        }
        for interface in ["lo", "enp2s0", "eth0.100"] {
            state.proc_sys.insert(
                format!("net.ipv4.conf.{interface}.log_martians"),
                "0".to_string(),
            );
            state.proc_sys.insert(
                format!("net.ipv4.conf.{interface}.secure_redirects"),
                "1".to_string(),
            );
            state.proc_sys.insert(
                format!("net.ipv4.conf.{interface}.rp_filter"),
                "2".to_string(),
            );
        }
    }

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (profile, toml, sha) = loader.load_resolved("base").unwrap();
    let tx = mgr
        .begin_apply(&profile, &toml, sha, Some(30))
        .await
        .unwrap();

    let snapshot = cfg
        .state_dir
        .join("snapshots")
        .join(&tx.transaction_id)
        .join("sysctl-interfaces-live.json");
    let snapshot_values: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&snapshot).unwrap()).unwrap();
    assert_eq!(snapshot_values["version"], 1);
    let entries = snapshot_values["targets"].as_array().unwrap();
    assert_eq!(entries.len(), 4);
    assert!(entries.iter().all(|entry| entry["interface"] != "lo"));
    assert!(entries.iter().any(|entry| entry["interface"] == "eth0.100"));
    assert!(entries.iter().all(|entry| entry["origin"] == "all"));
    assert!(entries.iter().all(|entry| entry["baseline"].is_string()));

    {
        let state = host.inner.lock().unwrap();
        for interface in ["enp2s0", "eth0.100"] {
            assert_eq!(
                state
                    .proc_sys
                    .get(&format!("net.ipv4.conf.{interface}.log_martians"))
                    .map(String::as_str),
                Some("1")
            );
            assert_eq!(
                state
                    .proc_sys
                    .get(&format!("net.ipv4.conf.{interface}.secure_redirects"))
                    .map(String::as_str),
                Some("0")
            );
            assert_eq!(
                state
                    .proc_sys
                    .get(&format!("net.ipv4.conf.{interface}.rp_filter"))
                    .map(String::as_str),
                Some("2")
            );
        }
        assert_eq!(
            state
                .proc_sys
                .get("net.ipv4.conf.lo.log_martians")
                .map(String::as_str),
            Some("0")
        );
        assert_eq!(
            state
                .proc_sys
                .get("net.ipv4.conf.lo.secure_redirects")
                .map(String::as_str),
            Some("1")
        );
    }

    mgr.rollback(Some(&tx.transaction_id)).await.unwrap();

    let state = host.inner.lock().unwrap();
    for interface in ["enp2s0", "eth0.100"] {
        assert_eq!(
            state
                .proc_sys
                .get(&format!("net.ipv4.conf.{interface}.log_martians"))
                .map(String::as_str),
            Some("0")
        );
        assert_eq!(
            state
                .proc_sys
                .get(&format!("net.ipv4.conf.{interface}.secure_redirects"))
                .map(String::as_str),
            Some("1")
        );
    }
}

fn direct_setup(
    profile_toml: &str,
) -> (TempDir, AppConfig, FakeHost, SystemPaths, Profile, PathBuf) {
    let (tmp, cfg, host) = setup_host_env();
    let profile: Profile = toml::from_str(profile_toml).unwrap();
    let snap_dir = cfg.state_dir.join("snapshots").join("direct");
    fs::create_dir_all(&snap_dir).unwrap();
    fs::write(snap_dir.join("resolved-profile.toml"), profile_toml).unwrap();
    let ops: Arc<dyn secure_profiled::sys_ops::SystemOps> = Arc::new(host.clone());
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: cfg.dry_run_mode,
        ops,
    };
    (tmp, cfg, host, paths, profile, snap_dir)
}

fn put_interface_value(host: &FakeHost, interface: &str, parameter: &str, value: &str) {
    host.inner.lock().unwrap().proc_sys.insert(
        format!("net.ipv4.conf.{interface}.{parameter}"),
        value.to_string(),
    );
}

fn interface_value(host: &FakeHost, interface: &str, parameter: &str) -> Option<String> {
    host.inner
        .lock()
        .unwrap()
        .proc_sys
        .get(&format!("net.ipv4.conf.{interface}.{parameter}"))
        .cloned()
}

#[tokio::test]
async fn apply_uses_only_the_frozen_interface_inventory() {
    let (_tmp, _cfg, host, paths, profile, snap_dir) = direct_setup(
        r#"
[meta]
name = "frozen-inventory"
[kernel.sysctl]
"net.ipv4.conf.all.log_martians" = 1
"#,
    );
    {
        let mut state = host.inner.lock().unwrap();
        state.network_interfaces = vec!["eth0".to_string()];
        state.proc_sys.insert(
            "net.ipv4.conf.all.log_martians".to_string(),
            "0".to_string(),
        );
        state.proc_sys.insert(
            "net.ipv4.conf.eth0.log_martians".to_string(),
            "0".to_string(),
        );
    }

    let backend = SysctlBackend;
    backend
        .capture_snapshot(&profile, &paths, &snap_dir)
        .await
        .unwrap();

    // This interface did not exist at capture time and must not become a new write target.
    {
        let mut state = host.inner.lock().unwrap();
        state.network_interfaces.push("eth1".to_string());
        state.proc_sys.insert(
            "net.ipv4.conf.eth1.log_martians".to_string(),
            "0".to_string(),
        );
    }
    backend
        .apply_runtime_with_snapshot(&profile, &paths, &snap_dir, 30)
        .await
        .unwrap();

    assert_eq!(
        interface_value(&host, "eth0", "log_martians").as_deref(),
        Some("1")
    );
    assert_eq!(
        interface_value(&host, "eth1", "log_martians").as_deref(),
        Some("0")
    );
    let state = host.inner.lock().unwrap();
    assert!(!state
        .interface_write_attempts
        .iter()
        .any(|(interface, _, _)| interface == "eth1"));
}

#[tokio::test]
async fn capture_always_writes_a_versioned_empty_interface_snapshot() {
    let (_tmp, _cfg, host, paths, profile, snap_dir) = direct_setup(
        r#"
[meta]
name = "empty-inventory"
[kernel.sysctl]
"net.ipv4.conf.all.log_martians" = 1
"#,
    );
    host.inner.lock().unwrap().proc_sys.insert(
        "net.ipv4.conf.all.log_martians".to_string(),
        "0".to_string(),
    );

    SysctlBackend
        .capture_snapshot(&profile, &paths, &snap_dir)
        .await
        .unwrap();

    let raw = fs::read_to_string(snap_dir.join("sysctl-interfaces-live.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["version"], 1);
    assert_eq!(value["targets"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn a_target_without_a_baseline_is_not_written_if_the_key_appears_later() {
    let (_tmp, cfg, host, paths, profile, snap_dir) = direct_setup(
        r#"
[meta]
name = "missing-baseline"
[kernel.sysctl]
"net.ipv4.conf.eth0.log_martians" = 1
"#,
    );
    host.inner.lock().unwrap().network_interfaces = vec!["eth0".to_string()];

    let backend = SysctlBackend;
    backend
        .capture_snapshot(&profile, &paths, &snap_dir)
        .await
        .unwrap();
    let snapshot: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(snap_dir.join("sysctl-interfaces-live.json")).unwrap(),
    )
    .unwrap();
    assert!(snapshot["targets"][0]["baseline"].is_null());

    put_interface_value(&host, "eth0", "log_martians", "0");
    backend
        .apply_runtime_with_snapshot(&profile, &paths, &snap_dir, 30)
        .await
        .unwrap();

    assert_eq!(
        interface_value(&host, "eth0", "log_martians").as_deref(),
        Some("0")
    );
    assert!(host
        .inner
        .lock()
        .unwrap()
        .interface_write_attempts
        .is_empty());
    let pending = fs::read_to_string(
        cfg.run_root
            .join("sysctl.d/85-secure-profiled-pending.conf"),
    )
    .unwrap();
    assert!(!pending.contains("net.ipv4.conf.eth0.log_martians"));
}

#[tokio::test]
async fn vanished_interface_write_is_skipped_but_other_io_errors_fail_closed() {
    let profile_toml = r#"
[meta]
name = "vanished-interface"
[kernel.sysctl]
"net.ipv4.conf.all.log_martians" = 1
"#;
    let (_tmp, _cfg, host, paths, profile, snap_dir) = direct_setup(profile_toml);
    {
        let mut state = host.inner.lock().unwrap();
        state.network_interfaces = vec!["eth0".to_string()];
        state.proc_sys.insert(
            "net.ipv4.conf.all.log_martians".to_string(),
            "0".to_string(),
        );
        state.proc_sys.insert(
            "net.ipv4.conf.eth0.log_martians".to_string(),
            "0".to_string(),
        );
    }
    let backend = SysctlBackend;
    backend
        .capture_snapshot(&profile, &paths, &snap_dir)
        .await
        .unwrap();

    {
        let mut state = host.inner.lock().unwrap();
        state.network_interfaces.clear();
        state.interface_write_faults.insert(
            ("eth0".to_string(), "log_martians".to_string()),
            std::io::ErrorKind::NotFound,
        );
    }
    backend
        .apply_runtime_with_snapshot(&profile, &paths, &snap_dir, 30)
        .await
        .unwrap();
    assert_eq!(
        interface_value(&host, "eth0", "log_martians").as_deref(),
        Some("0")
    );

    // A non-NotFound read error is not treated as a disappeared interface.
    let (_tmp2, _cfg2, host2, paths2, profile2, snap_dir2) = direct_setup(
        r#"
[meta]
name = "read-error"
[kernel.sysctl]
"net.ipv4.conf.eth0.log_martians" = 1
"#,
    );
    host2.inner.lock().unwrap().network_interfaces = vec!["eth0".to_string()];
    put_interface_value(&host2, "eth0", "log_martians", "0");
    backend
        .capture_snapshot(&profile2, &paths2, &snap_dir2)
        .await
        .unwrap();
    host2.inner.lock().unwrap().interface_read_faults.insert(
        ("eth0".to_string(), "log_martians".to_string()),
        std::io::ErrorKind::PermissionDenied,
    );
    let error = backend
        .apply_runtime_with_snapshot(&profile2, &paths2, &snap_dir2, 30)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("injected read fault"));
    assert_eq!(
        interface_value(&host2, "eth0", "log_martians").as_deref(),
        Some("0")
    );

    // The same NotFound is fatal when inventory still contains the interface.
    let (_tmp3, _cfg3, host3, paths3, profile3, snap_dir3) = direct_setup(profile_toml);
    {
        let mut state = host3.inner.lock().unwrap();
        state.network_interfaces = vec!["eth0".to_string()];
        state.proc_sys.insert(
            "net.ipv4.conf.all.log_martians".to_string(),
            "0".to_string(),
        );
        state.proc_sys.insert(
            "net.ipv4.conf.eth0.log_martians".to_string(),
            "0".to_string(),
        );
    }
    backend
        .capture_snapshot(&profile3, &paths3, &snap_dir3)
        .await
        .unwrap();
    host3.inner.lock().unwrap().interface_write_faults.insert(
        ("eth0".to_string(), "log_martians".to_string()),
        std::io::ErrorKind::NotFound,
    );
    let error = backend
        .apply_runtime_with_snapshot(&profile3, &paths3, &snap_dir3, 30)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("injected write fault"));
    assert_eq!(
        interface_value(&host3, "eth0", "log_martians").as_deref(),
        Some("0")
    );
}

#[tokio::test]
async fn rollback_attempts_remaining_interfaces_and_returns_combined_errors() {
    let (_tmp, _cfg, host, paths, profile, snap_dir) = direct_setup(
        r#"
[meta]
name = "rollback-errors"
[kernel.sysctl]
"net.ipv4.conf.all.log_martians" = 1
"#,
    );
    {
        let mut state = host.inner.lock().unwrap();
        state.network_interfaces = vec!["eth0".to_string(), "eth1".to_string(), "eth2".to_string()];
        state.proc_sys.insert(
            "net.ipv4.conf.all.log_martians".to_string(),
            "0".to_string(),
        );
        for interface in ["eth0", "eth1", "eth2"] {
            state.proc_sys.insert(
                format!("net.ipv4.conf.{interface}.log_martians"),
                "0".to_string(),
            );
        }
    }
    let backend = SysctlBackend;
    backend
        .capture_snapshot(&profile, &paths, &snap_dir)
        .await
        .unwrap();
    backend
        .apply_runtime_with_snapshot(&profile, &paths, &snap_dir, 30)
        .await
        .unwrap();
    {
        let mut state = host.inner.lock().unwrap();
        state.interface_write_faults.insert(
            ("eth0".to_string(), "log_martians".to_string()),
            std::io::ErrorKind::PermissionDenied,
        );
        state.interface_read_faults.insert(
            ("eth1".to_string(), "log_martians".to_string()),
            std::io::ErrorKind::PermissionDenied,
        );
    }

    let error = backend.rollback(&paths, &snap_dir).await.unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("eth0") && message.contains("restore failed"));
    assert!(message.contains("eth1") && message.contains("read failed"));
    assert_eq!(
        interface_value(&host, "eth0", "log_martians").as_deref(),
        Some("1")
    );
    assert_eq!(
        interface_value(&host, "eth1", "log_martians").as_deref(),
        Some("1")
    );
    assert_eq!(
        interface_value(&host, "eth2", "log_martians").as_deref(),
        Some("0")
    );
    assert!(host
        .inner
        .lock()
        .unwrap()
        .interface_write_attempts
        .iter()
        .any(|(interface, _, value)| interface == "eth2" && value == "0"));
}

#[tokio::test]
async fn explicit_vlan_rule_has_one_owner_and_beats_all_expansion() {
    let (_tmp, _cfg, host, paths, profile, snap_dir) = direct_setup(
        r#"
[meta]
name = "explicit-vlan"
[kernel.sysctl]
"net.ipv4.conf.all.log_martians" = 1
"net.ipv4.conf.eth0.100.log_martians" = 0
"#,
    );
    {
        let mut state = host.inner.lock().unwrap();
        state.network_interfaces = vec!["eth0".to_string(), "eth0.100".to_string()];
        state.proc_sys.insert(
            "net.ipv4.conf.all.log_martians".to_string(),
            "0".to_string(),
        );
        state.proc_sys.insert(
            "net.ipv4.conf.eth0.log_martians".to_string(),
            "0".to_string(),
        );
        state.proc_sys.insert(
            "net.ipv4.conf.eth0.100.log_martians".to_string(),
            "1".to_string(),
        );
    }

    let backend = SysctlBackend;
    backend
        .capture_snapshot(&profile, &paths, &snap_dir)
        .await
        .unwrap();
    let snapshot: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(snap_dir.join("sysctl-interfaces-live.json")).unwrap(),
    )
    .unwrap();
    let targets = snapshot["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(
        targets
            .iter()
            .filter(|target| target["key"] == "net.ipv4.conf.eth0.100.log_martians")
            .count(),
        1
    );
    assert!(targets.iter().any(|target| {
        target["key"] == "net.ipv4.conf.eth0.100.log_martians" && target["origin"] == "explicit"
    }));

    backend
        .apply_runtime_with_snapshot(&profile, &paths, &snap_dir, 30)
        .await
        .unwrap();
    assert_eq!(
        interface_value(&host, "eth0.100", "log_martians").as_deref(),
        Some("0")
    );
    let state = host.inner.lock().unwrap();
    assert_eq!(
        state
            .interface_write_attempts
            .iter()
            .filter(|(interface, parameter, _)| {
                interface == "eth0.100" && parameter == "log_martians"
            })
            .count(),
        1
    );
    assert!(!state
        .proc_sys_write_attempts
        .iter()
        .any(|(key, _)| { key == "net.ipv4.conf.eth0.100.log_martians" }));
    assert!(state
        .proc_sys_write_attempts
        .iter()
        .any(|(key, value)| { key == "net.ipv4.conf.all.log_martians" && value == "1" }));
}

#[tokio::test]
async fn ambiguous_missing_or_legacy_snapshots_fail_before_mutation() {
    let (_tmp, cfg, host, paths, profile, snap_dir) = direct_setup(
        r#"
[meta]
name = "ambiguous-snapshot"
[kernel.sysctl]
"net.ipv4.conf.eth0.log_martians" = 1
"#,
    );
    host.inner.lock().unwrap().network_interfaces = vec!["eth0".to_string()];
    put_interface_value(&host, "eth0", "log_martians", "0");
    let pending = cfg
        .run_root
        .join("sysctl.d/85-secure-profiled-pending.conf");
    fs::create_dir_all(pending.parent().unwrap()).unwrap();
    fs::write(&pending, "sentinel\n").unwrap();

    let backend = SysctlBackend;
    let error = backend
        .apply_runtime_with_snapshot(&profile, &paths, &snap_dir, 30)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("missing"));
    assert_eq!(fs::read_to_string(&pending).unwrap(), "sentinel\n");
    assert_eq!(
        interface_value(&host, "eth0", "log_martians").as_deref(),
        Some("0")
    );

    fs::write(snap_dir.join("sysctl-interfaces-live.json"), "[]\n").unwrap();
    let error = backend
        .apply_runtime_with_snapshot(&profile, &paths, &snap_dir, 30)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("Legacy"));
    assert_eq!(fs::read_to_string(&pending).unwrap(), "sentinel\n");

    fs::remove_file(snap_dir.join("sysctl-interfaces-live.json")).unwrap();
    let error = backend.rollback(&paths, &snap_dir).await.unwrap_err();
    assert!(format!("{error:#}").contains("missing"));
    assert_eq!(fs::read_to_string(&pending).unwrap(), "sentinel\n");
}

#[tokio::test]
async fn a_provably_generic_only_profile_can_use_a_missing_legacy_snapshot() {
    let (_tmp, _cfg, host, paths, profile, snap_dir) = direct_setup(
        r#"
[meta]
name = "generic-only"
[kernel.sysctl]
"kernel.kptr_restrict" = 1
"#,
    );
    host.inner
        .lock()
        .unwrap()
        .proc_sys
        .insert("kernel.kptr_restrict".to_string(), "0".to_string());
    fs::write(
        snap_dir.join("sysctl-live.json"),
        r#"{"kernel.kptr_restrict":"0"}"#,
    )
    .unwrap();

    let backend = SysctlBackend;
    backend
        .apply_runtime_with_snapshot(&profile, &paths, &snap_dir, 30)
        .await
        .unwrap();
    assert_eq!(
        host.inner
            .lock()
            .unwrap()
            .proc_sys
            .get("kernel.kptr_restrict")
            .map(String::as_str),
        Some("1")
    );
    backend.rollback(&paths, &snap_dir).await.unwrap();
    assert_eq!(
        host.inner
            .lock()
            .unwrap()
            .proc_sys
            .get("kernel.kptr_restrict")
            .map(String::as_str),
        Some("0")
    );
}

#[tokio::test]
async fn truncated_versioned_rollback_snapshot_fails_before_mutation() {
    let (_tmp, cfg, host, paths, profile, snap_dir) = direct_setup(
        r#"
[meta]
name = "truncated-rollback"
[kernel.sysctl]
"net.ipv4.conf.eth0.log_martians" = 1
"#,
    );
    host.inner.lock().unwrap().network_interfaces = vec!["eth0".to_string()];
    put_interface_value(&host, "eth0", "log_martians", "0");
    let backend = SysctlBackend;
    backend
        .capture_snapshot(&profile, &paths, &snap_dir)
        .await
        .unwrap();
    backend
        .apply_runtime_with_snapshot(&profile, &paths, &snap_dir, 30)
        .await
        .unwrap();
    assert_eq!(
        interface_value(&host, "eth0", "log_martians").as_deref(),
        Some("1")
    );
    let pending = cfg
        .run_root
        .join("sysctl.d/85-secure-profiled-pending.conf");
    let pending_before = fs::read_to_string(&pending).unwrap();

    fs::write(
        snap_dir.join("sysctl-interfaces-live.json"),
        r#"{"version":1,"targets":[]}"#,
    )
    .unwrap();
    let error = backend.rollback(&paths, &snap_dir).await.unwrap_err();
    assert!(format!("{error:#}").contains("missing from snapshot"));
    assert_eq!(fs::read_to_string(&pending).unwrap(), pending_before);
    assert_eq!(
        interface_value(&host, "eth0", "log_martians").as_deref(),
        Some("1")
    );
}

#[tokio::test]
async fn apply_uses_the_frozen_profile_for_missing_snapshot_classification() {
    let (_tmp, cfg, host, paths, _frozen, snap_dir) = direct_setup(
        r#"
[meta]
name = "frozen-explicit"
[kernel.sysctl]
"net.ipv4.conf.eth0.log_martians" = 1
"#,
    );
    let caller: Profile = toml::from_str(
        r#"
[meta]
name = "caller-generic"
[kernel.sysctl]
"kernel.kptr_restrict" = 1
"#,
    )
    .unwrap();
    host.inner
        .lock()
        .unwrap()
        .proc_sys
        .insert("kernel.kptr_restrict".to_string(), "0".to_string());
    let pending = cfg
        .run_root
        .join("sysctl.d/85-secure-profiled-pending.conf");
    fs::create_dir_all(pending.parent().unwrap()).unwrap();
    fs::write(&pending, "sentinel\n").unwrap();

    let error = SysctlBackend
        .apply_runtime_with_snapshot(&caller, &paths, &snap_dir, 30)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("missing"));
    assert_eq!(fs::read_to_string(&pending).unwrap(), "sentinel\n");
    assert_eq!(
        host.inner
            .lock()
            .unwrap()
            .proc_sys
            .get("kernel.kptr_restrict")
            .map(String::as_str),
        Some("0")
    );
}

#[tokio::test]
async fn a_versioned_target_must_contain_an_explicit_baseline_field() {
    let (_tmp, cfg, host, paths, profile, snap_dir) = direct_setup(
        r#"
[meta]
name = "required-baseline"
[kernel.sysctl]
"net.ipv4.conf.eth0.log_martians" = 1
"#,
    );
    host.inner.lock().unwrap().network_interfaces = vec!["eth0".to_string()];
    put_interface_value(&host, "eth0", "log_martians", "0");
    let backend = SysctlBackend;
    backend
        .capture_snapshot(&profile, &paths, &snap_dir)
        .await
        .unwrap();
    let snapshot_path = snap_dir.join("sysctl-interfaces-live.json");
    let mut snapshot: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&snapshot_path).unwrap()).unwrap();
    let removed_baseline = snapshot["targets"][0]
        .as_object_mut()
        .unwrap()
        .remove("baseline");
    assert!(removed_baseline.is_some());
    fs::write(&snapshot_path, serde_json::to_string(&snapshot).unwrap()).unwrap();
    let pending = cfg
        .run_root
        .join("sysctl.d/85-secure-profiled-pending.conf");
    fs::create_dir_all(pending.parent().unwrap()).unwrap();
    fs::write(&pending, "sentinel\n").unwrap();

    let error = backend
        .apply_runtime_with_snapshot(&profile, &paths, &snap_dir, 30)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("baseline"));
    assert_eq!(fs::read_to_string(&pending).unwrap(), "sentinel\n");
}
