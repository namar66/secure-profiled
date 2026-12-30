mod fake_host_common;

use fake_host_common::setup_host_env;
use secure_profiled::{build_loader, build_tx_manager_with_ops};
use std::sync::Arc;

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
    let entries = snapshot_values.as_array().unwrap();
    assert_eq!(entries.len(), 4);
    assert!(entries.iter().all(|entry| entry["interface"] != "lo"));
    assert!(entries.iter().any(|entry| entry["interface"] == "eth0.100"));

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
