mod fake_host_common;

use fake_host_common::{setup_host_env, FakeHost};
use secure_profiled::backends::firewalld::FirewalldBackend;
use secure_profiled::backends::{AuditStatus, SubsystemBackend, SystemPaths};
use secure_profiled::{build_loader, build_tx_manager_with_ops};
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;

fn reload_firewalld(host: &FakeHost) {
    let mut state = host.inner.lock().unwrap();
    state.fw_default_zone = state.fw_permanent_default_zone.clone();
    state.fw_runtime_zones = state.fw_permanent_zones.clone();
    state.fw_runtime_ports = state.fw_permanent_ports.clone();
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
    assert_eq!(host.inner.lock().unwrap().fw_permanent_default_zone, "home");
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
    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "home");
        assert_eq!(st.fw_permanent_default_zone, "home");
        assert!(st.fw_runtime_zones["drop"].contains("ssh"));
        assert!(!st.fw_events.iter().any(|e| e == "set_default_zone:drop"));
        assert!(st.fw_permanent_zones["home"].contains("steam-streaming"));
    }
    mgr.confirm(Some(&tx2.transaction_id)).await.unwrap();

    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "drop");
        assert_eq!(st.fw_permanent_default_zone, "drop");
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
        let permanent_add_idx = st
            .fw_events
            .iter()
            .position(|e| e == "add_perm:drop:ssh")
            .expect("ssh persisted in drop");
        let stale_remove_idx = st
            .fw_events
            .iter()
            .position(|e| e == "remove_perm:home:steam-streaming")
            .expect("stale permanent service removed");
        assert!(permanent_add_idx < switch_idx);
        assert!(switch_idx < stale_remove_idx);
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
    assert_eq!(host.inner.lock().unwrap().fw_permanent_default_zone, "drop");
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
        for service in ["ssh", "cockpit"] {
            st.fw_runtime_zones
                .get_mut("FedoraWorkstation")
                .unwrap()
                .insert(service.to_string());
            st.fw_permanent_zones
                .get_mut("FedoraWorkstation")
                .unwrap()
                .insert(service.to_string());
        }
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
        assert_eq!(st.fw_default_zone, "FedoraWorkstation");
        assert_eq!(st.fw_permanent_default_zone, "FedoraWorkstation");
        assert!(st.fw_runtime_zones["drop"].contains("ssh"));
        assert!(st.fw_runtime_zones["drop"].contains("cockpit"));
        assert!(!st.fw_permanent_zones["drop"].contains("ssh"));
        assert!(!st.fw_permanent_zones["drop"].contains("cockpit"));
        assert!(!st.fw_events.iter().any(|e| e == "set_default_zone:drop"));
        for service in ["ssh", "cockpit"] {
            assert!(st.fw_runtime_zones["FedoraWorkstation"].contains(service));
            assert!(st.fw_permanent_zones["FedoraWorkstation"].contains(service));
        }
    }
    reload_firewalld(&host);
    mgr.rollback(Some(&tx_rb.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "FedoraWorkstation");
        assert_eq!(st.fw_permanent_default_zone, "FedoraWorkstation");
        assert!(!st.fw_runtime_zones["drop"].contains("ssh"));
        assert!(!st.fw_runtime_zones["drop"].contains("cockpit"));
        assert!(!st
            .fw_events
            .iter()
            .any(|e| e == "set_default_zone:FedoraWorkstation"));
    }

    // 2. Apply and confirm -> both `ssh` and `cockpit` must be persisted permanently in `drop`
    let tx_ok = mgr
        .begin_apply(&prof, &toml_str, sha, Some(30))
        .await
        .unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "FedoraWorkstation");
        assert_eq!(st.fw_permanent_default_zone, "FedoraWorkstation");
        assert!(st.fw_runtime_zones["drop"].contains("ssh"));
        assert!(st.fw_runtime_zones["drop"].contains("cockpit"));
    }
    reload_firewalld(&host);
    {
        let st = host.inner.lock().unwrap();
        assert!(!st.fw_runtime_zones["drop"].contains("ssh"));
        assert!(!st.fw_runtime_zones["drop"].contains("cockpit"));
    }
    mgr.confirm(Some(&tx_ok.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "drop");
        assert_eq!(st.fw_permanent_default_zone, "drop");
        assert!(st.fw_runtime_zones["drop"].contains("ssh"));
        assert!(st.fw_runtime_zones["drop"].contains("cockpit"));
        assert!(st.fw_permanent_zones["drop"].contains("ssh"));
        assert!(st.fw_permanent_zones["drop"].contains("cockpit"));
        let switch_idx = st
            .fw_events
            .iter()
            .position(|e| e == "set_default_zone:drop")
            .unwrap();
        for service in ["ssh", "cockpit"] {
            let runtime_add_idx = st
                .fw_events
                .iter()
                .rposition(|e| e.starts_with(&format!("add_runtime:drop:{service}:")))
                .unwrap();
            let permanent_add_idx = st
                .fw_events
                .iter()
                .position(|e| e == &format!("add_perm:drop:{service}"))
                .unwrap();
            assert!(runtime_add_idx < switch_idx);
            assert!(permanent_add_idx < switch_idx);
            assert!(st.fw_runtime_zones["FedoraWorkstation"].contains(service));
            assert!(st.fw_permanent_zones["FedoraWorkstation"].contains(service));
        }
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

#[tokio::test]
async fn failed_post_switch_health_check_rolls_back_runtime_and_permanent_zone() {
    let (_tmp, cfg, host) = setup_host_env();
    host.inner.lock().unwrap().has_remote_ssh_session = true;
    fs::write(
        cfg.etc_profiles_dir.join("health-zone.toml"),
        r#"
[meta]
name = "health-zone"
inherits = "server-hardened"

[checks]
verify_default_route = true
"#,
    )
    .unwrap();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (profile, toml, sha) = build_loader(&cfg).load_resolved("health-zone").unwrap();
    let tx = mgr
        .begin_apply(&profile, &toml, sha, Some(60))
        .await
        .unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "FedoraWorkstation");
        assert_eq!(st.fw_permanent_default_zone, "FedoraWorkstation");
    }

    host.inner.lock().unwrap().has_default_route = false;
    let err = mgr.confirm(Some(&tx.transaction_id)).await.unwrap_err();
    assert!(format!("{err:#}").contains("no default route"));
    let state = mgr.load_state().unwrap();
    assert!(state.pending_transaction.is_none());
    assert!(!state.recovery_required);
    let st = host.inner.lock().unwrap();
    assert_eq!(st.fw_default_zone, "FedoraWorkstation");
    assert_eq!(st.fw_permanent_default_zone, "FedoraWorkstation");
    assert!(!st.fw_runtime_zones["drop"].contains("ssh"));
    assert!(!st.fw_permanent_zones["drop"].contains("ssh"));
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
// fail-closed firewalld rollback, posture live-firewall check, and last_transaction
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn failed_firewalld_permanent_rollback_enters_recovery_required() {
    use secure_profiled::transaction::TransactionOutcome;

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

    let sysctl_target = cfg
        .etc_root
        .join("sysctl.d/80-secure-profiled-managed.conf");
    fs::remove_file(&sysctl_target).unwrap();
    fs::create_dir(&sysctl_target).unwrap();
    {
        let mut st = host.inner.lock().unwrap();
        st.fail_fw_remove_permanent = Some("steam-streaming".to_string());
    }

    let confirm_res = mgr.confirm(Some(&tx2.transaction_id)).await;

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
async fn firewalld_rollback_after_zone_switch_restores_default_zone_before_removing_services() {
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
    {
        let mut st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "FedoraWorkstation");
        assert_eq!(st.fw_permanent_default_zone, "FedoraWorkstation");
        st.fw_default_zone = "drop".to_string();
        st.fw_permanent_default_zone = "drop".to_string();
    }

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
    let st = host.inner.lock().unwrap();
    assert_eq!(st.fw_default_zone, "FedoraWorkstation");
    assert_eq!(st.fw_permanent_default_zone, "FedoraWorkstation");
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
        assert_eq!(st.fw_default_zone, "FedoraWorkstation");
        assert_eq!(st.fw_permanent_default_zone, "FedoraWorkstation");
        st.fw_default_zone = "drop".to_string();
        st.fw_permanent_default_zone = "drop".to_string();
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
    assert_eq!(st.fw_permanent_default_zone, "drop");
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

/// Queues typed D-Bus faults for `firewalld_default_zone` (returned in call order, then
/// the call succeeds) and resets the call counter (TX-14 rollback retry tests).
fn inject_default_zone_error_script(host: &FakeHost, script: &[zbus::Error]) {
    let mut st = host.inner.lock().unwrap();
    st.fw_default_zone_error_script = script.iter().cloned().collect();
    st.fw_default_zone_persistent_error = None;
    st.fw_default_zone_calls = 0;
}

/// Makes every `firewalld_default_zone` call fail with a clone of `error` (models a
/// firewalld that never becomes ready) and resets the call counter.
fn inject_default_zone_persistent_error(host: &FakeHost, error: zbus::Error) {
    let mut st = host.inner.lock().unwrap();
    st.fw_default_zone_error_script.clear();
    st.fw_default_zone_persistent_error = Some(error);
    st.fw_default_zone_calls = 0;
}

/// Applies `desktop-gaming` on a fresh fake host, injects the given `firewalld_default_zone`
/// faults, runs a rollback and returns (rollback result, `firewalld_default_zone` call
/// count, recovery-required flag) so tests can assert the observable retry contract.
async fn rollback_with_default_zone_faults(
    script: &[zbus::Error],
    persistent: Option<zbus::Error>,
) -> (anyhow::Result<String>, usize, bool) {
    use secure_profiled::audit_log::AuditActor;

    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);
    let (profile, toml, sha) = loader.load_resolved("desktop-gaming").unwrap();
    let tx = mgr
        .begin_apply(&profile, &toml, sha, Some(30))
        .await
        .unwrap();
    match persistent {
        Some(error) => inject_default_zone_persistent_error(&host, error),
        None => inject_default_zone_error_script(&host, script),
    }
    let result = mgr
        .rollback_with_actor(
            Some(&tx.transaction_id),
            &AuditActor::system("daemon-startup"),
        )
        .await;
    let calls = host.inner.lock().unwrap().fw_default_zone_calls;
    let recovery_required = mgr.load_state().unwrap().recovery_required;
    (result, calls, recovery_required)
}

#[tokio::test(start_paused = true)]
async fn rollback_retries_firewalld_service_unknown_until_dbus_is_ready() {
    use secure_profiled::audit_log::AuditActor;
    use secure_profiled::transaction::TransactionOutcome;

    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);
    let (profile, toml, sha) = loader.load_resolved("desktop-gaming").unwrap();
    let tx = mgr
        .begin_apply(&profile, &toml, sha, Some(30))
        .await
        .unwrap();
    inject_default_zone_error_script(
        &host,
        &[
            zbus::Error::from(zbus::fdo::Error::ServiceUnknown(
                "The name is not activatable".to_string(),
            )),
            zbus::Error::from(zbus::fdo::Error::ServiceUnknown(
                "The name is not activatable".to_string(),
            )),
        ],
    );

    mgr.rollback_with_actor(
        Some(&tx.transaction_id),
        &AuditActor::system("daemon-startup"),
    )
    .await
    .unwrap();

    assert_eq!(host.inner.lock().unwrap().fw_default_zone_calls, 4);
    let state = mgr.load_state().unwrap();
    assert!(!state.recovery_required);
    assert!(state.pending_transaction.is_none());
    let last = state.last_transaction.unwrap();
    assert_eq!(last.outcome, TransactionOutcome::RolledBack);
    assert!(last.reason.unwrap().contains("daemon-startup"));
    let history = mgr.read_audit_history(None).unwrap();
    let rollbacks: Vec<_> = history
        .iter()
        .filter(|entry| {
            entry.transaction_id.as_deref() == Some(tx.transaction_id.as_str())
                && entry.action == "rollback"
        })
        .collect();
    assert_eq!(rollbacks.len(), 1);
    assert_eq!(rollbacks[0].outcome, "success");
}

#[tokio::test(start_paused = true)]
async fn rollback_service_unknown_retry_is_bounded_and_fail_closed() {
    use secure_profiled::audit_log::AuditActor;
    use secure_profiled::transaction::{TransactionOutcome, TransactionPhase};

    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);
    let (profile, toml, sha) = loader.load_resolved("desktop-gaming").unwrap();
    let tx = mgr
        .begin_apply(&profile, &toml, sha, Some(30))
        .await
        .unwrap();
    inject_default_zone_persistent_error(
        &host,
        zbus::Error::from(zbus::fdo::Error::ServiceUnknown(
            "The name is not activatable".to_string(),
        )),
    );

    let error = mgr
        .rollback_with_actor(
            Some(&tx.transaction_id),
            &AuditActor::system("daemon-startup"),
        )
        .await
        .unwrap_err();

    assert!(error.to_string().contains("ServiceUnknown"));
    assert_eq!(host.inner.lock().unwrap().fw_default_zone_calls, 300);
    let state = mgr.load_state().unwrap();
    assert!(state.recovery_required);
    assert_eq!(
        state.pending_transaction.unwrap().phase,
        TransactionPhase::RecoveryRequired
    );
    assert_eq!(
        state.last_transaction.unwrap().outcome,
        TransactionOutcome::RollbackFailed
    );
    let history = mgr.read_audit_history(None).unwrap();
    let rollbacks: Vec<_> = history
        .iter()
        .filter(|entry| {
            entry.transaction_id.as_deref() == Some(tx.transaction_id.as_str())
                && entry.action == "rollback"
        })
        .collect();
    assert_eq!(rollbacks.len(), 1);
    assert_eq!(rollbacks[0].outcome, "failed");
}

#[tokio::test(start_paused = true)]
async fn rollback_does_not_retry_other_firewalld_errors() {
    use secure_profiled::audit_log::AuditActor;

    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);
    let (profile, toml, sha) = loader.load_resolved("desktop-gaming").unwrap();
    let tx = mgr
        .begin_apply(&profile, &toml, sha, Some(30))
        .await
        .unwrap();
    inject_default_zone_error_script(
        &host,
        &[zbus::Error::from(zbus::fdo::Error::AuthFailed(
            "denied".to_string(),
        ))],
    );

    let error = mgr
        .rollback_with_actor(
            Some(&tx.transaction_id),
            &AuditActor::system("daemon-startup"),
        )
        .await
        .unwrap_err();

    assert!(error.to_string().contains("AuthFailed"));
    assert_eq!(host.inner.lock().unwrap().fw_default_zone_calls, 1);
    assert!(mgr.load_state().unwrap().recovery_required);
}

/// TX-14 allowlist: every approved transient D-Bus error is retried and the rollback then
/// succeeds once firewalld answers. Two failures are scripted per variant, so the retry
/// loop calls `firewalld_default_zone` 3 times (2 failures + 1 success) and the
/// post-rollback verification calls it once more.
#[tokio::test(start_paused = true)]
async fn rollback_retries_each_allowlisted_transient_dbus_error_then_succeeds() {
    let allowlisted = [
        (
            "ServiceUnknown",
            zbus::Error::from(zbus::fdo::Error::ServiceUnknown(
                "The name is not activatable".to_string(),
            )),
        ),
        (
            "NameHasNoOwner",
            zbus::Error::from(zbus::fdo::Error::NameHasNoOwner(
                "The name has no owner".to_string(),
            )),
        ),
        (
            "NoReply",
            zbus::Error::from(zbus::fdo::Error::NoReply(
                "Message recipient disconnected from message bus without replying".to_string(),
            )),
        ),
        (
            "Disconnected",
            zbus::Error::from(zbus::fdo::Error::Disconnected(
                "Connection is closed".to_string(),
            )),
        ),
    ];
    for (name, error) in allowlisted {
        let script = [error.clone(), error];
        let (result, calls, recovery_required) =
            rollback_with_default_zone_faults(&script, None).await;
        assert_eq!(
            calls, 4,
            "{name}: expected 2 failed attempts + 1 success + 1 post-rollback verification"
        );
        assert!(
            !recovery_required,
            "{name}: successful rollback must not require recovery"
        );
        if let Err(error) = &result {
            panic!("{name} must be retried and then succeed, got: {error:?}");
        }
    }
}

/// TX-14 bound: a newly allowlisted transient error that never clears still stops after
/// `FIREWALLD_DBUS_READY_ATTEMPTS` (300) calls and the rollback fails closed.
#[tokio::test(start_paused = true)]
async fn rollback_no_reply_retry_is_bounded_and_fail_closed() {
    let persistent = zbus::Error::from(zbus::fdo::Error::NoReply(
        "Message recipient disconnected from message bus without replying".to_string(),
    ));
    let (result, calls, recovery_required) =
        rollback_with_default_zone_faults(&[], Some(persistent)).await;
    let error = result.expect_err("bounded NoReply retry must fail closed");
    assert!(
        error.to_string().contains("NoReply"),
        "unexpected error: {error}"
    );
    assert_eq!(
        calls, 300,
        "retry must stay bounded at FIREWALLD_DBUS_READY_ATTEMPTS"
    );
    assert!(recovery_required);
}

/// TX-14 fail-closed: permanent and otherwise unapproved errors (including transient-looking
/// ones that are NOT on the allowlist, and non-D-Bus I/O failures) are never retried.
#[tokio::test(start_paused = true)]
async fn rollback_does_not_retry_permanent_or_unapproved_errors() {
    let cases: [(&str, zbus::Error, &str); 7] = [
        (
            "AccessDenied",
            zbus::Error::from(zbus::fdo::Error::AccessDenied("Access denied".to_string())),
            "org.freedesktop.DBus.Error.AccessDenied",
        ),
        (
            "InvalidArgs",
            zbus::Error::from(zbus::fdo::Error::InvalidArgs(
                "Invalid arguments".to_string(),
            )),
            "org.freedesktop.DBus.Error.InvalidArgs",
        ),
        (
            "AuthFailed",
            zbus::Error::from(zbus::fdo::Error::AuthFailed(
                "Authentication failed".to_string(),
            )),
            "org.freedesktop.DBus.Error.AuthFailed",
        ),
        (
            "Failed",
            zbus::Error::from(zbus::fdo::Error::Failed("Generic failure".to_string())),
            "org.freedesktop.DBus.Error.Failed",
        ),
        (
            "NoServer",
            zbus::Error::from(zbus::fdo::Error::NoServer(
                "No server is running".to_string(),
            )),
            "org.freedesktop.DBus.Error.NoServer",
        ),
        (
            "TimedOut",
            zbus::Error::from(zbus::fdo::Error::TimedOut(
                "Connection timed out".to_string(),
            )),
            "org.freedesktop.DBus.Error.TimedOut",
        ),
        (
            "InputOutput",
            zbus::Error::InputOutput(Arc::new(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "ECONNREFUSED",
            ))),
            "ECONNREFUSED",
        ),
    ];
    for (name, error, expected_message) in cases {
        let (result, calls, recovery_required) =
            rollback_with_default_zone_faults(&[error], None).await;
        assert_eq!(
            calls, 1,
            "{name} must fail closed on the first call without any retry"
        );
        assert!(
            recovery_required,
            "{name}: failed rollback must require recovery"
        );
        let error = result.expect_err("unapproved error must fail the rollback");
        assert!(
            error.to_string().contains(expected_message),
            "{name}: unexpected error: {error}"
        );
    }
}

/// TX-14: `Spawn.*` activation failures stay in separate triage and are never retried here.
/// The expected strings are the canonical dotted D-Bus error names
/// (`org.freedesktop.DBus.Error.Spawn.*`) that zbus renders for these variants.
#[tokio::test(start_paused = true)]
async fn rollback_does_not_retry_spawn_dbus_errors() {
    let cases = [
        (
            "SpawnFailed",
            zbus::Error::from(zbus::fdo::Error::SpawnFailed(
                "Could not spawn firewalld".to_string(),
            )),
            "org.freedesktop.DBus.Error.Spawn.Failed",
        ),
        (
            "SpawnChildExited",
            zbus::Error::from(zbus::fdo::Error::SpawnChildExited(
                "Spawned process exited".to_string(),
            )),
            "org.freedesktop.DBus.Error.Spawn.ChildExited",
        ),
        (
            "SpawnExecFailed",
            zbus::Error::from(zbus::fdo::Error::SpawnExecFailed("Exec failed".to_string())),
            "org.freedesktop.DBus.Error.Spawn.ExecFailed",
        ),
    ];
    for (name, error, expected_name) in cases {
        let (result, calls, recovery_required) =
            rollback_with_default_zone_faults(&[error], None).await;
        assert_eq!(
            calls, 1,
            "{name} (Spawn.*) must fail closed on the first call without any retry"
        );
        assert!(
            recovery_required,
            "{name}: failed rollback must require recovery"
        );
        let error = result.expect_err("Spawn.* error must fail the rollback");
        assert!(
            error.to_string().contains(expected_name),
            "{name}: unexpected error: {error}"
        );
    }
}

/// TX-14 mixed sequence: several different allowlisted transient errors in a row are all
/// retried and the rollback still succeeds (4 failures + 1 success + 1 verification).
#[tokio::test(start_paused = true)]
async fn rollback_retries_mixed_transient_sequence_then_succeeds() {
    let script = [
        zbus::Error::from(zbus::fdo::Error::ServiceUnknown(
            "The name is not activatable".to_string(),
        )),
        zbus::Error::from(zbus::fdo::Error::NameHasNoOwner(
            "The name has no owner".to_string(),
        )),
        zbus::Error::from(zbus::fdo::Error::NoReply(
            "Message recipient disconnected from message bus without replying".to_string(),
        )),
        zbus::Error::from(zbus::fdo::Error::Disconnected(
            "Connection is closed".to_string(),
        )),
    ];
    let (result, calls, recovery_required) = rollback_with_default_zone_faults(&script, None).await;
    assert_eq!(
        calls, 6,
        "expected 4 failed attempts + 1 success + 1 post-rollback verification"
    );
    assert!(!recovery_required);
    if let Err(error) = &result {
        panic!("mixed transient sequence must be retried and then succeed, got: {error:?}");
    }
}

/// TX-14 mixed sequence: a transient error followed by a permanent one retries the first,
/// then fails closed on the permanent error immediately — the rest of the script (another
/// retryable error) is never consumed.
#[tokio::test(start_paused = true)]
async fn rollback_mixed_transient_then_permanent_fails_closed_without_further_retry() {
    let script = [
        zbus::Error::from(zbus::fdo::Error::NoReply(
            "Message recipient disconnected from message bus without replying".to_string(),
        )),
        zbus::Error::from(zbus::fdo::Error::AccessDenied("Access denied".to_string())),
        zbus::Error::from(zbus::fdo::Error::ServiceUnknown(
            "The name is not activatable".to_string(),
        )),
    ];
    let (result, calls, recovery_required) = rollback_with_default_zone_faults(&script, None).await;
    assert_eq!(
        calls, 2,
        "NoReply is retried once, then AccessDenied must fail closed immediately"
    );
    assert!(recovery_required);
    let error = result.expect_err("mixed sequence must fail closed on the permanent error");
    assert!(
        error
            .to_string()
            .contains("org.freedesktop.DBus.Error.AccessDenied"),
        "unexpected error: {error}"
    );
}

/// TX-14 mixed sequence: a permanent error first stops the whole sequence immediately;
/// the following retryable error is never consumed.
#[tokio::test(start_paused = true)]
async fn rollback_permanent_error_first_stops_sequence_immediately() {
    let script = [
        zbus::Error::from(zbus::fdo::Error::AccessDenied("Access denied".to_string())),
        zbus::Error::from(zbus::fdo::Error::ServiceUnknown(
            "The name is not activatable".to_string(),
        )),
    ];
    let (result, calls, recovery_required) = rollback_with_default_zone_faults(&script, None).await;
    assert_eq!(
        calls, 1,
        "permanent error must fail closed on the first call without any retry"
    );
    assert!(recovery_required);
    let error = result.expect_err("permanent error must fail the rollback");
    assert!(
        error
            .to_string()
            .contains("org.freedesktop.DBus.Error.AccessDenied"),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn optional_firewalld_starting_after_snapshot_fails_closed_without_zone_switch() {
    let (_tmp, cfg, host) = setup_host_env();
    // Optional firewalld profile targeting restrictive zone `drop`
    let prof_toml = r#"
[meta]
name = "opt-fw-drop"
description = "Optional firewalld profile for TX-01 test"
inherits = "base"

[network.firewall]
required = false
default_zone = "drop"
open_services = []
preserve_ssh = true
preserve_cockpit = true
"#;
    fs::write(cfg.etc_profiles_dir.join("opt-fw-drop.toml"), prof_toml).unwrap();

    // firewalld is inactive during apply -> no firewalld.json snapshot is captured
    host.inner
        .lock()
        .unwrap()
        .active_units
        .remove("firewalld.service");

    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (prof, canon, sha) = build_loader(&cfg).load_resolved("opt-fw-drop").unwrap();
    let tx = mgr.begin_apply(&prof, &canon, sha, Some(30)).await.unwrap();
    assert!(!cfg
        .state_dir
        .join("snapshots")
        .join(&tx.transaction_id)
        .join("firewalld.json")
        .exists());

    // firewalld starts between apply and confirm -> confirm MUST fail closed without switching zone
    host.inner
        .lock()
        .unwrap()
        .active_units
        .insert("firewalld.service".to_string());
    let err = mgr
        .confirm(Some(&tx.transaction_id))
        .await
        .expect_err("confirm must fail closed when firewalld snapshot is missing");
    assert!(
        err.to_string().contains("without transaction snapshot"),
        "unexpected error: {}",
        err
    );
    let st = host.inner.lock().unwrap();
    assert_eq!(st.fw_default_zone, "FedoraWorkstation");
    assert_eq!(st.fw_permanent_default_zone, "FedoraWorkstation");
    assert!(!st.fw_events.iter().any(|e| e == "set_default_zone:drop"));
}

#[tokio::test]
async fn optional_firewalld_stopping_between_apply_and_confirm_fails_closed() {
    let (_tmp, cfg, host) = setup_host_env();
    let prof_toml = r#"
[meta]
name = "opt-fw-stop"
description = "Optional firewalld stop race test"
inherits = "base"

[network.firewall]
required = false
default_zone = "drop"
open_services = ["ssh"]
"#;
    fs::write(cfg.etc_profiles_dir.join("opt-fw-stop.toml"), prof_toml).unwrap();

    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (prof, canon, sha) = build_loader(&cfg).load_resolved("opt-fw-stop").unwrap();
    let tx = mgr.begin_apply(&prof, &canon, sha, Some(30)).await.unwrap();
    assert!(cfg
        .state_dir
        .join("snapshots")
        .join(&tx.transaction_id)
        .join("firewalld.json")
        .exists());

    host.inner
        .lock()
        .unwrap()
        .active_units
        .remove("firewalld.service");
    let err = mgr
        .confirm(Some(&tx.transaction_id))
        .await
        .expect_err("confirm must fail closed when firewalld stops after snapshot");
    assert!(
        err.to_string().contains("became inactive"),
        "unexpected error: {}",
        err
    );
}

#[tokio::test]
async fn confirm_recomputes_protected_services_and_resets_mismatched_zone_manifest() {
    let (_tmp, cfg, host) = setup_host_env();
    let prof_toml = r#"
[meta]
name = "confirm-recompute"
description = "Confirm recomputes effective services/ports and enforces managed_zone"
inherits = "base"

[network.firewall]
required = false
default_zone = "drop"
open_services = []
preserve_ssh = true
preserve_cockpit = true
"#;
    fs::write(
        cfg.etc_profiles_dir.join("confirm-recompute.toml"),
        prof_toml,
    )
    .unwrap();

    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (prof, canon, sha) = build_loader(&cfg)
        .load_resolved("confirm-recompute")
        .unwrap();
    let tx = mgr.begin_apply(&prof, &canon, sha, Some(30)).await.unwrap();

    // Between apply and confirm, sshd (on custom port 2222) and cockpit start, and manifest
    // contains a stale managed_zone ("home") from another zone.
    {
        let mut st = host.inner.lock().unwrap();
        st.active_units.insert("sshd.service".to_string());
        st.active_units.insert("cockpit.socket".to_string());
        st.has_remote_ssh_session = true;
        st.verified_ssh_ports.insert(2222);
        st.listening_ports.insert(9090);
        st.fw_events.clear();
    }
    fs::write(
        cfg.state_dir.join("firewalld-owned.json"),
        r#"{
  "managed_zone": "home",
  "owned_runtime_services": ["steam-streaming"],
  "owned_permanent_services": ["steam-streaming"],
  "managed_services": ["steam-streaming"]
}"#,
    )
    .unwrap();

    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    let st = host.inner.lock().unwrap();
    assert_eq!(st.fw_default_zone, "drop");
    assert!(st.fw_runtime_zones["drop"].contains("ssh"));
    assert!(st.fw_permanent_zones["drop"].contains("ssh"));
    assert!(st.fw_runtime_zones["drop"].contains("cockpit"));
    assert!(st.fw_permanent_zones["drop"].contains("cockpit"));
    assert!(st.fw_runtime_ports["drop"].contains("2222/tcp"));
    assert!(st.fw_permanent_ports["drop"].contains("2222/tcp"));

    let switch_idx = st
        .fw_events
        .iter()
        .position(|e| e == "set_default_zone:drop")
        .expect("set_default_zone:drop event");
    let port_rt_idx = st
        .fw_events
        .iter()
        .position(|e| e.starts_with("add_runtime_port:drop:2222/tcp:"))
        .expect("runtime 2222/tcp added");
    let port_perm_idx = st
        .fw_events
        .iter()
        .position(|e| e == "add_perm_port:drop:2222/tcp")
        .expect("permanent 2222/tcp added");
    assert!(port_rt_idx < switch_idx);
    assert!(port_perm_idx < switch_idx);

    let manifest_raw = fs::read_to_string(cfg.state_dir.join("firewalld-owned.json")).unwrap();
    let manifest_val: serde_json::Value = serde_json::from_str(&manifest_raw).unwrap();
    assert_eq!(manifest_val["managed_zone"], "drop");
    assert!(
        !manifest_raw.contains("steam-streaming"),
        "stale ownership from another zone must be reset: {}",
        manifest_raw
    );
}

#[tokio::test]
async fn nonstandard_verified_ssh_port_lifecycle_and_manifest_validation() {
    use secure_profiled::backends::firewalld::FirewalldBackend;

    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        st.active_units.insert("sshd.service".to_string());
        st.has_remote_ssh_session = true;
        st.verified_ssh_ports.insert(2222);
        st.fw_runtime_ports
            .get_mut("drop")
            .unwrap()
            .insert("8443/tcp".to_string());
        st.fw_permanent_ports
            .get_mut("drop")
            .unwrap()
            .insert("8443/tcp".to_string());
    }

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (server, s_toml, s_sha) = loader.load_resolved("server-hardened").unwrap();

    // 1. diff reports missing runtime & permanent 2222/tcp
    let diff = mgr.diff(&server).await.unwrap();
    assert!(diff
        .iter()
        .any(|d| d.subsystem == "firewalld" && d.key == "port:2222/tcp"));
    assert!(diff
        .iter()
        .any(|d| d.subsystem == "firewalld" && d.key == "permanent-port:2222/tcp"));

    // 2. apply opens runtime 2222/tcp without mutating permanent ports yet
    let tx1 = mgr
        .begin_apply(&server, &s_toml, s_sha.clone(), Some(60))
        .await
        .unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert!(st.fw_runtime_ports["drop"].contains("2222/tcp"));
        assert!(!st.fw_permanent_ports["drop"].contains("2222/tcp"));
    }

    // 3. rollback cleans owned 2222/tcp from drop while preserving preexisting 8443/tcp
    mgr.rollback(Some(&tx1.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert!(!st.fw_runtime_ports["drop"].contains("2222/tcp"));
        assert!(st.fw_runtime_ports["drop"].contains("8443/tcp"));
        assert!(st.fw_permanent_ports["drop"].contains("8443/tcp"));
    }

    // 4. apply + confirm persists 2222/tcp, passes audit, survives reload, and validates manifest
    let tx2 = mgr
        .begin_apply(&server, &s_toml, s_sha, Some(60))
        .await
        .unwrap();
    mgr.confirm(Some(&tx2.transaction_id)).await.unwrap();
    reload_firewalld(&host);
    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "drop");
        assert!(st.fw_runtime_ports["drop"].contains("2222/tcp"));
        assert!(st.fw_permanent_ports["drop"].contains("2222/tcp"));
    }
    let audit = mgr.audit(&server).await.unwrap();
    assert!(audit.iter().any(|a| a.subsystem == "firewalld"
        && a.key == "port:2222/tcp"
        && a.status == AuditStatus::Pass));
    assert!(audit.iter().any(|a| a.subsystem == "firewalld"
        && a.key == "permanent-port:2222/tcp"
        && a.status == AuditStatus::Pass));
    let manifest_raw = fs::read_to_string(cfg.state_dir.join("firewalld-owned.json")).unwrap();
    assert!(FirewalldBackend::validate_manifest_json(&manifest_raw)
        .unwrap()
        .is_empty());

    // 5. Switch to desktop-gaming after sshd stops listening on 2222 -> removes stale 2222/tcp from drop
    host.inner.lock().unwrap().verified_ssh_ports.clear();
    let (gaming, g_toml, g_sha) = loader.load_resolved("desktop-gaming").unwrap();
    let tx3 = mgr
        .begin_apply(&gaming, &g_toml, g_sha, Some(30))
        .await
        .unwrap();
    mgr.confirm(Some(&tx3.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "home");
        assert!(!st.fw_runtime_ports["drop"].contains("2222/tcp"));
        assert!(!st.fw_permanent_ports["drop"].contains("2222/tcp"));
        assert!(st.fw_permanent_ports["drop"].contains("8443/tcp"));
    }

    // 6. Same-zone rollback while remote SSH is active preserves runtime 2222/tcp (no lockout)
    {
        let mut st = host.inner.lock().unwrap();
        st.verified_ssh_ports.insert(2222);
        st.has_remote_ssh_session = true;
    }
    let (gaming_same, gs_toml, gs_sha) = loader.load_resolved("desktop-gaming").unwrap();
    let tx4 = mgr
        .begin_apply(&gaming_same, &gs_toml, gs_sha, Some(30))
        .await
        .unwrap();
    assert!(host.inner.lock().unwrap().fw_runtime_ports["home"].contains("2222/tcp"));
    mgr.rollback(Some(&tx4.transaction_id)).await.unwrap();
    assert!(
        host.inner.lock().unwrap().fw_runtime_ports["home"].contains("2222/tcp"),
        "same-zone rollback with active SSH session must preserve runtime non-22 SSH port"
    );

    // 7. Manifest schema rejects invalid port specs and non-empty ports with empty managed_zone
    for bad in [
        r#"{"managed_zone":"drop","owned_runtime_services":[],"owned_runtime_ports":["0/tcp"]}"#,
        r#"{"managed_zone":"drop","owned_runtime_services":[],"owned_runtime_ports":["02222/tcp"]}"#,
        r#"{"managed_zone":"drop","owned_runtime_services":[],"owned_runtime_ports":["2222/icmp"]}"#,
        r#"{"managed_zone":"","owned_runtime_services":[],"owned_runtime_ports":["2222/tcp"]}"#,
    ] {
        assert!(
            FirewalldBackend::validate_manifest_json(bad).is_err(),
            "expected invalid manifest to be rejected: {}",
            bad
        );
    }
}

#[tokio::test]
async fn optional_firewalld_fails_closed_when_unit_state_probe_errors() {
    let (_tmp, cfg, host) = setup_host_env();
    let prof_toml = r#"
[meta]
name = "fw-probe-err"
description = "Optional firewalld must fail closed on unit-state probe error"
inherits = "base"

[network.firewall]
required = false
default_zone = "drop"
"#;
    fs::write(cfg.etc_profiles_dir.join("fw-probe-err.toml"), prof_toml).unwrap();

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };
    let (prof, _, _) = build_loader(&cfg).load_resolved("fw-probe-err").unwrap();
    let snap_dir = cfg.state_dir.join("snapshots/fw-probe-err");
    fs::create_dir_all(&snap_dir).unwrap();

    // 1. Property-query failure during capture_snapshot must NOT silently treat firewalld as inactive
    host.inner.lock().unwrap().fail_unit_queries.insert(
        "firewalld.service".to_string(),
        "Timed out querying properties for 'firewalld.service'".to_string(),
    );
    let snap_err = FirewalldBackend
        .capture_snapshot(&prof, &paths, &snap_dir)
        .await
        .expect_err("optional firewalld capture_snapshot must fail closed on probe error");
    assert!(
        snap_err.to_string().contains("firewalld.service"),
        "unexpected error: {snap_err}"
    );
    assert!(!snap_dir.join("firewalld.json").exists());

    // 2. Property-query failure during persist_confirmed (even with no snapshot) must fail closed
    let confirm_err = FirewalldBackend
        .persist_confirmed(&prof, &paths, &snap_dir)
        .await
        .expect_err("optional firewalld persist_confirmed must fail closed on probe error");
    assert!(
        confirm_err.to_string().contains("firewalld.service"),
        "unexpected error: {confirm_err}"
    );
    assert_eq!(
        host.inner.lock().unwrap().fw_default_zone,
        "FedoraWorkstation"
    );
}
