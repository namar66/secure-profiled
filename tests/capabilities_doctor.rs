//! Tests startup capability probing (`SystemCapabilities`) and graceful vs. required
//! handling of missing/inactive network daemons (`firewalld`, `systemd-resolved`).

use secure_profiled::backends::firewalld::FirewalldBackend;
use secure_profiled::backends::resolved::ResolvedBackend;
use secure_profiled::backends::{SubsystemBackend, SystemPaths};
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::sys_ops::LiveSystemOps;
use secure_profiled::{build_loader, AppConfig};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;

fn setup_env(dry_run: bool) -> (TempDir, AppConfig) {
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
        dry_run_mode: dry_run,
        enable_watchdog: false,
    };
    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();
    fs::create_dir_all(&cfg.run_root).unwrap();
    fs::create_dir_all(&cfg.etc_root).unwrap();
    (tmp, cfg)
}

#[tokio::test]
async fn capabilities_probe_inspects_kernel_and_profiles() {
    let (_tmp, cfg) = setup_env(true);
    let caps = SystemCapabilities::probe(&cfg).await;

    assert!(!caps.kernel_release.is_empty());
    assert!(caps.dry_run_mode);
    assert_eq!(caps.firewalld.active_state, "dry-run");
    assert_eq!(caps.resolved.active_state, "dry-run");
    assert_eq!(caps.polkit.active_state, "dry-run");
    assert!(!caps.sysctl.supported_keys.is_empty() || !caps.sysctl.unsupported_keys.is_empty());
}

#[tokio::test]
async fn required_network_services_fail_fast_when_inactive() {
    let (_tmp, cfg) = setup_env(false);

    let bin = TempDir::new().unwrap();
    let fake_systemctl = bin.path().join("systemctl");
    fs::write(
        &fake_systemctl,
        "#!/bin/sh\nif [ \"$1\" = \"show\" ]; then\n  printf 'LoadState=loaded\\nActiveState=inactive\\n'\n  exit 0\nfi\nexit 3\n",
    )
    .unwrap();
    fs::set_permissions(&fake_systemctl, fs::Permissions::from_mode(0o755)).unwrap();

    let loader = build_loader(&cfg);
    let (server, _, _) = loader.load_resolved("server-hardened").unwrap();
    assert!(server.network.firewall.required);
    assert!(server.network.resolved.required);

    let mut paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_root.clone(),
        false,
    );
    paths.ops = Arc::new(LiveSystemOps::with_systemctl_binary(fake_systemctl.clone()));

    let fw = FirewalldBackend;
    assert!(
        fw.apply_runtime(&server, &paths, 30).await.is_err(),
        "server-hardened requires firewalld and must fail when it is inactive"
    );

    let res = ResolvedBackend;
    assert!(
        res.apply_runtime(&server, &paths, 30).await.is_err(),
        "server-hardened requires systemd-resolved and must fail when it is inactive"
    );

    let (gaming, _, _) = loader.load_resolved("desktop-gaming").unwrap();
    assert!(!gaming.network.firewall.required);
    assert!(!gaming.network.resolved.required);
    assert!(fw.apply_runtime(&gaming, &paths, 30).await.is_ok());
    assert!(res.apply_runtime(&gaming, &paths, 30).await.is_ok());
}

#[tokio::test]
async fn optional_network_services_fail_closed_on_live_systemctl_spawn_and_query_errors() {
    let (_tmp, cfg) = setup_env(false);
    let loader = build_loader(&cfg);
    let (gaming, _, _) = loader.load_resolved("desktop-gaming").unwrap();
    assert!(!gaming.network.firewall.required);
    assert!(!gaming.network.resolved.required);

    let bin = TempDir::new().unwrap();
    let failing_systemctl = bin.path().join("systemctl-fail");
    fs::write(&failing_systemctl, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&failing_systemctl, fs::Permissions::from_mode(0o755)).unwrap();
    let missing_systemctl = bin.path().join("systemctl-missing");

    for (label, binary) in [
        ("missing binary (spawn failure)", missing_systemctl),
        ("non-zero systemctl show", failing_systemctl),
    ] {
        let mut paths = SystemPaths::live(
            cfg.state_dir.clone(),
            cfg.run_root.clone(),
            cfg.etc_root.clone(),
            cfg.dry_run_root.clone(),
            false,
        );
        paths.ops = Arc::new(LiveSystemOps::with_systemctl_binary(binary));
        let snap_dir = cfg
            .state_dir
            .join(format!("snap-{}", label.replace(' ', "_")));
        fs::create_dir_all(&snap_dir).unwrap();

        let fw = FirewalldBackend;
        assert!(
            fw.capture_snapshot(&gaming, &paths, &snap_dir)
                .await
                .is_err(),
            "optional firewalld capture_snapshot must fail closed on {label}"
        );
        assert!(
            fw.persist_confirmed(&gaming, &paths, &snap_dir)
                .await
                .is_err(),
            "optional firewalld persist_confirmed must fail closed on {label}"
        );

        let res = ResolvedBackend;
        assert!(
            res.capture_snapshot(&gaming, &paths, &snap_dir)
                .await
                .is_err(),
            "optional resolved capture_snapshot must fail closed on {label}"
        );
        assert!(
            !snap_dir.join("resolved-snapshot.json").exists(),
            "failed probe ({label}) must not write previously_active=false"
        );
        assert!(
            res.persist_confirmed(&gaming, &paths, &snap_dir)
                .await
                .is_err(),
            "optional resolved persist_confirmed must fail closed on {label}"
        );
    }
}
