//! Tests startup capability probing (`SystemCapabilities`) and graceful vs. required
//! handling of missing/inactive network daemons (`firewalld`, `systemd-resolved`).

use secure_profiled::backends::firewalld::FirewalldBackend;
use secure_profiled::backends::resolved::ResolvedBackend;
use secure_profiled::backends::{SubsystemBackend, SystemPaths};
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::{build_loader, AppConfig};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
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
    fs::write(&fake_systemctl, "#!/bin/sh\nexit 3\n").unwrap();
    fs::set_permissions(&fake_systemctl, fs::Permissions::from_mode(0o755)).unwrap();
    let orig_path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{}", bin.path().display(), orig_path));

    let loader = build_loader(&cfg);
    let (server, _, _) = loader.load_resolved("server-hardened").unwrap();
    assert!(server.network.firewall.required);
    assert!(server.network.resolved.required);

    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_root.clone(),
        false,
    );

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

    std::env::set_var("PATH", orig_path);
}
