use async_trait::async_trait;
use secure_profiled::backends::{
    AuditItem, BackendOutcome, DiffItem, SubsystemBackend, SystemPaths,
};
use secure_profiled::posture::{evaluate_posture, PostureStatus};
use secure_profiled::profile::{Profile, SysctlRule};
use secure_profiled::transaction::TransactionManager;
use secure_profiled::{build_loader, build_tx_manager, AppConfig};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn setup_test_env() -> (TempDir, AppConfig) {
    let tmp = TempDir::new().expect("create tempdir");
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
        dry_run_mode: true,
        enable_watchdog: false,
    };

    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();
    fs::create_dir_all(&cfg.run_root).unwrap();
    fs::create_dir_all(&cfg.etc_root).unwrap();

    (tmp, cfg)
}

#[tokio::test]
async fn test_two_phase_apply_switch_and_rollback_preserves_etc() {
    let (_tmp, cfg) = setup_test_env();
    let loader = build_loader(&cfg);
    let mgr = build_tx_manager(&cfg);

    let initial = mgr.load_state().unwrap();
    assert!(initial.active_profile.is_none());

    let (gaming, gaming_toml, gaming_sha) = loader.load_resolved("desktop-gaming").unwrap();
    let tx1 = mgr
        .begin_apply(&gaming, &gaming_toml, gaming_sha, Some(30))
        .await
        .unwrap();

    let run_pending = cfg
        .run_root
        .join("sysctl.d/85-secure-profiled-pending.conf");
    let etc_managed = cfg
        .etc_root
        .join("sysctl.d/80-secure-profiled-managed.conf");
    assert!(run_pending.exists());
    assert!(!etc_managed.exists());

    assert!(mgr.confirm(Some("wrong-uuid")).await.is_err());
    mgr.confirm(Some(&tx1.transaction_id)).await.unwrap();
    assert!(!run_pending.exists());
    assert!(etc_managed.exists());

    let gaming_etc_content = fs::read_to_string(&etc_managed).unwrap();
    assert!(gaming_etc_content.contains("vm.max_map_count = 2147483642"));

    let cups_dropin = cfg
        .etc_root
        .join("systemd/system/cups.service.d/80-secure-profiled-managed.conf");
    let cups_content = fs::read_to_string(&cups_dropin).unwrap();
    assert!(cups_content.contains("ReadWritePaths=/etc/cups"));

    let (server, server_toml, server_sha) = loader.load_resolved("server-hardened").unwrap();
    let tx2 = mgr
        .begin_apply(&server, &server_toml, server_sha, Some(30))
        .await
        .unwrap();
    assert_ne!(tx1.transaction_id, tx2.transaction_id);
    assert!(run_pending.exists());

    mgr.rollback(Some(&tx2.transaction_id)).await.unwrap();
    assert!(!run_pending.exists());
    assert_eq!(
        fs::read_to_string(&etc_managed).unwrap(),
        gaming_etc_content
    );
    assert!(cups_dropin.exists());

    let (_server2, server_toml2, server_sha2) = loader.load_resolved("server-hardened").unwrap();
    let tx3 = mgr
        .begin_apply(&server, &server_toml2, server_sha2, Some(30))
        .await
        .unwrap();
    mgr.confirm(Some(&tx3.transaction_id)).await.unwrap();

    assert!(
        !cups_dropin.exists(),
        "Orphaned unit drop-in from previous profile should be removed"
    );
    let nginx_dropin = cfg
        .etc_root
        .join("systemd/system/nginx.service.d/80-secure-profiled-managed.conf");
    let nginx_content = fs::read_to_string(&nginx_dropin).unwrap();
    assert!(
        nginx_content.contains("SystemCallFilter=\nSystemCallFilter="),
        "Additive list directive must emit reset line before replacement"
    );
}

#[tokio::test]
async fn test_targets_remove_persists_after_confirm() {
    let (_tmp, cfg) = setup_test_env();
    let child_profile = cfg.etc_profiles_dir.join("server-no-chrony.toml");
    fs::write(
        &child_profile,
        r#"
[meta]
name = "server-no-chrony"
inherits = "server-hardened"

[services.hardening]
targets_remove = ["postgresql.service"]
"#,
    )
    .unwrap();

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager(&cfg);
    let (prof, toml_str, sha) = loader.load_resolved("server-no-chrony").unwrap();
    assert!(prof
        .services
        .hardening
        .optional_targets
        .contains(&"nginx.service".to_string()));
    assert!(!prof
        .services
        .hardening
        .optional_targets
        .contains(&"postgresql.service".to_string()));
    assert!(
        !toml_str
            .lines()
            .any(|l| l.starts_with("optional_targets =") && l.contains("postgresql.service")),
        "canonical TOML optional_targets line must not contain postgresql.service:\n{toml_str}"
    );

    let tx = mgr
        .begin_apply(&prof, &toml_str, sha, Some(30))
        .await
        .unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    let nginx_dropin = cfg
        .etc_root
        .join("systemd/system/nginx.service.d/80-secure-profiled-managed.conf");
    let pg_dropin = cfg
        .etc_root
        .join("systemd/system/postgresql.service.d/80-secure-profiled-managed.conf");
    assert!(
        nginx_dropin.exists(),
        "Retained target unit must still get a drop-in"
    );
    assert!(
        !pg_dropin.exists(),
        "Removed target unit must not receive a drop-in after confirm"
    );
}

#[tokio::test]
async fn test_posture_distinguishes_expected_from_vulnerable() {
    let (_tmp, cfg) = setup_test_env();
    let loader = build_loader(&cfg);
    let (gaming, _, _) = loader.load_resolved("desktop-gaming").unwrap();

    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_root.clone(),
        true,
    );

    let resolved_dir = cfg.etc_root.join("systemd/resolved.conf.d");
    fs::create_dir_all(&resolved_dir).unwrap();
    fs::write(
        resolved_dir.join("80-secure-profiled-managed.conf"),
        "[Resolve]\nDNSSEC=allow-downgrade\nDNSOverTLS=opportunistic\nLLMNR=no\nMulticastDNS=resolve\n",
    )
    .unwrap();

    let with_profile = evaluate_posture(&paths, Some(&gaming)).await.unwrap();
    let mdns_expected = with_profile
        .iter()
        .find(|i| i.subsystem == "resolved" && i.key == "MulticastDNS")
        .unwrap();
    assert_eq!(mdns_expected.status, PostureStatus::Expected);
    assert!(mdns_expected.detail.contains("CUPS"));

    fs::write(
        resolved_dir.join("90-local-override.conf"),
        "[Resolve]\nDNSSEC=yes\nDNSOverTLS=yes\n",
    )
    .unwrap();
    let with_override = evaluate_posture(&paths, Some(&gaming)).await.unwrap();
    let dnssec_secured = with_override
        .iter()
        .find(|i| i.subsystem == "resolved" && i.key == "DNSSEC")
        .unwrap();
    assert_eq!(dnssec_secured.status, PostureStatus::Secured);

    let without_profile = evaluate_posture(&paths, None).await.unwrap();
    let mdns_vuln = without_profile
        .iter()
        .find(|i| i.subsystem == "resolved" && i.key == "MulticastDNS")
        .unwrap();
    assert_eq!(mdns_vuln.status, PostureStatus::Vulnerable);
}

#[test]
fn test_sysctl_rule_directions() {
    let min_rule = SysctlRule::Min { min: 15000 };
    assert!(min_rule.is_compliant("62887"));
    assert!(min_rule.is_compliant("15000"));
    assert!(!min_rule.is_compliant("0"));

    let max_rule = SysctlRule::Max { max: 0 };
    assert!(max_rule.is_compliant("0"));
    assert!(!max_rule.is_compliant("62887"));

    let exact_rule = SysctlRule::ExactInt(2);
    assert!(exact_rule.is_compliant("2"));
    assert!(!exact_rule.is_compliant("1"));
}

#[tokio::test]
async fn test_validation_rejects_unsafe_inputs() {
    let (_tmp, cfg) = setup_test_env();
    let bad_profile = cfg.etc_profiles_dir.join("evil.toml");
    fs::write(
        &bad_profile,
        r#"
[meta]
name = "evil"
unknown_typo_field = true
"#,
    )
    .unwrap();

    let loader = build_loader(&cfg);
    assert!(loader.load_resolved("evil").is_err());

    let relative_path_profile = cfg.etc_profiles_dir.join("relpath.toml");
    fs::write(
        &relative_path_profile,
        r#"
[meta]
name = "relpath"

[services.overrides."cups.service"]
ReadWritePaths = ["etc/cups"]
"#,
    )
    .unwrap();
    assert!(loader.load_resolved("relpath").is_err());
}

struct FailingRollbackBackend;

#[async_trait]
impl SubsystemBackend for FailingRollbackBackend {
    fn name(&self) -> &'static str {
        "failing-rollback"
    }
    async fn diff(&self, _: &Profile, _: &SystemPaths) -> anyhow::Result<Vec<DiffItem>> {
        Ok(vec![])
    }
    async fn audit(&self, _: &Profile, _: &SystemPaths) -> anyhow::Result<Vec<AuditItem>> {
        Ok(vec![])
    }
    async fn capture_snapshot(&self, _: &Profile, _: &SystemPaths, _: &Path) -> anyhow::Result<()> {
        Ok(())
    }
    async fn apply_runtime(
        &self,
        _: &Profile,
        _: &SystemPaths,
        _: u64,
    ) -> anyhow::Result<BackendOutcome> {
        Ok(BackendOutcome::default())
    }
    async fn persist_confirmed(
        &self,
        _: &Profile,
        _: &SystemPaths,
        _: &Path,
    ) -> anyhow::Result<BackendOutcome> {
        Ok(BackendOutcome::default())
    }
    async fn rollback(&self, _: &SystemPaths, _: &Path) -> anyhow::Result<BackendOutcome> {
        anyhow::bail!("simulated hardware/dbus failure during rollback")
    }
}

#[tokio::test]
async fn test_failed_rollback_enters_recovery_required() {
    let (_tmp, cfg) = setup_test_env();
    let loader = build_loader(&cfg);
    let (gaming, gaming_toml, gaming_sha) = loader.load_resolved("desktop-gaming").unwrap();

    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_root.clone(),
        true,
    );
    let mgr = TransactionManager::new(
        cfg.state_dir.clone(),
        paths,
        vec![Box::new(FailingRollbackBackend)],
        false,
    );

    let tx = mgr
        .begin_apply(&gaming, &gaming_toml, gaming_sha, Some(30))
        .await
        .unwrap();
    assert!(mgr.rollback(Some(&tx.transaction_id)).await.is_err());

    let state = mgr.load_state().unwrap();
    assert!(state.recovery_required);
    assert!(mgr.confirm(None).await.is_err());
}

#[tokio::test]
async fn test_pending_reboot_clears_after_boot_id_change() {
    let (_tmp, cfg) = setup_test_env();
    let mgr = build_tx_manager(&cfg);

    let stale_state = serde_json::json!({
        "active_profile": "server-hardened",
        "profile_sha256": "deadbeef",
        "pending_transaction": null,
        "recovery_required": false,
        "recovery_reason": null,
        "pending_reboot": true,
        "pending_reboot_reasons": ["kernel.kexec_load_disabled: transition 0 -> 1 is one-way until reboot"],
        "pending_reboot_boot_id": "00000000-0000-0000-0000-000000000000"
    });
    fs::create_dir_all(&cfg.state_dir).unwrap();
    fs::write(
        cfg.state_dir.join("state.json"),
        serde_json::to_string_pretty(&stale_state).unwrap(),
    )
    .unwrap();

    let loaded = mgr.load_state().unwrap();
    if Path::new("/proc/sys/kernel/random/boot_id").exists() {
        assert!(!loaded.pending_reboot);
        assert!(loaded.pending_reboot_reasons.is_empty());
        assert!(loaded.pending_reboot_boot_id.is_none());
    }
}
