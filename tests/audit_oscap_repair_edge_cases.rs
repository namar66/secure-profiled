use anyhow::Result;
use async_trait::async_trait;
use secure_profiled::audit_log::parse_since_duration;
use secure_profiled::backends::SystemPaths;
use secure_profiled::dbus_service::{SecureProfileService, OBJECT_PATH};
#[cfg(feature = "oscap")]
use secure_profiled::oscap::{import_oscap_arf_str, parse_oscap_xml_results, OscapImportOptions};
use secure_profiled::repair::{detect_profile_from_etc, run_repair, CheckHealth, RepairOptions};
use secure_profiled::sys_ops::{ListeningPort, SystemOps};
use secure_profiled::validation::{validate_toml_directive_value, validate_unit_name};
use secure_profiled::{build_loader, build_tx_manager_with_ops, AppConfig};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use tempfile::TempDir;
use tokio::sync::RwLock;

#[derive(Default)]
struct MockHostState {
    proc_sys: BTreeMap<String, String>,
    active_units: Vec<String>,
    fw_zone: String,
    fw_runtime_svcs: Vec<String>,
    fw_permanent_svcs: Vec<String>,
    fail_unit_query: bool,
    fail_systemctl_stop: bool,
    systemctl_calls: Vec<Vec<String>>,
    resolved_live: HashMap<String, String>,
}

#[derive(Clone, Default)]
struct MockSystemOps {
    state: Arc<Mutex<MockHostState>>,
}

impl MockSystemOps {
    fn new_clean() -> Self {
        let mut st = MockHostState {
            fw_zone: "public".to_string(),
            fw_runtime_svcs: vec![
                "ssh".to_string(),
                "cockpit".to_string(),
                "dhcpv6-client".to_string(),
            ],
            fw_permanent_svcs: vec!["ssh".to_string(), "dhcpv6-client".to_string()],
            ..Default::default()
        };
        st.proc_sys
            .insert("kernel.kptr_restrict".to_string(), "1".to_string());
        st.active_units.push("firewalld.service".to_string());
        st.active_units.push("systemd-resolved.service".to_string());
        Self {
            state: Arc::new(Mutex::new(st)),
        }
    }
}

#[async_trait]
impl SystemOps for MockSystemOps {
    fn read_proc_sys(&self, key: &str) -> Option<String> {
        self.state.lock().unwrap().proc_sys.get(key).cloned()
    }
    fn write_proc_sys(&self, key: &str, value: &str) -> Result<()> {
        self.state
            .lock()
            .unwrap()
            .proc_sys
            .insert(key.to_string(), value.to_string());
        Ok(())
    }
    fn network_interfaces(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn selinux_enforce(&self) -> Result<Option<String>> {
        Ok(Some("1".to_string()))
    }
    async fn is_unit_active(&self, unit: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .active_units
            .iter()
            .any(|u| u == unit)
    }
    async fn run_systemctl(&self, args: &[&str]) -> Result<()> {
        self.state
            .lock()
            .unwrap()
            .systemctl_calls
            .push(args.iter().map(|s| (*s).to_string()).collect());
        if args.first() == Some(&"stop") && self.state.lock().unwrap().fail_systemctl_stop {
            anyhow::bail!("simulated systemctl stop failure");
        }
        Ok(())
    }
    async fn restorecon(&self, _path: &Path) {}
    async fn analyze_unit_security_json(&self, _unit: &str) -> Result<String> {
        Ok("[]".to_string())
    }
    async fn query_unit_properties(
        &self,
        unit: &str,
        _props: &[&str],
    ) -> Result<HashMap<String, String>> {
        let st = self.state.lock().unwrap();
        if st.fail_unit_query {
            anyhow::bail!("simulated systemctl show failure");
        }
        let mut out = HashMap::new();
        out.insert("LoadState".to_string(), "loaded".to_string());
        let active = if st.active_units.iter().any(|u| u == unit) {
            "active"
        } else {
            "inactive"
        };
        out.insert("ActiveState".to_string(), active.to_string());
        Ok(out)
    }
    async fn run_probe_command(&self, _cmd: &str) -> Result<()> {
        Ok(())
    }
    async fn resolved_live_properties(&self) -> HashMap<String, String> {
        self.state.lock().unwrap().resolved_live.clone()
    }
    async fn has_default_route(&self) -> Result<bool> {
        Ok(true)
    }
    async fn resolve_dns_host(&self, _host: &str) -> Result<()> {
        Ok(())
    }
    async fn has_active_remote_ssh_session(&self) -> bool {
        false
    }
    async fn is_tcp_port_listening(&self, _port: u16) -> bool {
        false
    }
    async fn listening_ports(&self) -> Vec<ListeningPort> {
        Vec::new()
    }
    async fn firewalld_zones(&self) -> Result<Vec<String>> {
        Ok(vec!["public".to_string(), "drop".to_string()])
    }
    async fn firewalld_default_zone(&self) -> Result<String> {
        Ok(self.state.lock().unwrap().fw_zone.clone())
    }
    async fn firewalld_set_default_zone(&self, zone: &str) -> Result<()> {
        self.state.lock().unwrap().fw_zone = zone.to_string();
        Ok(())
    }
    async fn firewalld_runtime_services(&self, _zone: &str) -> Result<Vec<String>> {
        Ok(self.state.lock().unwrap().fw_runtime_svcs.clone())
    }
    async fn firewalld_add_runtime_service(
        &self,
        _zone: &str,
        _service: &str,
        _timeout: u32,
    ) -> Result<()> {
        Ok(())
    }
    async fn firewalld_remove_runtime_service(&self, _zone: &str, _service: &str) -> Result<()> {
        Ok(())
    }
    async fn firewalld_permanent_services(&self, _zone: &str) -> Result<Vec<String>> {
        Ok(self.state.lock().unwrap().fw_permanent_svcs.clone())
    }
    async fn firewalld_add_permanent_service(&self, _zone: &str, _service: &str) -> Result<()> {
        Ok(())
    }
    async fn firewalld_remove_permanent_service(&self, _zone: &str, _service: &str) -> Result<()> {
        Ok(())
    }
}

fn test_cfg(root: &Path) -> AppConfig {
    fs::set_permissions(
        root,
        <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let cfg = AppConfig {
        profiles_dir: Path::new(env!("CARGO_MANIFEST_DIR")).join("profiles"),
        etc_profiles_dir: root.join("etc-profiles"),
        signatures_dir: root.join("signatures"),
        trusted_keys_dir: root.join("trusted-keys.d"),
        vendor_trusted_keys_dir: root.join("vendor-trusted-keys.d"),
        state_dir: root.join("state"),
        run_root: root.join("run"),
        etc_root: root.join("etc"),
        dry_run_root: root.to_path_buf(),
        dry_run_mode: false,
        enable_watchdog: false,
        ..AppConfig::default()
    };
    for dir in [
        &cfg.etc_profiles_dir,
        &cfg.state_dir,
        &cfg.run_root,
        &cfg.etc_root,
    ] {
        fs::create_dir_all(dir).unwrap();
        fs::set_permissions(
            dir,
            <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
    }
    cfg
}

#[cfg(feature = "oscap")]
fn oscap_parent_test_xml() -> &'static str {
    r#"<arf:asset-report-collection xmlns:arf="http://scap.nist.gov/schema/asset-reporting-format/1.1"
        xmlns:xccdf="http://checklists.nist.gov/xccdf/1.2">
      <arf:reports>
        <arf:report id="report-1">
          <arf:content>
            <xccdf:TestResult id="run-1">
              <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_kernel_kptr_restrict">
                <xccdf:result>fail</xccdf:result>
              </xccdf:rule-result>
            </xccdf:TestResult>
          </arf:content>
        </arf:report>
      </arf:reports>
    </arf:asset-report-collection>"#
}

#[test]
fn parse_since_duration_handles_boundaries_and_multibyte_utf8_without_panic() {
    assert_eq!(parse_since_duration("30").unwrap(), 30);
    assert_eq!(parse_since_duration("24h").unwrap(), 86_400);
    assert_eq!(parse_since_duration("7d").unwrap(), 604_800);
    assert!(parse_since_duration("").is_err());
    assert!(parse_since_duration("99999999999999999999w").is_err());
    assert!(parse_since_duration("10x").is_err());
    assert!(parse_since_duration("7č").is_err());
    assert!(parse_since_duration("10µ").is_err());
}

#[test]
fn validation_rejects_dot_unit_trailing_backslash_and_whitespace_in_non_path_arrays() {
    assert!(validate_unit_name(".").is_err());
    assert!(validate_toml_directive_value(
        "ProtectSystem",
        &toml::Value::String("full\\".to_string())
    )
    .is_err());
    assert!(validate_toml_directive_value(
        "SystemCallFilter",
        &toml::Value::Array(vec![toml::Value::String("@system-service @io".to_string())])
    )
    .is_err());
    assert!(validate_toml_directive_value(
        "ReadWritePaths",
        &toml::Value::Array(vec![toml::Value::String("/var/my app".to_string())])
    )
    .is_ok());
}

#[cfg(feature = "oscap")]
#[test]
fn oscap_parser_handles_cdata_numeric_entities_multiple_results_and_sysctl_suffixes() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_cfg(tmp.path());

    let xml = r#"<arf:asset-report-collection xmlns:arf="http://scap.nist.gov/schema/asset-reporting-format/1.1"
        xmlns:xccdf="http://checklists.nist.gov/xccdf/1.2">
      <!-- <![CDATA[ <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_kernel_sysrq"><xccdf:result>fail</xccdf:result></xccdf:rule-result> ]]> -->
      <xccdf:TestResult id="run-1">
        <xccdf:rule-result myidref="ignored" idref="xccdf_org.ssgproject.content_rule_sysctl_kernel_sysrq">
          <xccdf:result>fail</xccdf:result>
        </xccdf:rule-result>
      </xccdf:TestResult>
      <xccdf:TestResult id="run-2" note="contains > inside quotes">
        <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_kernel_kptr_restrict_2">
          <xccdf:result>&#102;ail</xccdf:result>
        </xccdf:rule-result>
        <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_net_ipv4_conf_all_rp_filter_1">
          <xccdf:result>fail</xccdf:result>
        </xccdf:rule-result>
        <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_fs_protected_symlinks_1">
          <xccdf:result>fail</xccdf:result>
        </xccdf:rule-result>
        <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_service_cups_disabled">
          <xccdf:result>fail</xccdf:result>
        </xccdf:rule-result>
        <xccdf:rule-result idref="r_&#38;lt;_entity">
          <xccdf:result>fail</xccdf:result>
        </xccdf:rule-result>
      </xccdf:TestResult>
    </arf:asset-report-collection>"#;

    let rep = import_oscap_arf_str(
        &cfg,
        "multi.xml",
        xml,
        &OscapImportOptions {
            profile_name: "oscap-suffix".to_string(),
            inherits: None,
            include_passed: false,
            deduplicate_inherited: false,
            test_result_id: None,
        },
    )
    .unwrap();

    // Selected run-2 (not run-1's sysrq), mapped 3 sysctls, and kept cups + entity rule unmapped
    assert_eq!(rep.mapped_controls.len(), 3);
    assert_eq!(rep.unmapped_rules.len(), 2);
    assert!(rep
        .unmapped_rules
        .iter()
        .any(|r| r.rule_id == "r_&lt;_entity"));
    assert!(rep
        .rendered_profile_toml
        .contains("\"kernel.kptr_restrict\" = 2"));
    assert!(rep
        .rendered_profile_toml
        .contains("\"net.ipv4.conf.all.rp_filter\" = 1"));
    assert!(rep
        .rendered_profile_toml
        .contains("\"fs.protected_symlinks\" = 1"));
    assert!(rep
        .rendered_profile_toml
        .contains("verify_default_route = false"));
    assert!(!rep.rendered_profile_toml.contains("kernel.sysrq"));

    let unclosed = r#"<rule-result idref="r1"><result>fail</result>"#;
    assert!(parse_oscap_xml_results(unclosed).is_err());
}

#[cfg(feature = "oscap")]
#[test]
fn oscap_import_rejects_missing_parent_with_and_without_dedup() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_cfg(tmp.path());

    for deduplicate_inherited in [false, true] {
        let err = import_oscap_arf_str(
            &cfg,
            "missing-parent.xml",
            oscap_parent_test_xml(),
            &OscapImportOptions {
                profile_name: "oscap-missing-parent".to_string(),
                inherits: Some("missing-parent".to_string()),
                include_passed: false,
                deduplicate_inherited,
                test_result_id: None,
            },
        )
        .expect_err("missing OpenSCAP parent must be fatal");
        let message = format!("{err:#}");
        assert!(message.contains("missing-parent"), "{message}");
    }
}

#[cfg(feature = "oscap")]
#[test]
fn oscap_import_validates_the_merged_legacy_parent() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_cfg(tmp.path());
    fs::write(
        cfg.etc_profiles_dir.join("legacy-parent.toml"),
        r#"[meta]
name = "legacy-parent"

[kernel.sysctl]
"kernel.randomize_va_space" = { min = 1 }
"#,
    )
    .unwrap();

    for deduplicate_inherited in [false, true] {
        let err = import_oscap_arf_str(
            &cfg,
            "legacy-parent.xml",
            oscap_parent_test_xml(),
            &OscapImportOptions {
                profile_name: "oscap-legacy-child".to_string(),
                inherits: Some("legacy-parent".to_string()),
                include_passed: false,
                deduplicate_inherited,
                test_result_id: None,
            },
        )
        .expect_err("legacy parent must not bypass strict merged validation");
        let message = format!("{err:#}");
        assert!(message.contains("Range rules are not allowed"), "{message}");
    }
}

#[tokio::test]
async fn repair_blocks_mutating_recovery_when_state_corrupt_and_watchdog_active() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_cfg(tmp.path());
    let mock = MockSystemOps::new_clean();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(mock.clone()),
    };
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(mock));

    // Simulate active watchdog timer in /run while state.json is corrupted
    fs::create_dir_all(cfg.run_root.join("systemd/system")).unwrap();
    let timer_path = cfg
        .run_root
        .join("systemd/system/secure-profile-rollback-inflight-tx.timer");
    fs::write(&timer_path, "[Timer]\n").unwrap();
    fs::write(cfg.state_dir.join("state.json"), "{corrupted").unwrap();

    let err = run_repair(
        &cfg,
        &mgr,
        &paths,
        &RepairOptions {
            fix_safe: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("watchdog"));
    assert!(timer_path.exists());

    // Also verify conflicting headers in /etc are rejected by detect_profile_from_etc
    fs::create_dir_all(cfg.etc_root.join("sysctl.d")).unwrap();
    fs::create_dir_all(cfg.etc_root.join("systemd/resolved.conf.d")).unwrap();
    fs::write(
        cfg.etc_root
            .join("sysctl.d/80-secure-profiled-managed.conf"),
        "# Managed by secure-profiled (profile: base)\n",
    )
    .unwrap();
    fs::write(
        cfg.etc_root
            .join("systemd/resolved.conf.d/80-secure-profiled-managed.conf"),
        "# Managed by secure-profiled (profile: server-hardened)\n",
    )
    .unwrap();
    assert!(detect_profile_from_etc(&cfg.etc_root).is_err());
}

#[tokio::test]
async fn dbus_service_repair_scan_and_drift_cooldown_work_with_mock_host() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_cfg(tmp.path());
    let mock = MockSystemOps::new_clean();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(mock.clone()));

    let (base, canon, sha) = build_loader(&cfg).load_resolved("base").unwrap();
    let tx = mgr.begin_apply(&base, &canon, sha, Some(30)).await.unwrap();
    assert!(tx.started_epoch_secs > 0);
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    let svc = SecureProfileService::new(
        Arc::new(OnceLock::new()),
        true,
        cfg.clone(),
        build_loader(&cfg),
        Arc::new(RwLock::new(mgr)),
    );

    let msg = zbus::message::Message::method_call(OBJECT_PATH, "RepairScan")
        .build(&())
        .unwrap();
    let hdr = msg.header();

    let scan_json = svc.repair_scan(hdr.clone()).await.unwrap();
    let scan_val: serde_json::Value = serde_json::from_str(&scan_json).unwrap();
    assert_eq!(scan_val["state"], serde_json::json!("ok"));
    assert_eq!(scan_val["active_profile"], serde_json::json!("base"));

    mock.state
        .lock()
        .unwrap()
        .proc_sys
        .insert("kernel.kptr_restrict".to_string(), "0".to_string());
    assert_eq!(svc.trigger_drift_check(hdr.clone()).await.unwrap(), 1);

    mock.state
        .lock()
        .unwrap()
        .proc_sys
        .insert("kernel.kptr_restrict".to_string(), "1".to_string());
    assert_eq!(svc.trigger_drift_check(hdr.clone()).await.unwrap(), 1);

    svc.check_runtime_drift_once().await.unwrap();
    // Verify ListProfiles and GetStatus work in session_bus mode and fail closed when enforcing Polkit
    assert!(!svc.list_profiles(hdr.clone()).await.unwrap().is_empty());
    let status_val: serde_json::Value =
        serde_json::from_str(&svc.get_status(hdr.clone()).await.unwrap()).unwrap();
    assert_eq!(status_val["active_profile"], serde_json::json!("base"));

    let enforcing_svc = SecureProfileService::new(
        Arc::new(OnceLock::new()),
        false,
        cfg.clone(),
        build_loader(&cfg),
        Arc::new(RwLock::new(build_tx_manager_with_ops(&cfg, Arc::new(mock)))),
    );
    assert!(enforcing_svc.list_profiles(hdr.clone()).await.is_err());
    assert!(enforcing_svc.get_status(hdr).await.is_err());
    assert_eq!(
        serde_json::to_value(CheckHealth::Ok).unwrap(),
        serde_json::json!("ok")
    );
}

#[tokio::test]
async fn rc3_repair_safety_force_sig_policy_and_dry_run_guards() {
    use secure_profiled::signing::SignaturePolicy;

    let tmp = TempDir::new().unwrap();
    let mut cfg = test_cfg(tmp.path());
    cfg.signature_policy = SignaturePolicy::Warn;
    let mock = MockSystemOps::new_clean();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(mock.clone()),
    };
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(mock.clone()));

    let (base, canon, sha) = build_loader(&cfg).load_resolved("base").unwrap();
    let tx = mgr.begin_apply(&base, &canon, sha, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    // 1. Under signature_policy=warn with unsigned profile, top-level `signatures` must be Warn
    let warn_scan = run_repair(&cfg, &mgr, &paths, &RepairOptions::default())
        .await
        .unwrap();
    assert_eq!(warn_scan.signatures, CheckHealth::Warn);

    // 2. Valid state.json must not be overwritten by --rebuild-state without --force
    let err = run_repair(
        &cfg,
        &mgr,
        &paths,
        &RepairOptions {
            rebuild_state: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("--force"));

    // 3. With --force and existing weaker signature_policy=off, rebuilt state takes stricter `warn`
    let mut st = mgr.load_state().unwrap();
    st.signature_policy = Some(SignaturePolicy::Off);
    fs::write(
        cfg.state_dir.join("state.json"),
        serde_json::to_string_pretty(&st).unwrap(),
    )
    .unwrap();
    run_repair(
        &cfg,
        &mgr,
        &paths,
        &RepairOptions {
            rebuild_state: true,
            force: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        mgr.load_state().unwrap().signature_policy,
        Some(SignaturePolicy::Warn)
    );

    // 4. --fix-safe in dry_run_mode must not delete pending /run drop-ins or dirty markers
    let dirty = cfg.state_dir.join("resolved-dirty.flag");
    fs::write(&dirty, "1\n").unwrap();
    let pend_dir = cfg.run_root.join("systemd/resolved.conf.d");
    fs::create_dir_all(&pend_dir).unwrap();
    let pend_file = pend_dir.join("85-secure-profiled-pending.conf");
    fs::write(&pend_file, "[Resolve]\n").unwrap();
    let dry_paths = SystemPaths {
        dry_run_mode: true,
        ..paths.clone()
    };
    run_repair(
        &cfg,
        &mgr,
        &dry_paths,
        &RepairOptions {
            fix_safe: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(dirty.exists());
    assert!(pend_file.exists());

    // 5. In live mode, dirty marker must remain if live audit still shows drift
    mock.state
        .lock()
        .unwrap()
        .proc_sys
        .insert("kernel.kptr_restrict".to_string(), "0".to_string());
    let kept = run_repair(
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
    assert!(dirty.exists());
    assert!(kept
        .actions_taken
        .iter()
        .any(|a| a.contains("Kept dirty marker")));
}

#[tokio::test]
async fn rc3_rebuild_firewalld_manifest_preserves_preexisting_admin_service() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_cfg(tmp.path());
    let mock = MockSystemOps::new_clean();
    // Admin pre-enabled `http` in `drop` before secure-profiled existed
    mock.state
        .lock()
        .unwrap()
        .fw_runtime_svcs
        .push("http".to_string());
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(mock.clone()),
    };
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(mock.clone()));

    let prof_toml = r#"
[meta]
name = "fw-preexist"
description = "Requires http"

[network.firewall]
required = true
default_zone = "drop"
open_services = ["http"]
"#;
    fs::write(cfg.etc_profiles_dir.join("fw-preexist.toml"), prof_toml).unwrap();
    let (prof, canon, sha) = build_loader(&cfg).load_resolved("fw-preexist").unwrap();
    let tx = mgr.begin_apply(&prof, &canon, sha, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    fs::remove_file(cfg.state_dir.join("firewalld-owned.json")).unwrap();
    run_repair(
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
    let mf: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(cfg.state_dir.join("firewalld-owned.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(mf["ownership_verified"], serde_json::json!(false));
    assert_eq!(mf["owned_runtime_services"], serde_json::json!([]));
    assert_eq!(mf["owned_permanent_services"], serde_json::json!([]));
}

#[test]
fn rc3_validation_and_signing_hardening_checks() {
    use secure_profiled::signing::{
        generate_keypair, load_signing_key, load_trusted_keys, sign_profile_file,
        verify_payload_signature,
    };
    use secure_profiled::validation::{is_protected_system_unit, validate_profile};

    let tmp = TempDir::new().unwrap();
    let cfg = test_cfg(tmp.path());

    // open_services without default_zone rejected
    fs::write(
        cfg.etc_profiles_dir.join("no-zone.toml"),
        "[meta]\nname = \"no-zone\"\n[network.firewall]\nopen_services = [\"ssh\"]\n",
    )
    .unwrap();
    assert!(build_loader(&cfg).load_resolved("no-zone").is_err());

    // Leading dash in firewall zone/service rejected
    fs::write(
        cfg.etc_profiles_dir.join("dash-zone.toml"),
        "[meta]\nname = \"dash-zone\"\n[network.firewall]\ndefault_zone = \"-bad\"\n",
    )
    .unwrap();
    assert!(build_loader(&cfg).load_resolved("dash-zone").is_err());

    // sshd@<instance>.service is guarded by validate_sshd_lockout_guard
    let ssh_inst: secure_profiled::profile::Profile = toml::from_str(
        "[meta]\nname = \"inst\"\n[services.hardening]\ntargets = [\"sshd@eth0.service\"]\n[services.hardening.directives]\nProtectHome = \"yes\"\n",
    )
    .unwrap();
    assert!(validate_profile(&ssh_inst).is_err());

    // Critical infrastructure units are protected
    assert!(is_protected_system_unit("firewalld.service"));
    assert!(is_protected_system_unit("NetworkManager.service"));
    assert!(is_protected_system_unit("secure-profile-audit.service"));
    assert!(is_protected_system_unit("systemd-sysctl.service"));
    assert!(is_protected_system_unit("systemd-tmpfiles-setup.service"));
    assert!(is_protected_system_unit("sshd-session.service"));

    // Signing refuses symlink private keys and unsupported detached signature versions
    let key = tmp.path().join("admin.key");
    let publ = tmp.path().join("admin.pub");
    generate_keypair(&key, &publ).unwrap();
    let link = tmp.path().join("link.key");
    std::os::unix::fs::symlink(&key, &link).unwrap();
    assert!(load_signing_key(&link).is_err());

    let prof = tmp.path().join("p.toml");
    let payload = b"[meta]\nname = \"p\"\n";
    fs::write(&prof, payload).unwrap();
    let sig_path = sign_profile_file(&prof, &key).unwrap();
    let mut sig_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sig_path).unwrap()).unwrap();
    sig_json["version"] = serde_json::json!(99);
    fs::write(&sig_path, serde_json::to_string_pretty(&sig_json).unwrap()).unwrap();
    let trusted = load_trusted_keys(&[tmp.path().to_path_buf()]).unwrap();
    assert!(verify_payload_signature(&prof, payload, &trusted).is_err());
}

#[tokio::test]
async fn rc3_save_custom_profile_reverts_when_signing_key_missing_and_facts_mode_is_exact() {
    use secure_profiled::facts::{default_facts_path, export_host_facts_file_with_paths};
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let mut cfg = test_cfg(tmp.path());
    cfg.facts_mode = 0o600;
    let mock = MockSystemOps::new_clean();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(mock.clone()),
    };
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(mock));

    // Export facts with 0600 mode
    let facts_p = default_facts_path(&cfg.run_root);
    export_host_facts_file_with_paths(&cfg, &mgr, &paths, &facts_p)
        .await
        .unwrap();
    assert_eq!(
        fs::metadata(&facts_p).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // SaveCustomProfile with sign_after_save=true and missing key must not write unsigned .toml
    let svc = SecureProfileService::new(
        Arc::new(OnceLock::new()),
        true,
        cfg.clone(),
        build_loader(&cfg),
        Arc::new(RwLock::new(mgr)),
    );
    let msg = zbus::message::Message::method_call(OBJECT_PATH, "SaveCustomProfile")
        .build(&("", "", false))
        .unwrap();
    let err = svc
        .save_custom_profile(
            msg.header(),
            "unsignable".to_string(),
            "[meta]\nname = \"unsignable\"\ndescription = \"test\"\n".to_string(),
            true,
        )
        .await;
    assert!(err.is_err());
    assert!(!cfg.etc_profiles_dir.join("unsignable.toml").exists());
}

#[tokio::test]
async fn rc6_repair_watchdog_fail_closed_dirty_unsupported_and_manifest_schema() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_cfg(tmp.path());
    let mock = MockSystemOps::new_clean();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(mock.clone()),
    };
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(mock.clone()));

    let (base, canon, sha) = build_loader(&cfg).load_resolved("base").unwrap();
    let tx = mgr.begin_apply(&base, &canon, sha, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    // 1. Minimal JSON missing required `owned_runtime_services` must fail RepairScan validation
    fs::write(
        cfg.state_dir.join("firewalld-owned.json"),
        r#"{"managed_zone": "public"}"#,
    )
    .unwrap();
    let bad_mf = run_repair(&cfg, &mgr, &paths, &RepairOptions::default())
        .await
        .unwrap();
    assert_eq!(bad_mf.firewalld_manifest, CheckHealth::Error);

    // 2. When query_unit_properties fails AND stop fails, orphaned watchdog file must be preserved
    let wd_dir = cfg.run_root.join("systemd/system");
    fs::create_dir_all(&wd_dir).unwrap();
    let wd_file = wd_dir.join("secure-profile-rollback-rc6orphan.timer");
    fs::write(&wd_file, "[Timer]\n").unwrap();
    {
        let mut st = mock.state.lock().unwrap();
        st.fail_unit_query = true;
        st.fail_systemctl_stop = true;
    }
    assert!(run_repair(
        &cfg,
        &mgr,
        &paths,
        &RepairOptions {
            fix_safe: true,
            ..Default::default()
        },
    )
    .await
    .is_err());
    assert!(wd_file.exists());
    {
        let mut st = mock.state.lock().unwrap();
        st.fail_unit_query = false;
        st.fail_systemctl_stop = false;
    }
    fs::remove_file(&wd_file).unwrap();

    // 3. Dirty marker must be kept when live audit reports Unsupported (missing resolved D-Bus props)
    let dirty = cfg.state_dir.join("resolved-dirty.flag");
    fs::write(&dirty, "1\n").unwrap();
    let kept = run_repair(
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
    assert!(dirty.exists());
    assert!(kept
        .actions_taken
        .iter()
        .any(|a| a.contains("unverified/unsupported")));
}

#[tokio::test]
async fn rc6_required_backends_without_settings_and_optional_vs_strict_targets() {
    use secure_profiled::backends::AuditStatus;

    let tmp = TempDir::new().unwrap();
    let cfg = test_cfg(tmp.path());
    let mock = MockSystemOps::new_clean();
    // Simulate both firewalld and systemd-resolved inactive
    mock.state.lock().unwrap().active_units.clear();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(mock.clone()));

    let prof_toml = r#"
[meta]
name = "rc6-required-empty"
description = "Requires firewalld and resolved without explicit zone or DNS keys"

[network.firewall]
required = true

[network.resolved]
required = true

[services.hardening]
targets = ["nonexistent-required.service"]
optional_targets = ["nonexistent-optional.service"]
"#;
    fs::write(
        cfg.etc_profiles_dir.join("rc6-required-empty.toml"),
        prof_toml,
    )
    .unwrap();
    let (prof, canon, sha) = build_loader(&cfg)
        .load_resolved("rc6-required-empty")
        .unwrap();

    // apply_runtime must fail because required firewalld/resolved are inactive even with no zone/DNS settings
    assert!(mgr.begin_apply(&prof, &canon, sha, Some(30)).await.is_err());

    // audit must report Drift for both required inactive services and Unsupported for missing explicit target,
    // while silently skipping missing optional_targets entry.
    let audit = mgr.audit(&prof).await.unwrap();
    assert!(audit.iter().any(|i| i.subsystem == "firewalld"
        && i.key == "service"
        && i.status == AuditStatus::Drift));
    assert!(audit.iter().any(|i| i.subsystem == "resolved"
        && i.key == "service"
        && i.status == AuditStatus::Drift));
    assert!(audit.iter().any(|i| {
        i.subsystem == "systemd-units"
            && i.key == "nonexistent-required.service"
            && i.status == AuditStatus::Unsupported
    }));
    assert!(!audit
        .iter()
        .any(|i| i.key == "nonexistent-optional.service"));
}

#[test]
fn rc6_trusted_exe_filter_and_ctl_binary_trust_checks() {
    use secure_profiled::sys_ops::trusted_system_exe_basename;
    use secure_profiled::transaction::TransactionManager;
    use std::os::unix::fs::PermissionsExt;

    // User-controlled path or traversal must be rejected
    assert!(trusted_system_exe_basename(Path::new("/home/user/bin/firefox"), None).is_none());
    assert!(trusted_system_exe_basename(Path::new("/usr/../../home/user/firefox"), None).is_none());
    assert!(trusted_system_exe_basename(Path::new("firefox"), None).is_none());
    assert_eq!(
        trusted_system_exe_basename(Path::new("/usr/lib64/firefox/firefox (deleted)"), None)
            .as_deref(),
        Some("firefox")
    );
    assert_eq!(
        trusted_system_exe_basename(Path::new("/app/lib/firefox/firefox"), None).as_deref(),
        Some("firefox")
    );

    // Non-root writable temp binary must not be accepted as a trusted watchdog helper
    let tmp = TempDir::new().unwrap();
    let fake_ctl = tmp.path().join("secureprofilectl");
    fs::write(&fake_ctl, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&fake_ctl, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(!TransactionManager::is_root_trusted_ctl_binary(&fake_ctl));

    // Also verify default_facts_mode is 0640 and SSH guard covers optional_targets
    assert_eq!(secure_profiled::default_facts_mode(), 0o640);
    let ssh_opt: secure_profiled::profile::Profile = toml::from_str(
        "[meta]\nname = \"opt-ssh\"\n[services.hardening]\noptional_targets = [\"sshd.service\"]\n[services.hardening.directives]\nProtectHome = \"yes\"\n",
    )
    .unwrap();
    assert!(secure_profiled::validation::validate_profile(&ssh_opt).is_err());
}

#[tokio::test]
async fn rc2_audit_fixes_critical_optional_targets_oscap_nesting_and_selinux_probe() {
    // 1. Critical system/recovery units must also be rejected in optional_targets
    for forbidden in [
        "polkit.service",
        "dbus-broker.service",
        "secure-profiled.service",
        "emergency.service",
    ] {
        let raw = format!(
            "[meta]\nname = \"bad-opt\"\n[services.hardening]\noptional_targets = [\"{}\"]\n",
            forbidden
        );
        let prof: secure_profiled::profile::Profile = toml::from_str(&raw).unwrap();
        let err = secure_profiled::validation::validate_profile(&prof)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("critical system/recovery unit"),
            "expected critical unit rejection for {}, got: {}",
            forbidden,
            err
        );
    }

    #[cfg(feature = "oscap")]
    {
        // 2. Nested <result> inside <check>/<message> must not shadow direct <xccdf:result>
        let nested_xml = r#"<xccdf:TestResult id="tr-nested">
      <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_kernel_kptr_restrict">
        <xccdf:check>
          <xccdf:check-content-ref name="c1"/>
          <result>pass</result>
        </xccdf:check>
        <xccdf:message><result>notapplicable</result></xccdf:message>
        <xccdf:result>fail</xccdf:result>
      </xccdf:rule-result>
    </xccdf:TestResult>"#;
        let parsed_nested = parse_oscap_xml_results(nested_xml).unwrap();
        assert_eq!(parsed_nested.len(), 1);
        assert_eq!(parsed_nested[0].result, "fail");

        // 3. Orphan <rule-result> without wrapping <TestResult> works in single pass
        let orphan_xml = r#"<root>
      <rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_kernel_sysrq">
        <result>fail</result>
      </rule-result>
    </root>"#;
        let parsed_orphan = parse_oscap_xml_results(orphan_xml).unwrap();
        assert_eq!(parsed_orphan.len(), 1);
        assert_eq!(parsed_orphan[0].result, "fail");
    }

    // 4. SystemCapabilities::probe_with_ops uses ops.selinux_enforce() deterministically
    let tmp = TempDir::new().unwrap();
    let mut cfg = test_cfg(tmp.path());
    cfg.dry_run_mode = true;
    let ops = MockSystemOps::default();
    let caps = secure_profiled::capabilities::SystemCapabilities::probe_with_ops(&cfg, &ops).await;
    assert_eq!(caps.selinux.status, "enforcing");
}

#[tokio::test]
async fn repair_exit_recovery_and_rebuild_state_enforce_stricter_stored_signature_policy() {
    use secure_profiled::signing::{generate_keypair, sign_profile_file, SignaturePolicy};
    use secure_profiled::transaction::ActiveState;

    let tmp = TempDir::new().unwrap();
    let mut cfg = test_cfg(tmp.path());
    cfg.dry_run_mode = false;
    cfg.signature_policy = SignaturePolicy::Warn;

    let keys_dir = tmp.path().join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    let priv_key = keys_dir.join("admin.key");
    let pub_key = cfg.trusted_keys_dir.join("admin.pub");
    generate_keypair(&priv_key, &pub_key).unwrap();

    let prof_path = cfg.etc_profiles_dir.join("sec07-prof.toml");
    fs::write(
        &prof_path,
        "[meta]\nname = \"sec07-prof\"\ndescription = \"SEC-07 profile\"\n[kernel.sysctl]\n\"kernel.kptr_restrict\" = 2\n",
    )
    .unwrap();

    let sysctl_dir = cfg.etc_root.join("sysctl.d");
    fs::create_dir_all(&sysctl_dir).unwrap();
    fs::write(
        sysctl_dir.join("80-secure-profiled-managed.conf"),
        "# Managed by secure-profiled (profile: sec07-prof)\nkernel.kptr_restrict = 2\n",
    )
    .unwrap();

    let mock = MockSystemOps::default();
    mock.state
        .lock()
        .unwrap()
        .proc_sys
        .insert("kernel.kptr_restrict".to_string(), "2".to_string());
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(mock.clone()),
    };
    let mgr = build_tx_manager_with_ops(&cfg, paths.ops.clone());

    // Stored state.json records SignaturePolicy::Enforce + recovery_required = true
    let state = ActiveState {
        active_profile: Some("sec07-prof".to_string()),
        recovery_required: true,
        recovery_reason: Some("prior rollback error".to_string()),
        signature_policy: Some(SignaturePolicy::Enforce),
        ..Default::default()
    };
    fs::create_dir_all(&cfg.state_dir).unwrap();
    fs::write(
        cfg.state_dir.join("state.json"),
        serde_json::to_string_pretty(&state).unwrap(),
    )
    .unwrap();

    // 1. Offline CLI runs with weaker cfg.signature_policy = Warn while profile is unsigned:
    //    both --exit-recovery and --rebuild-state --force MUST fail closed under stored Enforce.
    let exit_err = run_repair(
        &cfg,
        &mgr,
        &paths,
        &RepairOptions {
            exit_recovery: true,
            ..Default::default()
        },
    )
    .await
    .expect_err("--exit-recovery must enforce stricter stored signature_policy=enforce");
    assert!(
        format!("{exit_err:#}").contains("Signature verification failed"),
        "unexpected --exit-recovery error: {exit_err:#}"
    );
    assert!(mgr.load_state().unwrap().recovery_required);

    let rebuild_err = run_repair(
        &cfg,
        &mgr,
        &paths,
        &RepairOptions {
            rebuild_state: true,
            force: true,
            ..Default::default()
        },
    )
    .await
    .expect_err("--rebuild-state --force must enforce stricter stored signature_policy=enforce");
    assert!(
        format!("{rebuild_err:#}").contains("Signature verification failed"),
        "unexpected --rebuild-state error: {rebuild_err:#}"
    );

    // 2. Once signed with trusted key, both succeed and preserve signature_policy=Enforce
    sign_profile_file(&prof_path, &priv_key).unwrap();
    run_repair(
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
    let after_exit = mgr.load_state().unwrap();
    assert!(!after_exit.recovery_required);
    assert_eq!(after_exit.signature_policy, Some(SignaturePolicy::Enforce));

    run_repair(
        &cfg,
        &mgr,
        &paths,
        &RepairOptions {
            rebuild_state: true,
            force: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let after_rebuild = mgr.load_state().unwrap();
    assert_eq!(
        after_rebuild.signature_policy,
        Some(SignaturePolicy::Enforce)
    );

    // 3. TransactionManager built with Enforce persists signature_policy on begin_apply/confirm
    let mut enforce_cfg = cfg.clone();
    enforce_cfg.signature_policy = SignaturePolicy::Enforce;
    fs::remove_file(cfg.state_dir.join("state.json")).unwrap();
    let enforce_mgr = build_tx_manager_with_ops(&enforce_cfg, paths.ops.clone());
    let (prof, canon, sha) = build_loader(&enforce_cfg)
        .load_resolved("sec07-prof")
        .unwrap();
    let tx = enforce_mgr
        .begin_apply(&prof, &canon, sha, Some(30))
        .await
        .unwrap();
    assert_eq!(
        enforce_mgr.load_state().unwrap().signature_policy,
        Some(SignaturePolicy::Enforce)
    );
    enforce_mgr.confirm(Some(&tx.transaction_id)).await.unwrap();
    assert_eq!(
        enforce_mgr.load_state().unwrap().signature_policy,
        Some(SignaturePolicy::Enforce)
    );
}

#[tokio::test]
async fn repair_fix_safe_refuses_mutating_when_state_json_missing_with_active_watchdog() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = test_cfg(tmp.path());
    cfg.dry_run_mode = false;
    fs::create_dir_all(&cfg.state_dir).unwrap();
    assert!(!cfg.state_dir.join("state.json").exists());

    let wd_dir = cfg.run_root.join("systemd/transient");
    fs::create_dir_all(&wd_dir).unwrap();
    let wd_timer = wd_dir.join("secure-profile-rollback-tx08live.timer");
    fs::write(&wd_timer, "[Timer]\nOnActiveSec=60s\n").unwrap();

    let mock = MockSystemOps::default();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(mock),
    };
    let mgr = build_tx_manager_with_ops(&cfg, paths.ops.clone());

    // TX-08: missing state.json alongside active watchdog unit must fail closed
    let err = run_repair(
        &cfg,
        &mgr,
        &paths,
        &RepairOptions {
            fix_safe: true,
            ..Default::default()
        },
    )
    .await
    .expect_err(
        "repair --fix-safe must refuse mutation when state.json is missing and watchdog exists",
    );
    assert!(
        err.to_string()
            .contains("is missing while rollback watchdog"),
        "unexpected TX-08 error: {err}"
    );
    assert!(
        wd_timer.exists(),
        "active watchdog unit must remain untouched when repair refuses"
    );

    // Once no watchdog units exist, --fix-safe succeeds cleanly even with missing state.json
    fs::remove_file(&wd_timer).unwrap();
    run_repair(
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
}

#[tokio::test]
async fn tx_manager_never_downgrades_stored_signature_policy_on_success_or_failure() {
    use secure_profiled::backends::{
        AuditItem, BackendOutcome, DiffItem, SubsystemBackend, SystemPaths,
    };
    use secure_profiled::profile::Profile;
    use secure_profiled::signing::SignaturePolicy;
    use secure_profiled::transaction::{ActiveState, TransactionManager};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct ToggleFailBackend {
        fail_apply: Arc<AtomicBool>,
        fail_confirm: Arc<AtomicBool>,
    }

    #[async_trait]
    impl SubsystemBackend for ToggleFailBackend {
        fn name(&self) -> &'static str {
            "toggle-fail"
        }
        async fn capture_snapshot(
            &self,
            _profile: &Profile,
            _paths: &SystemPaths,
            _snapshot_dir: &Path,
        ) -> Result<()> {
            Ok(())
        }
        async fn apply_runtime(
            &self,
            _profile: &Profile,
            _paths: &SystemPaths,
            _timeout_secs: u64,
        ) -> Result<BackendOutcome> {
            if self.fail_apply.load(Ordering::SeqCst) {
                anyhow::bail!("injected apply failure");
            }
            Ok(BackendOutcome::default())
        }
        async fn persist_confirmed(
            &self,
            _profile: &Profile,
            _paths: &SystemPaths,
            _snapshot_dir: &Path,
        ) -> Result<BackendOutcome> {
            if self.fail_confirm.load(Ordering::SeqCst) {
                anyhow::bail!("injected confirm failure");
            }
            Ok(BackendOutcome::default())
        }
        async fn rollback(
            &self,
            _paths: &SystemPaths,
            _snapshot_dir: &Path,
        ) -> Result<BackendOutcome> {
            Ok(BackendOutcome::default())
        }
        async fn diff(&self, _profile: &Profile, _paths: &SystemPaths) -> Result<Vec<DiffItem>> {
            Ok(Vec::new())
        }
        async fn audit(&self, _profile: &Profile, _paths: &SystemPaths) -> Result<Vec<AuditItem>> {
            Ok(Vec::new())
        }
    }

    let tmp = TempDir::new().unwrap();
    let cfg = test_cfg(tmp.path());
    fs::create_dir_all(&cfg.state_dir).unwrap();
    let mock = MockSystemOps::default();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(mock),
    };

    let prof: Profile =
        toml::from_str("[meta]\nname = \"r1-prof\"\ndescription = \"R1\"\n").unwrap();
    let canon = toml::to_string_pretty(&prof).unwrap();
    let sha = "deadbeef".to_string();

    // Seed stored state.json with SignaturePolicy::Enforce
    let seed = ActiveState {
        active_profile: Some("r1-prof".to_string()),
        signature_policy: Some(SignaturePolicy::Enforce),
        ..Default::default()
    };
    fs::write(
        cfg.state_dir.join("state.json"),
        serde_json::to_string_pretty(&seed).unwrap(),
    )
    .unwrap();

    let fail_apply = Arc::new(AtomicBool::new(false));
    let fail_confirm = Arc::new(AtomicBool::new(false));
    let make_mgr = |policy: SignaturePolicy| {
        TransactionManager::new(
            cfg.state_dir.clone(),
            paths.clone(),
            vec![Box::new(ToggleFailBackend {
                fail_apply: fail_apply.clone(),
                fail_confirm: fail_confirm.clone(),
            })],
            false,
        )
        .with_signature_policy(policy)
    };

    // 1. Successful begin_apply + confirm under weaker Off/Warn must preserve Enforce
    let warn_mgr = make_mgr(SignaturePolicy::Warn);
    let tx1 = warn_mgr
        .begin_apply(&prof, &canon, sha.clone(), Some(30))
        .await
        .unwrap();
    assert_eq!(
        warn_mgr.load_state().unwrap().signature_policy,
        Some(SignaturePolicy::Enforce)
    );
    warn_mgr.confirm(Some(&tx1.transaction_id)).await.unwrap();
    assert_eq!(
        warn_mgr.load_state().unwrap().signature_policy,
        Some(SignaturePolicy::Enforce)
    );

    // 2. Injected confirm failure under Off triggers rollback and still preserves Enforce
    let off_mgr = make_mgr(SignaturePolicy::Off);
    let tx2 = off_mgr
        .begin_apply(&prof, &canon, sha.clone(), Some(30))
        .await
        .unwrap();
    fail_confirm.store(true, Ordering::SeqCst);
    let confirm_err = off_mgr
        .confirm(Some(&tx2.transaction_id))
        .await
        .expect_err("injected confirm failure must fail");
    assert!(format!("{confirm_err:#}").contains("injected confirm failure"));
    let st_after_confirm_fail = off_mgr.load_state().unwrap();
    assert!(st_after_confirm_fail.pending_transaction.is_none());
    assert_eq!(
        st_after_confirm_fail.signature_policy,
        Some(SignaturePolicy::Enforce)
    );
    fail_confirm.store(false, Ordering::SeqCst);

    // 3. Injected apply failure under Off triggers rollback and still preserves Enforce
    fail_apply.store(true, Ordering::SeqCst);
    let apply_err = off_mgr
        .begin_apply(&prof, &canon, sha.clone(), Some(30))
        .await
        .expect_err("injected apply failure must fail");
    assert!(format!("{apply_err:#}").contains("injected apply failure"));
    let st_after_apply_fail = off_mgr.load_state().unwrap();
    assert!(st_after_apply_fail.pending_transaction.is_none());
    assert_eq!(
        st_after_apply_fail.signature_policy,
        Some(SignaturePolicy::Enforce)
    );
    fail_apply.store(false, Ordering::SeqCst);

    // 4. Watchdog arm failure restores previous signature_policy (Warn -> Enforce -> restored Warn)
    let warn_seed = ActiveState {
        active_profile: Some("r1-prof".to_string()),
        signature_policy: Some(SignaturePolicy::Warn),
        ..Default::default()
    };
    fs::write(
        cfg.state_dir.join("state.json"),
        serde_json::to_string_pretty(&warn_seed).unwrap(),
    )
    .unwrap();
    // enable_watchdog = true with non-root test binary causes arm_external_watchdog to fail cleanly
    let wd_mgr = TransactionManager::new(
        cfg.state_dir.clone(),
        paths.clone(),
        vec![Box::new(ToggleFailBackend {
            fail_apply: fail_apply.clone(),
            fail_confirm: fail_confirm.clone(),
        })],
        true,
    )
    .with_signature_policy(SignaturePolicy::Enforce);
    let wd_err = wd_mgr
        .begin_apply(&prof, &canon, sha, Some(30))
        .await
        .expect_err("watchdog arm must fail in unprivileged test harness");
    assert!(
        format!("{wd_err:#}").contains("rollback watchdog failed to arm"),
        "unexpected watchdog error: {wd_err:#}"
    );
    let st_after_wd_fail = wd_mgr.load_state().unwrap();
    assert!(st_after_wd_fail.pending_transaction.is_none());
    assert_eq!(
        st_after_wd_fail.signature_policy,
        Some(SignaturePolicy::Warn)
    );
}

#[tokio::test]
async fn repair_refuses_dangling_state_symlink_unreadable_watchdogs_and_creates_no_lock() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    // 1. Refused missing state.json + active watchdog must NOT create state_dir or state.lock
    let tmp1 = TempDir::new().unwrap();
    let mut cfg1 = test_cfg(tmp1.path());
    cfg1.dry_run_mode = false;
    let wd_dir1 = cfg1.run_root.join("systemd/transient");
    fs::create_dir_all(&wd_dir1).unwrap();
    let wd_timer1 = wd_dir1.join("secure-profile-rollback-nolock.timer");
    fs::write(&wd_timer1, "[Timer]\nOnActiveSec=60s\n").unwrap();
    let mock1 = MockSystemOps::default();
    let paths1 = SystemPaths {
        state_dir: cfg1.state_dir.clone(),
        run_root: cfg1.run_root.clone(),
        etc_root: cfg1.etc_root.clone(),
        dry_run_root: cfg1.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(mock1.clone()),
    };
    let mgr1 = build_tx_manager_with_ops(&cfg1, paths1.ops.clone());
    if cfg1.state_dir.exists() {
        fs::remove_dir_all(&cfg1.state_dir).unwrap();
    }
    assert!(!cfg1.state_dir.exists());
    let err1 = run_repair(
        &cfg1,
        &mgr1,
        &paths1,
        &RepairOptions {
            fix_safe: true,
            ..Default::default()
        },
    )
    .await
    .expect_err("missing state.json + watchdog must fail closed");
    assert!(err1
        .to_string()
        .contains("is missing while rollback watchdog"));
    assert!(
        !cfg1.state_dir.join("state.lock").exists(),
        "refused repair must not create state.lock"
    );
    assert!(wd_timer1.exists());
    assert!(mock1.state.lock().unwrap().systemctl_calls.is_empty());

    // 2. Dangling symlink state.json + watchdog + stale tmp file -> fail closed, no lock/unlink/stop
    let tmp2 = TempDir::new().unwrap();
    let mut cfg2 = test_cfg(tmp2.path());
    cfg2.dry_run_mode = false;
    fs::create_dir_all(&cfg2.state_dir).unwrap();
    symlink(
        "/nonexistent/dangling-state.json",
        cfg2.state_dir.join("state.json"),
    )
    .unwrap();
    let stale_tmp = cfg2.state_dir.join("leftover.tmp");
    fs::write(&stale_tmp, "keep").unwrap();
    let wd_dir2 = cfg2.run_root.join("systemd/transient");
    fs::create_dir_all(&wd_dir2).unwrap();
    let wd_timer2 = wd_dir2.join("secure-profile-rollback-dangling.timer");
    fs::write(&wd_timer2, "[Timer]\nOnActiveSec=60s\n").unwrap();
    let mock2 = MockSystemOps::default();
    let paths2 = SystemPaths {
        state_dir: cfg2.state_dir.clone(),
        run_root: cfg2.run_root.clone(),
        etc_root: cfg2.etc_root.clone(),
        dry_run_root: cfg2.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(mock2.clone()),
    };
    let mgr2 = build_tx_manager_with_ops(&cfg2, paths2.ops.clone());

    let err2 = run_repair(
        &cfg2,
        &mgr2,
        &paths2,
        &RepairOptions {
            fix_safe: true,
            ..Default::default()
        },
    )
    .await
    .expect_err("dangling state.json symlink must fail closed");
    assert!(
        err2.to_string().contains("symlink"),
        "unexpected dangling symlink error: {err2}"
    );
    assert!(wd_timer2.exists(), "watchdog unit must not be unlinked");
    assert!(
        stale_tmp.exists(),
        "tmp file must not be removed on refusal"
    );
    assert!(
        !cfg2.state_dir.join("state.lock").exists(),
        "state.lock must not be created on dangling symlink refusal"
    );
    assert!(mock2.state.lock().unwrap().systemctl_calls.is_empty());

    // Read-only scan must also flag dangling symlink state.json as Error (not Ok)
    let scan2 = run_repair(&cfg2, &mgr2, &paths2, &RepairOptions::default())
        .await
        .unwrap();
    assert_eq!(scan2.state, CheckHealth::Error);

    // 3. Unreadable /run/systemd/transient (EACCES) -> mutating repair fails closed with no lock
    if rustix::process::geteuid().as_raw() != 0 {
        let tmp3 = TempDir::new().unwrap();
        let mut cfg3 = test_cfg(tmp3.path());
        cfg3.dry_run_mode = false;
        let wd_dir3 = cfg3.run_root.join("systemd/transient");
        fs::create_dir_all(&wd_dir3).unwrap();
        fs::set_permissions(&wd_dir3, fs::Permissions::from_mode(0o000)).unwrap();

        let mock3 = MockSystemOps::default();
        let paths3 = SystemPaths {
            state_dir: cfg3.state_dir.clone(),
            run_root: cfg3.run_root.clone(),
            etc_root: cfg3.etc_root.clone(),
            dry_run_root: cfg3.dry_run_root.clone(),
            dry_run_mode: false,
            ops: Arc::new(mock3.clone()),
        };
        let mgr3 = build_tx_manager_with_ops(&cfg3, paths3.ops.clone());
        let res3 = run_repair(
            &cfg3,
            &mgr3,
            &paths3,
            &RepairOptions {
                fix_safe: true,
                ..Default::default()
            },
        )
        .await;
        fs::set_permissions(&wd_dir3, fs::Permissions::from_mode(0o700)).unwrap();

        let err3 = res3.expect_err("unreadable watchdog directory must fail closed");
        assert!(
            format!("{err3:#}").contains("could not be inspected"),
            "unexpected EACCES watchdog error: {err3:#}"
        );
        assert!(!cfg3.state_dir.join("state.lock").exists());
        assert!(mock3.state.lock().unwrap().systemctl_calls.is_empty());
    }
}
