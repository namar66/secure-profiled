use anyhow::Result;
use async_trait::async_trait;
use secure_profiled::audit_log::parse_since_duration;
use secure_profiled::backends::SystemPaths;
use secure_profiled::dbus_service::{SecureProfileService, OBJECT_PATH};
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
}

#[derive(Clone, Default)]
struct MockSystemOps {
    state: Arc<Mutex<MockHostState>>,
}

impl MockSystemOps {
    fn new_clean() -> Self {
        let mut st = MockHostState {
            fw_zone: "public".to_string(),
            fw_runtime_svcs: vec!["ssh".to_string(), "cockpit".to_string(), "dhcpv6-client".to_string()],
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
    async fn is_unit_active(&self, unit: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .active_units
            .iter()
            .any(|u| u == unit)
    }
    async fn run_systemctl(&self, _args: &[&str]) -> Result<()> {
        Ok(())
    }
    async fn restorecon(&self, _path: &Path) {}
    async fn analyze_unit_security_json(&self, _unit: &str) -> Result<String> {
        Ok("[]".to_string())
    }
    async fn query_unit_properties(
        &self,
        _unit: &str,
        _props: &[&str],
    ) -> Result<HashMap<String, String>> {
        Ok(HashMap::new())
    }
    async fn run_probe_command(&self, _cmd: &str) -> Result<()> {
        Ok(())
    }
    async fn resolved_live_properties(&self) -> HashMap<String, String> {
        HashMap::new()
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
    let cfg = AppConfig {
        profiles_dir: Path::new(env!("CARGO_MANIFEST_DIR")).join("profiles"),
        etc_profiles_dir: root.join("etc-profiles"),
        signatures_dir: root.join("signatures"),
        trusted_keys_dir: root.join("trusted-keys.d"),
        vendor_trusted_keys_dir: root.join("vendor-trusted-keys.d"),
        state_dir: root.join("state"),
        run_root: root.join("run"),
        etc_root: root.join("etc"),
        dry_run_mode: false,
        enable_watchdog: false,
        ..AppConfig::default()
    };
    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();
    fs::create_dir_all(&cfg.state_dir).unwrap();
    fs::create_dir_all(&cfg.run_root).unwrap();
    fs::create_dir_all(&cfg.etc_root).unwrap();
    cfg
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

    // Selected run-2 (not run-1's sysrq), mapped 3 sysctls, and kept service_cups_disabled unmapped
    assert_eq!(rep.mapped_controls.len(), 3);
    assert_eq!(rep.unmapped_rules.len(), 1);
    assert!(rep
        .rendered_profile_toml
        .contains("\"net.ipv4.conf.all.rp_filter\" = 1"));
    assert!(rep
        .rendered_profile_toml
        .contains("\"fs.protected_symlinks\" = 1"));
    assert!(!rep.rendered_profile_toml.contains("kernel.sysrq"));

    let unclosed = r#"<rule-result idref="r1"><result>fail</result>"#;
    assert!(parse_oscap_xml_results(unclosed).is_err());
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
        .unwrap()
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
    assert_eq!(svc.trigger_drift_check(hdr).await.unwrap(), 1);

    svc.check_runtime_drift_once().await.unwrap();
    assert_eq!(
        serde_json::to_value(CheckHealth::Ok).unwrap(),
        serde_json::json!("ok")
    );
}
