mod fake_host_common;

use fake_host_common::setup_host_env;
use secure_profiled::backends::SystemPaths;
use secure_profiled::{build_loader, build_tx_manager_with_ops};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn override_spec(
    name: &str,
    inherits: &str,
    key: &str,
    value: i64,
) -> secure_profiled::advisor::WizardSpec {
    let mut sysctl_overrides = BTreeMap::new();
    sysctl_overrides.insert(key.to_string(), value);
    secure_profiled::advisor::WizardSpec {
        name: name.to_string(),
        role: secure_profiled::advisor::AdvisorRole::Workstation,
        inherits: inherits.to_string(),
        sysctl_overrides,
        ..Default::default()
    }
}

fn run_offline_wizard(
    cfg: &secure_profiled::AppConfig,
    name: &str,
    inherits: &str,
) -> std::process::Output {
    run_offline_wizard_with_policy(cfg, name, inherits, "off", true)
}

fn run_offline_wizard_with_policy(
    cfg: &secure_profiled::AppConfig,
    name: &str,
    inherits: &str,
    signature_policy: &str,
    acknowledge_one_way: bool,
) -> std::process::Output {
    use std::process::Command;

    let mut command = Command::new(env!("CARGO_BIN_EXE_secureprofilectl"));
    command.args([
        "--offline",
        "--no-watchdog",
        "--signature-policy",
        signature_policy,
        "--facts-export",
        "false",
        "--profiles-dir",
        cfg.profiles_dir.to_str().unwrap(),
        "--etc-profiles-dir",
        cfg.etc_profiles_dir.to_str().unwrap(),
        "--signatures-dir",
        cfg.signatures_dir.to_str().unwrap(),
        "--trusted-keys-dir",
        cfg.trusted_keys_dir.to_str().unwrap(),
        "--vendor-trusted-keys-dir",
        cfg.vendor_trusted_keys_dir.to_str().unwrap(),
        "--state-dir",
        cfg.state_dir.to_str().unwrap(),
        "--run-root",
        cfg.run_root.to_str().unwrap(),
        "--etc-root",
        cfg.etc_root.to_str().unwrap(),
    ]);
    command.args([
        "wizard",
        "--non-interactive",
        "--name",
        name,
        "--inherits",
        inherits,
        "--role",
        "server",
    ]);
    if acknowledge_one_way {
        command.arg("--acknowledge-one-way");
    }
    command.output().unwrap()
}

// ---------------------------------------------------------------------------------------------
// advisor: systemd-analyze security parsing, SSH lockout safety, and live --probe fallback
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn advisor_analyzes_unit_and_falls_back_on_strict_protect_system_probe() {
    use secure_profiled::advisor::{
        analyze_unit, suggest_profile, AdvisorRole, AdvisorStrictness, ProbeOutcome,
        UnitProbeOptions,
    };

    let (_tmp, cfg, host) = setup_host_env();
    let sample_json = serde_json::json!([
        {"name": "PrivateTmp=", "description": "Private /tmp", "exposure": "0.2", "set": false},
        {"name": "ProtectSystem=", "description": "Protect OS tree", "exposure": "0.4", "set": false},
        {"name": "ProtectHome=", "description": "Protect /home", "exposure": "0.2", "set": false},
        {"name": "NoNewPrivileges=", "description": "No new privs", "exposure": "0.2", "set": false},
        {"name": "UMask=", "description": "File creation mask", "exposure": "0.1", "set": false},
        {"name": "RemoveIPC=", "description": "Not applicable", "exposure": null, "set": null},
        {"name": "LockPersonality=", "description": "Lock personality", "exposure": null, "set": true}
    ])
    .to_string();

    {
        let mut st = host.inner.lock().unwrap();
        st.unit_security_json
            .insert("nginx.service".to_string(), sample_json.clone());
        st.unit_security_json
            .insert("sshd.service".to_string(), sample_json);
        st.fail_unit_on_strict_protect_system
            .insert("nginx.service".to_string());
        st.listening_ports.insert(22);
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

    // 1. SSH unit must never receive NoNewPrivileges or ProtectHome suggestions
    let ssh_rep = analyze_unit(
        &paths,
        "sshd.service",
        AdvisorStrictness::Strict,
        &UnitProbeOptions::default(),
    )
    .await
    .unwrap();
    assert!(!ssh_rep
        .suggestions
        .iter()
        .any(|s| matches!(s.directive.as_str(), "NoNewPrivileges" | "ProtectHome")));
    assert!(ssh_rep
        .suggestions
        .iter()
        .any(|s| s.directive == "PrivateTmp"));

    // 2. Live probe on nginx.service: ProtectSystem="strict" fails -> automatically falls back to "full"
    let nginx_rep = analyze_unit(
        &paths,
        "nginx.service",
        AdvisorStrictness::Strict,
        &UnitProbeOptions {
            run_probe: true,
            settle_millis: 0,
            test_cmd: Some("true".to_string()),
        },
    )
    .await
    .unwrap();
    let ps = nginx_rep
        .suggestions
        .iter()
        .find(|s| s.directive == "ProtectSystem")
        .expect("ProtectSystem suggestion");
    assert_eq!(ps.suggested_value.as_str(), Some("full"));
    assert_eq!(ps.probe_status, Some(ProbeOutcome::Passed));
    // Temporary probe drop-in must be cleaned up afterwards
    assert!(!cfg
        .run_root
        .join("systemd/system/nginx.service.d/90-secure-profiled-probe.conf")
        .exists());

    // 3. Profile suggestion detects live TCP/80 (http) and TCP/22 (ssh)
    let prof_rep = suggest_profile(&cfg, &paths, "auto-web", AdvisorRole::Server, "base")
        .await
        .unwrap();
    assert!(prof_rep.rendered_profile_toml.contains("\"http\""));
    assert!(prof_rep.rendered_profile_toml.contains("\"ssh\""));
}

// ---------------------------------------------------------------------------------------------
// critical recovery units & vendor ProtectSystem=strict exceptions
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn critical_recovery_units_and_vendor_strict_chronyd_are_guarded() {
    use secure_profiled::advisor::{analyze_unit, AdvisorStrictness, UnitProbeOptions};

    let (_tmp, cfg, host) = setup_host_env();
    let chrony_json = serde_json::json!([
        {"name": "NoNewPrivileges=", "description": "No new privs", "exposure": "0.2", "set": false},
        {"name": "ProtectClock=", "description": "Protect clock", "exposure": "0.2", "set": false},
        {"name": "PrivateDevices=", "description": "Private devices", "exposure": "0.2", "set": false},
        {"name": "RestrictRealtime=", "description": "Restrict realtime", "exposure": "0.1", "set": false},
        {"name": "UMask=", "description": "File creation mask", "exposure": "0.1", "set": false},
        {"name": "ProtectSystem=", "description": "Protect OS tree", "exposure": null, "set": true},
        {"name": "ProtectHome=", "description": "Protect /home", "exposure": null, "set": true},
        {"name": "PrivateTmp=", "description": "Private /tmp", "exposure": null, "set": true},
        {"name": "ProtectKernelTunables=", "description": "Protect tunables", "exposure": null, "set": true},
        {"name": "ProtectKernelModules=", "description": "Protect modules", "exposure": null, "set": true},
        {"name": "ProtectKernelLogs=", "description": "Protect kmsg", "exposure": null, "set": true},
        {"name": "ProtectControlGroups=", "description": "Protect cgroups", "exposure": null, "set": true},
        {"name": "LockPersonality=", "description": "Lock personality", "exposure": null, "set": true},
        {"name": "MemoryDenyWriteExecute=", "description": "W^X", "exposure": null, "set": true},
        {"name": "RestrictNamespaces=", "description": "Restrict namespaces", "exposure": null, "set": true},
        {"name": "RestrictSUIDSGID=", "description": "Restrict SUID", "exposure": null, "set": true}
    ])
    .to_string();

    {
        let mut st = host.inner.lock().unwrap();
        st.unit_security_json
            .insert("chronyd.service".to_string(), chrony_json);
        let mut props = BTreeMap::new();
        props.insert("ProtectSystem".to_string(), "strict".to_string());
        props.insert("NoNewPrivileges".to_string(), "no".to_string());
        props.insert("DevicePolicy".to_string(), "closed".to_string());
        st.unit_properties
            .insert("chronyd.service".to_string(), props);
    }

    // Profile targeting `emergency.service` or `rescue.service` must fail validation
    for crit in ["emergency.service", "rescue.service", "dbus.service"] {
        fs::write(
            cfg.etc_profiles_dir.join("bad-crit.toml"),
            format!(
                "[meta]\nname = \"bad-crit\"\n[services.hardening]\ntargets = [\"{}\"]\n[services.hardening.directives]\nPrivateTmp = true\n",
                crit
            ),
        )
        .unwrap();
        assert!(
            build_loader(&cfg).load_resolved("bad-crit").is_err(),
            "profile targeting critical unit '{}' must be rejected",
            crit
        );
    }

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };

    // Advisor must refuse analyzing `emergency.service`
    assert!(analyze_unit(
        &paths,
        "emergency.service",
        AdvisorStrictness::Strict,
        &UnitProbeOptions::default(),
    )
    .await
    .is_err());

    // Advisor on vendor ProtectSystem=strict `chronyd.service` skips ProtectClock & NoNewPrivileges
    let rep = analyze_unit(
        &paths,
        "chronyd.service",
        AdvisorStrictness::Strict,
        &UnitProbeOptions::default(),
    )
    .await
    .unwrap();
    assert!(!rep.suggestions.iter().any(|s| matches!(
        s.directive.as_str(),
        "ProtectClock" | "NoNewPrivileges" | "PrivateDevices" | "RestrictRealtime"
    )));
    assert!(rep.suggestions.iter().any(|s| s.directive == "UMask"));
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.contains("ProtectSystem=strict")));
    // With 1/5 unhardened controls, estimated exposure is ~2.0 (<= 4.0) -> recommend leaving untouched
    assert!(rep.recommend_leave_untouched);
    assert!(rep
        .rendered_toml_override
        .contains("leave this vendor unit unmodified"));
}

// ---------------------------------------------------------------------------------------------
// v1.1.0-rc.3 P1/P2 regression tests: parent meta.name enforcement, manually opened firewall
// service vs active profile, and global resolved drop-in ordering + /dev/null masks
// ---------------------------------------------------------------------------------------------

#[test]
fn enforce_rejects_renamed_signed_parent_profile() {
    use secure_profiled::signing::{generate_keypair, sign_profile_file, SignaturePolicy};

    let (_tmp, mut cfg, _host) = setup_host_env();
    cfg.signature_policy = SignaturePolicy::Enforce;

    let priv_key = cfg.state_dir.join("signing.key");
    let pub_key = cfg.trusted_keys_dir.join("admin.pub");
    generate_keypair(&priv_key, &pub_key).unwrap();

    // Sign `desktop-gaming` legitimately, then copy both `.toml` and `.toml.sig` to `base.toml`
    // in `etc_profiles_dir` to attempt a signed-parent substitution attack.
    let desk_src = cfg.profiles_dir.join("desktop-gaming.toml");
    let desk_copy = cfg.etc_profiles_dir.join("desktop-gaming.toml");
    fs::copy(&desk_src, &desk_copy).unwrap();
    let sig_copy = sign_profile_file(&desk_copy, &priv_key).unwrap();

    fs::copy(&desk_copy, cfg.etc_profiles_dir.join("base.toml")).unwrap();
    fs::copy(&sig_copy, cfg.etc_profiles_dir.join("base.toml.sig")).unwrap();

    // Sign child `cis-server-l1`
    let srv_src = cfg.profiles_dir.join("cis-server-l1.toml");
    let srv_copy = cfg.etc_profiles_dir.join("cis-server-l1.toml");
    fs::copy(&srv_src, &srv_copy).unwrap();
    sign_profile_file(&srv_copy, &priv_key).unwrap();

    let loader = build_loader(&cfg);
    let err = loader
        .load_resolved("cis-server-l1")
        .expect_err("renamed signed parent profile must be rejected");
    assert!(
        err.to_string().contains("meta.name"),
        "unexpected error: {}",
        err
    );
}

#[test]
fn vendor_profiles_can_be_signed_and_verified_via_etc_signatures_dir() {
    use secure_profiled::signing::{
        detached_sig_target, generate_keypair, sign_profile_to_sig_path, SignaturePolicy,
    };
    use std::os::unix::fs::PermissionsExt;

    let (tmp, mut cfg, _host) = setup_host_env();
    // Simulate a read-only /usr/lib/secure-profiled/profiles directory
    let ro_vendor = tmp.path().join("ro-usr-profiles");
    fs::create_dir_all(&ro_vendor).unwrap();
    fs::copy(
        cfg.profiles_dir.join("base.toml"),
        ro_vendor.join("base.toml"),
    )
    .unwrap();
    fs::copy(
        cfg.profiles_dir.join("desktop-gaming.toml"),
        ro_vendor.join("desktop-gaming.toml"),
    )
    .unwrap();
    struct VendorPermGuard(PathBuf);
    impl Drop for VendorPermGuard {
        fn drop(&mut self) {
            fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755)).ok();
        }
    }
    fs::set_permissions(&ro_vendor, fs::Permissions::from_mode(0o555)).unwrap();
    let _ro_guard = VendorPermGuard(ro_vendor.clone());

    cfg.profiles_dir = ro_vendor.clone();
    cfg.signatures_dir = tmp.path().join("etc-signatures");
    cfg.signature_policy = SignaturePolicy::Enforce;

    let priv_key = cfg.state_dir.join("signing.key");
    let pub_key = cfg.trusted_keys_dir.join("admin.pub");
    generate_keypair(&priv_key, &pub_key).unwrap();

    // Sign both vendor profiles into `/etc/secure-profiled/signatures/` without writing to `/usr`
    sign_profile_to_sig_path(
        &ro_vendor.join("base.toml"),
        &priv_key,
        &detached_sig_target(
            &ro_vendor.join("base.toml"),
            &ro_vendor,
            &cfg.signatures_dir,
        ),
    )
    .unwrap();
    sign_profile_to_sig_path(
        &ro_vendor.join("desktop-gaming.toml"),
        &priv_key,
        &detached_sig_target(
            &ro_vendor.join("desktop-gaming.toml"),
            &ro_vendor,
            &cfg.signatures_dir,
        ),
    )
    .unwrap();

    let loader = build_loader(&cfg);
    let rep = loader.verify_profile_signatures("desktop-gaming").unwrap();
    assert!(rep.verified);
    assert!(loader.load_resolved("desktop-gaming").is_ok());

    drop(_ro_guard);
}

#[tokio::test]
async fn wizard_builds_probes_and_saves_tailored_server_and_workstation_profiles() {
    use secure_profiled::advisor::{
        build_wizard_profile, AdvisorRole, AdvisorStrictness, WizardSpec,
    };

    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        st.secure_boot = Some(true);
        st.active_units.insert("nginx.service".to_string());
        st.listening_ports.insert(22);
        st.listening_ports.insert(443);
        st.unit_security_json.insert(
            "nginx.service".to_string(),
            r#"[
                {"name":"ProtectSystem=","exposure":0.4,"set":false},
                {"name":"PrivateTmp=","exposure":0.2,"set":false},
                {"name":"NoNewPrivileges=","exposure":0.2,"set":false}
            ]"#
            .to_string(),
        );
        let mut nginx_props = BTreeMap::new();
        nginx_props.insert("ActiveState".to_string(), "active".to_string());
        nginx_props.insert("SubState".to_string(), "running".to_string());
        nginx_props.insert("Result".to_string(), "success".to_string());
        nginx_props.insert("NRestarts".to_string(), "0".to_string());
        nginx_props.insert("Type".to_string(), "forking".to_string());
        st.unit_properties
            .insert("nginx.service".to_string(), nginx_props);
        st.fail_unit_on_strict_protect_system
            .insert("nginx.service".to_string());
    }

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };

    let spec = WizardSpec {
        name: "my-web-server".to_string(),
        description: Some("Custom hardened web server".to_string()),
        role: AdvisorRole::Server,
        inherits: "cis-server-l1".to_string(),
        firewall_zone: Some("drop".to_string()),
        open_services: Some(vec!["ssh".to_string(), "https".to_string()]),
        dnssec: None,
        dns_over_tls: None,
        multicast_dns: None,
        containers_or_flatpak: Some(true),
        check_secure_boot: Some(true),
        harden_units: vec!["nginx.service".to_string()],
        unit_strictness: AdvisorStrictness::Strict,
        probe_units: true,
        test_cmd: None,
        sysctl_overrides: Default::default(),
    };

    let report = build_wizard_profile(&cfg, &paths, &spec).await.unwrap();
    assert_eq!(report.name, "my-web-server");
    assert_eq!(report.unit_reports.len(), 1);
    assert!(report.unit_reports[0].probe_executed);

    // Save to etc_profiles_dir and verify ProfileLoader resolves & validates it cleanly
    let saved_path = cfg.etc_profiles_dir.join("my-web-server.toml");
    fs::write(&saved_path, &report.rendered_profile_toml).unwrap();

    let loader = build_loader(&cfg);
    let (resolved, _, _) = loader.load_resolved("my-web-server").unwrap();
    assert_eq!(resolved.meta.name, "my-web-server");
    assert!(resolved.meta.check_secure_boot);
    assert!(resolved
        .network
        .firewall
        .open_services
        .contains(&"https".to_string()));
    assert!(resolved
        .services
        .hardening
        .targets
        .contains(&"nginx.service".to_string()));
    let nginx_ov = resolved.services.overrides.get("nginx.service").unwrap();
    assert_eq!(
        nginx_ov.get("ProtectSystem").and_then(|v| v.as_str()),
        Some("full"),
        "wizard --probe-units must fall back from ProtectSystem=strict to full"
    );
}

#[tokio::test]
async fn wizard_propagates_parent_load_errors() {
    use secure_profiled::advisor::{
        build_wizard_profile, suggest_profile, AdvisorRole, WizardSpec,
    };
    use secure_profiled::signing::{generate_keypair, sign_profile_file, SignaturePolicy};

    let (_tmp, mut cfg, host) = setup_host_env();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };
    let spec = |name: &str, parent: &str| WizardSpec {
        name: name.to_string(),
        role: AdvisorRole::Server,
        inherits: parent.to_string(),
        ..Default::default()
    };
    let parent_error = |err: anyhow::Error, parent: &str| {
        let message = format!("{err:#}");
        assert!(
            message.contains(&format!("Failed to load parent profile '{parent}'")),
            "{message}"
        );
        message
    };

    let err = suggest_profile(
        &cfg,
        &paths,
        "missing-parent-child",
        AdvisorRole::Server,
        "missing-parent",
    )
    .await
    .expect_err("missing parent must not be ignored");
    let _message = parent_error(err, "missing-parent");

    fs::write(
        cfg.etc_profiles_dir.join("unreadable-parent.toml"),
        b"\xff\xfe",
    )
    .unwrap();
    let err = build_wizard_profile(
        &cfg,
        &paths,
        &spec("unreadable-parent-child", "unreadable-parent"),
    )
    .await
    .expect_err("unreadable parent must not be ignored");
    let message = parent_error(err, "unreadable-parent");
    assert!(
        message.contains("UTF-8") || message.contains("utf-8"),
        "{message}"
    );

    fs::create_dir_all(&cfg.state_dir).unwrap();
    fs::create_dir_all(&cfg.trusted_keys_dir).unwrap();
    let priv_key = cfg.state_dir.join("wizard-parent.key");
    let pub_key = cfg.trusted_keys_dir.join("wizard-parent.pub");
    generate_keypair(&priv_key, &pub_key).unwrap();
    let parent_path = cfg.etc_profiles_dir.join("invalid-signature-parent.toml");
    fs::write(
        &parent_path,
        "[meta]\nname = \"invalid-signature-parent\"\n",
    )
    .unwrap();
    sign_profile_file(&parent_path, &priv_key).unwrap();
    fs::write(
        &parent_path,
        "[meta]\nname = \"invalid-signature-parent\"\ndescription = \"tampered\"\n",
    )
    .unwrap();
    cfg.signature_policy = SignaturePolicy::Enforce;

    let err = build_wizard_profile(
        &cfg,
        &paths,
        &spec("invalid-signature-child", "invalid-signature-parent"),
    )
    .await
    .expect_err("invalid parent signature must not be ignored");
    let message = parent_error(err, "invalid-signature-parent");
    assert!(
        message.contains("Signature verification failed") || message.contains("SHA-256 mismatch"),
        "{message}"
    );
}

#[test]
fn offline_wizard_validates_candidate_before_creating_or_overwriting() {
    let (_tmp, cfg, _host) = setup_host_env();
    fs::write(
        cfg.etc_profiles_dir.join("legacy-parent.toml"),
        r#"[meta]
name = "legacy-parent"

[kernel.sysctl]
"kernel.randomize_va_space" = { min = 1 }
"#,
    )
    .unwrap();
    let target = cfg.etc_profiles_dir.join("legacy-child.toml");

    let first = run_offline_wizard(&cfg, "legacy-child", "legacy-parent");
    let first_message = format!(
        "{}{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        !first.status.success(),
        "invalid merged candidate was written: {first_message}"
    );
    assert!(
        first_message.contains("Range rules are not allowed"),
        "{first_message}"
    );
    assert!(!target.exists(), "invalid candidate created {target:?}");

    fs::write(&target, "original content\n").unwrap();
    let second = run_offline_wizard(&cfg, "legacy-child", "legacy-parent");
    let second_message = format!(
        "{}{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(
        !second.status.success(),
        "invalid merged candidate overwrote an existing file: {second_message}"
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), "original content\n");
}

#[test]
fn offline_wizard_parent_errors_preserve_destination_files() {
    use secure_profiled::signing::{generate_keypair, sign_profile_file};

    let (_tmp, cfg, _host) = setup_host_env();
    fs::write(
        cfg.etc_profiles_dir.join("unreadable-parent.toml"),
        b"\xff\xfe",
    )
    .unwrap();

    fs::create_dir_all(&cfg.state_dir).unwrap();
    fs::create_dir_all(&cfg.trusted_keys_dir).unwrap();
    let priv_key = cfg.state_dir.join("offline-parent.key");
    let pub_key = cfg.trusted_keys_dir.join("offline-parent.pub");
    generate_keypair(&priv_key, &pub_key).unwrap();
    let invalid_parent = cfg.etc_profiles_dir.join("invalid-signature-parent.toml");
    fs::write(
        &invalid_parent,
        "[meta]\nname = \"invalid-signature-parent\"\n",
    )
    .unwrap();
    sign_profile_file(&invalid_parent, &priv_key).unwrap();
    fs::write(
        &invalid_parent,
        "[meta]\nname = \"invalid-signature-parent\"\ndescription = \"tampered\"\n",
    )
    .unwrap();

    let output_message = |output: &std::process::Output| {
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    };

    for (parent, signature_policy) in [
        ("missing-parent", "off"),
        ("unreadable-parent", "off"),
        ("invalid-signature-parent", "enforce"),
    ] {
        let child = format!("{parent}-child");
        let target = cfg.etc_profiles_dir.join(format!("{child}.toml"));
        for destination_exists in [false, true] {
            if destination_exists {
                fs::write(&target, "original content\n").unwrap();
            }
            let output =
                run_offline_wizard_with_policy(&cfg, &child, parent, signature_policy, true);
            let message = output_message(&output);
            assert!(
                !output.status.success(),
                "parent '{parent}' unexpectedly allowed saving with destination_exists={destination_exists}: {message}"
            );
            assert!(message.contains(parent), "{message}");
            if destination_exists {
                assert_eq!(fs::read_to_string(&target).unwrap(), "original content\n");
            } else {
                assert!(!target.exists(), "parent error created {target:?}");
            }
        }
    }
}

#[test]
fn offline_wizard_protects_active_pending_and_unreadable_state() {
    use secure_profiled::transaction::{ActiveState, PendingTransaction, TransactionPhase};

    let (_tmp, cfg, _host) = setup_host_env();
    let write_profile = |name: &str, inherits: &str| {
        fs::write(
            cfg.etc_profiles_dir.join(format!("{name}.toml")),
            format!("[meta]\nname = \"{name}\"\ninherits = \"{inherits}\"\n"),
        )
        .unwrap();
    };
    let write_state = |state: &ActiveState| {
        fs::create_dir_all(&cfg.state_dir).unwrap();
        fs::write(
            cfg.state_dir.join("state.json"),
            serde_json::to_string_pretty(state).unwrap(),
        )
        .unwrap();
    };
    let output_message = |output: &std::process::Output| {
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    };

    write_profile("active-parent", "base");
    write_profile("active-child", "active-parent");
    let active_target = cfg.etc_profiles_dir.join("active-parent.toml");
    let active_original = fs::read_to_string(&active_target).unwrap();
    write_state(&ActiveState {
        active_profile: Some("active-child".to_string()),
        ..Default::default()
    });
    let active = run_offline_wizard(&cfg, "active-parent", "base");
    let active_message = output_message(&active);
    assert!(
        !active.status.success(),
        "active inheritance chain was overwritten: {active_message}"
    );
    assert!(
        active_message.contains("active or pending profile or one of its parents"),
        "{active_message}"
    );
    assert_eq!(fs::read_to_string(&active_target).unwrap(), active_original);

    write_profile("pending-parent", "base");
    write_profile("pending-child", "pending-parent");
    let pending_target = cfg.etc_profiles_dir.join("pending-parent.toml");
    let pending_original = fs::read_to_string(&pending_target).unwrap();
    write_state(&ActiveState {
        pending_transaction: Some(PendingTransaction {
            transaction_id: "tx-pending".to_string(),
            target_profile: "pending-child".to_string(),
            target_sha256: "deadbeef".to_string(),
            timeout_secs: 30,
            phase: TransactionPhase::RuntimeApplied,
            started_epoch_secs: 0,
        }),
        ..Default::default()
    });
    let pending = run_offline_wizard(&cfg, "pending-parent", "base");
    let pending_message = output_message(&pending);
    assert!(
        !pending.status.success(),
        "pending inheritance chain was overwritten: {pending_message}"
    );
    assert!(
        pending_message.contains("active or pending profile or one of its parents"),
        "{pending_message}"
    );
    assert_eq!(
        fs::read_to_string(&pending_target).unwrap(),
        pending_original
    );

    fs::write(cfg.state_dir.join("state.json"), "{broken").unwrap();
    let state_target = cfg.etc_profiles_dir.join("state-child.toml");
    let corrupt = run_offline_wizard(&cfg, "state-child", "base");
    let corrupt_message = output_message(&corrupt);
    assert!(
        !corrupt.status.success(),
        "corrupt transaction state did not block write: {corrupt_message}"
    );
    assert!(
        corrupt_message.contains("transaction state cannot be verified"),
        "{corrupt_message}"
    );
    assert!(!state_target.exists());
}

#[tokio::test]
async fn wizard_signature_helper_relabels_detached_signature() {
    use secure_profiled::advisor::sign_wizard_profile_verified;
    use secure_profiled::backends::SafeDirectFileTarget;
    use secure_profiled::signing::{detached_sig_target_strict, generate_keypair};

    let (_tmp, cfg, host) = setup_host_env();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };
    fs::create_dir_all(&cfg.state_dir).unwrap();
    fs::create_dir_all(&cfg.trusted_keys_dir).unwrap();
    let priv_key = cfg.state_dir.join("wizard-signing.key");
    let pub_key = cfg.trusted_keys_dir.join("wizard-signing.pub");
    generate_keypair(&priv_key, &pub_key).unwrap();
    let target = cfg.etc_profiles_dir.join("signed-profile.toml");
    let content = b"[meta]\nname = \"signed-profile\"\n";
    let safe_target = SafeDirectFileTarget::open(&target, None).unwrap();
    safe_target.atomic_write(content, 0o644, None).unwrap();
    let target_sig =
        detached_sig_target_strict(&target, &cfg.profiles_dir, &cfg.signatures_dir).unwrap();

    let signature = sign_wizard_profile_verified(
        &paths,
        "signed-profile",
        &target,
        content,
        &safe_target,
        &priv_key,
        &target_sig,
        false,
    )
    .await
    .unwrap();

    assert_eq!(signature, target_sig);
    assert!(signature.exists());
    assert_eq!(
        host.inner.lock().unwrap().restorecon_calls,
        vec![target_sig]
    );
}

#[tokio::test]
async fn wizard_oneof_override_warns_about_exact_int_narrowing() {
    use secure_profiled::advisor::build_wizard_profile;
    use secure_profiled::profile::{Profile, SysctlRule};

    let (_tmp, cfg, host) = setup_host_env();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };
    let key = "kernel.unprivileged_bpf_disabled";
    let spec = override_spec("oneof-child", "base", key, 1);
    let report = build_wizard_profile(&cfg, &paths, &spec).await.unwrap();
    assert!(
        report.warnings.iter().any(|warning| {
            warning.contains(key) && warning.contains("narrows") && warning.contains("ExactInt")
        }),
        "missing explicit OneOf narrowing warning: {:?}",
        report.warnings
    );

    let child: Profile = toml::from_str(&report.rendered_profile_toml).unwrap();
    assert!(matches!(
        child.kernel.sysctl.get(key),
        Some(SysctlRule::ExactInt(1))
    ));
    fs::write(
        cfg.etc_profiles_dir.join("oneof-child.toml"),
        &report.rendered_profile_toml,
    )
    .unwrap();
    let (resolved, _, _) = build_loader(&cfg).load_resolved("oneof-child").unwrap();
    assert!(matches!(
        resolved.kernel.sysctl.get(key),
        Some(SysctlRule::ExactInt(1))
    ));
}

#[tokio::test]
async fn wizard_rejects_override_outside_effective_parent_oneof() {
    use secure_profiled::advisor::build_wizard_profile;

    let (_tmp, cfg, host) = setup_host_env();
    fs::write(
        cfg.etc_profiles_dir.join("oneof-grandparent.toml"),
        r#"
[meta]
name = "oneof-grandparent"
inherits = "base"

[kernel.sysctl]
"kernel.unprivileged_bpf_disabled" = { one_of = [2] }
"#,
    )
    .unwrap();
    fs::write(
        cfg.etc_profiles_dir.join("oneof-parent.toml"),
        r#"
[meta]
name = "oneof-parent"
inherits = "oneof-grandparent"
"#,
    )
    .unwrap();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };
    let key = "kernel.unprivileged_bpf_disabled";
    let spec = override_spec("oneof-outside", "oneof-parent", key, 1);
    let err = build_wizard_profile(&cfg, &paths, &spec)
        .await
        .expect_err("override outside the effective parent OneOf must be rejected");
    let message = format!("{err:#}");
    assert!(message.contains("outside inherited rule"), "{message}");
    assert!(message.contains(key), "{message}");
    assert!(message.contains("one of [2]"), "{message}");
}

#[tokio::test]
async fn wizard_range_overrides_warn_only_when_compliant() {
    use secure_profiled::advisor::build_wizard_profile;
    use secure_profiled::profile::{Profile, SysctlRule};

    let (_tmp, cfg, host) = setup_host_env();
    fs::write(
        cfg.etc_profiles_dir.join("range-parent.toml"),
        r#"
[meta]
name = "range-parent"
inherits = "base"

[kernel.sysctl]
"user.max_user_namespaces" = { min = 20000 }
"#,
    )
    .unwrap();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };
    let key = "user.max_user_namespaces";
    let compliant = override_spec("range-child-ok", "range-parent", key, 25000);
    let report = build_wizard_profile(&cfg, &paths, &compliant)
        .await
        .unwrap();
    assert!(report
        .warnings
        .iter()
        .any(|warning| warning.contains(key) && warning.contains("narrows")));
    let child: Profile = toml::from_str(&report.rendered_profile_toml).unwrap();
    assert!(matches!(
        child.kernel.sysctl.get(key),
        Some(SysctlRule::ExactInt(25000))
    ));

    let outside = override_spec("range-child-outside", "range-parent", key, 15000);
    let err = build_wizard_profile(&cfg, &paths, &outside)
        .await
        .expect_err("override below the parent minimum must be rejected");
    assert!(format!("{err:#}").contains("outside inherited rule"));
}

#[tokio::test]
async fn wizard_exact_parent_replacement_does_not_emit_narrowing_warning() {
    use secure_profiled::advisor::build_wizard_profile;
    use secure_profiled::profile::{Profile, SysctlRule};

    let (_tmp, cfg, host) = setup_host_env();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };
    let key = "kernel.kptr_restrict";
    let spec = override_spec("exact-child", "base", key, 2);
    let report = build_wizard_profile(&cfg, &paths, &spec).await.unwrap();
    assert!(!report
        .warnings
        .iter()
        .any(|warning| warning.contains(key) && warning.contains("narrows")));
    let child: Profile = toml::from_str(&report.rendered_profile_toml).unwrap();
    assert!(matches!(
        child.kernel.sysctl.get(key),
        Some(SysctlRule::ExactInt(2))
    ));
}

#[tokio::test]
async fn wizard_matching_parent_override_is_filtered_with_explicit_note() {
    use secure_profiled::advisor::build_wizard_profile;
    use secure_profiled::profile::{Profile, SysctlRule};

    let (_tmp, cfg, host) = setup_host_env();
    let key = "kernel.kexec_load_disabled";
    fs::write(
        cfg.etc_profiles_dir.join("lock-parent.toml"),
        r#"
[meta]
name = "lock-parent"
inherits = "base"

[kernel.sysctl]
"kernel.kexec_load_disabled" = 1
"#,
    )
    .unwrap();
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };
    let spec = override_spec("lock-child", "lock-parent", key, 1);
    let report = build_wizard_profile(&cfg, &paths, &spec).await.unwrap();
    assert!(
        report.notes.iter().any(|note| {
            note.contains(key) && note.contains("filtered out") && note.contains("exactly matches")
        }),
        "missing parent-match filtering note: {:?}",
        report.notes
    );
    let child: Profile = toml::from_str(&report.rendered_profile_toml).unwrap();
    assert!(!child.kernel.sysctl.contains_key(key));
    fs::write(
        cfg.etc_profiles_dir.join("lock-child.toml"),
        &report.rendered_profile_toml,
    )
    .unwrap();
    let (resolved, _, _) = build_loader(&cfg).load_resolved("lock-child").unwrap();
    assert!(matches!(
        resolved.kernel.sysctl.get(key),
        Some(SysctlRule::ExactInt(1))
    ));
}

#[tokio::test]
async fn dbus_wizard_and_save_custom_profile_enforce_authorization_and_fail_closed() {
    use secure_profiled::advisor::{AdvisorRole, AdvisorStrictness, WizardSpec};
    use secure_profiled::dbus_service::{SecureProfileService, OBJECT_PATH};
    use tokio::sync::RwLock;

    let msg = zbus::message::Message::method_call(OBJECT_PATH, "SuggestWizardProfile")
        .build(&("{}",))
        .unwrap();
    let hdr = msg.header();

    // 1. Enforcing Polkit mode (`session_bus = false`):
    //    `GetCapabilities`, `SuggestWizardProfile` with `probe_units: true`, and
    //    `SaveCustomProfile` must all enter the Polkit authorization gate (failing closed
    //    when D-Bus bus connection / Polkit authority is unavailable).
    let (_tmp1, cfg1, host1) = setup_host_env();
    let cell1 = Arc::new(std::sync::OnceLock::new());
    let svc1 = SecureProfileService::new(
        cell1,
        false,
        cfg1.clone(),
        build_loader(&cfg1),
        Arc::new(RwLock::new(build_tx_manager_with_ops(
            &cfg1,
            Arc::new(host1),
        ))),
    );

    let cap_res = svc1.get_capabilities(hdr.clone()).await;
    assert!(
        cap_res.is_err(),
        "GetCapabilities must enforce POLKIT_ACTION_READ"
    );

    let probe_spec = WizardSpec {
        name: "unauth-probe".to_string(),
        role: AdvisorRole::Server,
        inherits: "base".to_string(),
        probe_units: true,
        ..Default::default()
    };
    let probe_res = svc1
        .suggest_wizard_profile(hdr.clone(), serde_json::to_string(&probe_spec).unwrap())
        .await;
    assert!(
        probe_res.is_err(),
        "SuggestWizardProfile with probe_units=true must require POLKIT_ACTION_APPLY"
    );

    // 2. Dry-run / authorized D-Bus mode (`session_bus = true`):
    //    - `test_cmd` must still be rejected with `InvalidArgs`
    //    - `SaveCustomProfile` must fail closed on corrupted `state.json`
    //    - `SaveCustomProfile` must refuse overwriting active/pending profiles
    //    - `SaveCustomProfile` must accept a valid child profile using `targets_remove`
    let (_tmp2, cfg2, host2) = setup_host_env();
    let cell2 = Arc::new(std::sync::OnceLock::new());
    let mgr2 = Arc::new(RwLock::new(build_tx_manager_with_ops(
        &cfg2,
        Arc::new(host2),
    )));
    let svc2 = SecureProfileService::new(cell2, true, cfg2.clone(), build_loader(&cfg2), mgr2);

    let rce_spec = WizardSpec {
        name: "rce-attempt".to_string(),
        role: AdvisorRole::Server,
        inherits: "base".to_string(),
        probe_units: true,
        test_cmd: Some("touch /tmp/pwned".to_string()),
        unit_strictness: AdvisorStrictness::Balanced,
        ..Default::default()
    };
    let rce_res = svc2
        .suggest_wizard_profile(hdr.clone(), serde_json::to_string(&rce_spec).unwrap())
        .await;
    assert!(
        rce_res
            .unwrap_err()
            .to_string()
            .contains("test_cmd is not accepted over D-Bus"),
        "test_cmd must be rejected over D-Bus"
    );

    let child_toml = r#"
[meta]
name = "custom-child"
description = "Child profile removing bluetooth from inherited targets"
inherits = "cis-workstation-l1"

[services.hardening]
targets_remove = ["bluetooth.service"]
"#;

    // Corrupt state.json -> SaveCustomProfile must fail closed
    fs::create_dir_all(&cfg2.state_dir).unwrap();
    fs::write(cfg2.state_dir.join("state.json"), "{broken").unwrap();
    let corrupt_save = svc2
        .save_custom_profile(
            hdr.clone(),
            "custom-child".to_string(),
            child_toml.to_string(),
            false,
        )
        .await;
    assert!(
        corrupt_save.is_err(),
        "SaveCustomProfile must fail closed when state.json is corrupted"
    );
    fs::remove_file(cfg2.state_dir.join("state.json")).unwrap();

    // Valid save succeeds and resolves cleanly
    let saved_path = svc2
        .save_custom_profile(
            hdr.clone(),
            "custom-child".to_string(),
            child_toml.to_string(),
            false,
        )
        .await
        .unwrap();
    assert!(Path::new(&saved_path).exists());

    // Apply `custom-child` -> attempting to overwrite while pending must fail closed
    let _tx_id = svc2
        .apply_profile_with_one_way_acknowledgment(
            hdr.clone(),
            "custom-child".to_string(),
            30,
            true,
        )
        .await
        .unwrap();
    let overwrite_pending = svc2
        .save_custom_profile(
            hdr,
            "custom-child".to_string(),
            child_toml.to_string(),
            false,
        )
        .await;
    assert!(
        overwrite_pending.is_err(),
        "SaveCustomProfile must refuse overwriting a pending profile"
    );
}

#[test]
fn offline_apply_rejects_unacknowledged_one_way_before_mutation() {
    use std::process::Command;

    let (_tmp, cfg, _host) = setup_host_env();
    fs::write(
        cfg.etc_profiles_dir.join("offline-one-way.toml"),
        r#"
[meta]
name = "offline-one-way"

[kernel.sysctl]
"kernel.kexec_load_disabled" = 1
"#,
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_secureprofilectl"))
        .args([
            "--offline",
            "--no-watchdog",
            "--signature-policy",
            "off",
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
        ])
        .args(["apply", "offline-one-way"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--acknowledge-one-way"),
        "unexpected error: {stderr}"
    );
    assert!(!cfg
        .etc_root
        .join("sysctl.d/80-secure-profiled-managed.conf")
        .exists());
    assert!(!cfg.state_dir.join("state.json").exists());
}

#[test]
fn cli_apply_auto_confirm_is_idempotent_and_remediates_drift() {
    use secure_profiled::facts::{default_facts_path, HostSecurityFacts};
    use std::process::Command;

    let (_tmp, cfg, _host) = setup_host_env();
    let host_aslr = fs::read_to_string("/proc/sys/kernel/randomize_va_space")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(2);
    let prof_toml = format!(
        r#"
[meta]
name = "cli-auto-test"
description = "Offline CLI --auto-confirm verification profile"
rollback_timeout = 30

[kernel.sysctl]
"kernel.randomize_va_space" = {}
"#,
        host_aslr
    );
    fs::write(cfg.etc_profiles_dir.join("cli-auto-test.toml"), prof_toml).unwrap();

    let bin = env!("CARGO_BIN_EXE_secureprofilectl");
    let base_args = [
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
    ];

    // 1. First invocation: applies and confirms `cli-auto-test`
    let out1 = Command::new(bin)
        .args(base_args)
        .args(["apply", "cli-auto-test", "--auto-confirm"])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "first apply --auto-confirm failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(stdout1.contains("Applied and auto-confirmed offline profile 'cli-auto-test'"));

    let managed_sysctl = cfg
        .etc_root
        .join("sysctl.d/80-secure-profiled-managed.conf");
    assert!(managed_sysctl.exists());

    // 2. Second invocation: system already matches with 0 drift -> idempotent no-op
    let out2 = Command::new(bin)
        .args(base_args)
        .args(["apply", "cli-auto-test", "--auto-confirm"])
        .output()
        .unwrap();
    assert!(out2.status.success());
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        stdout2.contains("already active and compliant (0 drift); no changes applied"),
        "expected idempotent no-op message, got: {}",
        stdout2
    );

    // 3. Introduce conflicting sysctl drop-in drift -> third invocation re-applies & re-confirms
    let conflicting_sysctl = cfg.etc_root.join("sysctl.d/99-drift.conf");
    fs::write(&conflicting_sysctl, "kernel.randomize_va_space = 0\n").unwrap();
    let out3 = Command::new(bin)
        .args(base_args)
        .args(["apply", "cli-auto-test", "--auto-confirm"])
        .output()
        .unwrap();
    assert!(out3.status.success());
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    assert!(stdout3.contains("Applied and auto-confirmed offline profile 'cli-auto-test'"));

    // While 99-drift.conf remains on disk, facts.json reports audit_compliant = Some(false)
    let facts_drifted_raw = fs::read_to_string(default_facts_path(&cfg.run_root)).unwrap();
    let facts_drifted: HostSecurityFacts = serde_json::from_str(&facts_drifted_raw).unwrap();
    assert_eq!(facts_drifted.audit_compliant, Some(false));

    // Remove the conflicting drop-in and refresh facts -> audit_compliant becomes Some(true)
    fs::remove_file(&conflicting_sysctl).unwrap();
    let out4 = Command::new(bin)
        .args(base_args)
        .args(["apply", "cli-auto-test", "--auto-confirm"])
        .output()
        .unwrap();
    assert!(out4.status.success());

    let facts_raw = fs::read_to_string(default_facts_path(&cfg.run_root)).unwrap();
    let facts: HostSecurityFacts = serde_json::from_str(&facts_raw).unwrap();
    assert_eq!(facts.state_status, "ok");
    assert_eq!(facts.active_profile.as_deref(), Some("cli-auto-test"));
    assert_eq!(facts.audit_compliant, Some(true));
}

#[tokio::test]
async fn save_custom_profile_blocks_vendor_shadowing_parent_overwrite_and_session_bus_etc_writes() {
    use secure_profiled::dbus_service::{SecureProfileService, OBJECT_PATH};
    use tokio::sync::RwLock;

    let msg = zbus::message::Message::method_call(OBJECT_PATH, "SaveCustomProfile")
        .build(&("", "", false))
        .unwrap();
    let hdr = msg.header();

    let (_tmp, cfg, host) = setup_host_env();
    let cell = Arc::new(std::sync::OnceLock::new());
    let mgr = Arc::new(RwLock::new(build_tx_manager_with_ops(&cfg, Arc::new(host))));
    let svc = SecureProfileService::new(cell, true, cfg.clone(), build_loader(&cfg), mgr);

    // 1. Refuses shadowing a vendor profile name (`base`)
    let shadow_toml = r#"
[meta]
name = "base"
description = "Attempt to shadow vendor base profile"
"#;
    let shadow_res = svc
        .save_custom_profile(
            hdr.clone(),
            "base".to_string(),
            shadow_toml.to_string(),
            false,
        )
        .await;
    assert!(
        shadow_res
            .unwrap_err()
            .to_string()
            .contains("belongs to a vendor profile"),
        "SaveCustomProfile must refuse shadowing vendor profiles"
    );

    // 2. Create custom parent + child in /etc, apply child, and verify overwriting the parent fails
    let parent_toml = r#"
[meta]
name = "custom-parent"
description = "Custom base layer"
"#;
    let child_toml = r#"
[meta]
name = "custom-leaf"
description = "Custom leaf layer"
inherits = "custom-parent"
"#;
    svc.save_custom_profile(
        hdr.clone(),
        "custom-parent".to_string(),
        parent_toml.to_string(),
        false,
    )
    .await
    .unwrap();
    svc.save_custom_profile(
        hdr.clone(),
        "custom-leaf".to_string(),
        child_toml.to_string(),
        false,
    )
    .await
    .unwrap();

    let _tx = svc
        .apply_profile(hdr.clone(), "custom-leaf".to_string(), 30)
        .await
        .unwrap();
    let overwrite_parent = svc
        .save_custom_profile(
            hdr.clone(),
            "custom-parent".to_string(),
            parent_toml.to_string(),
            false,
        )
        .await;
    assert!(
        overwrite_parent
            .unwrap_err()
            .to_string()
            .contains("active or pending profile or one of its parents"),
        "SaveCustomProfile must refuse overwriting a parent in the pending inheritance chain"
    );

    // 3. Session-bus dry-run mode targeting real `/etc` must fail closed on persistent writes
    let mut sys_etc_cfg = cfg.clone();
    sys_etc_cfg.etc_root = PathBuf::from("/etc");
    let sys_svc = SecureProfileService::new(
        Arc::new(std::sync::OnceLock::new()),
        true,
        sys_etc_cfg.clone(),
        build_loader(&sys_etc_cfg),
        Arc::new(RwLock::new(secure_profiled::build_tx_manager(&sys_etc_cfg))),
    );
    let dry_save = sys_svc
        .save_custom_profile(
            hdr,
            "should-not-write".to_string(),
            r#"[meta]
name = "should-not-write"
description = "blocked"
"#
            .to_string(),
            false,
        )
        .await;
    assert!(
        dry_save
            .unwrap_err()
            .to_string()
            .contains("Refusing persistent /etc write in --session-bus dry-run mode"),
        "session_bus dry-run mode must not write to real /etc"
    );
}

#[tokio::test]
async fn custom_profile_review_and_save_require_one_way_acknowledgment() {
    use secure_profiled::dbus_service::{SecureProfileService, OBJECT_PATH};
    use secure_profiled::profile_review::OneWaySysctlSelection;
    use tokio::sync::RwLock;

    let msg = zbus::message::Message::method_call(OBJECT_PATH, "SaveCustomProfile")
        .build(&("", "", false))
        .unwrap();
    let hdr = msg.header();
    let (_tmp, cfg, host) = setup_host_env();
    let cell = Arc::new(std::sync::OnceLock::new());
    let mgr = Arc::new(RwLock::new(build_tx_manager_with_ops(&cfg, Arc::new(host))));
    let svc = SecureProfileService::new(cell, true, cfg.clone(), build_loader(&cfg), mgr);
    let profile_name = "manual-one-way".to_string();
    let locked_toml = r#"
[meta]
name = "manual-one-way"

[kernel.sysctl]
"kernel.yama.ptrace_scope" = 3
"#;

    let reviewed = svc
        .review_custom_profile(hdr.clone(), profile_name.clone(), locked_toml.to_string())
        .await
        .unwrap();
    let selections: Vec<OneWaySysctlSelection> = serde_json::from_str(&reviewed).unwrap();
    assert_eq!(selections.len(), 1);
    assert_eq!(selections[0].key, "kernel.yama.ptrace_scope");
    assert_eq!(selections[0].value, "3");

    let target = cfg.etc_profiles_dir.join("manual-one-way.toml");
    let unacknowledged = svc
        .save_custom_profile(
            hdr.clone(),
            profile_name.clone(),
            locked_toml.to_string(),
            false,
        )
        .await
        .unwrap_err();
    assert!(
        unacknowledged
            .to_string()
            .contains("explicit one-way acknowledgment is required"),
        "{unacknowledged}"
    );
    assert!(!target.exists());

    let acknowledged = svc
        .save_custom_profile_with_one_way_acknowledgment(
            hdr.clone(),
            profile_name.clone(),
            locked_toml.to_string(),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(acknowledged, target.to_string_lossy());
    let original = fs::read_to_string(&target).unwrap();

    let overwritten = svc
        .save_custom_profile(
            hdr.clone(),
            profile_name.clone(),
            locked_toml.replace(
                "ptrace_scope\" = 3",
                "ptrace_scope\" = 3\n\"kernel.kexec_load_disabled\" = 1",
            ),
            false,
        )
        .await
        .unwrap_err();
    assert!(
        overwritten
            .to_string()
            .contains("explicit one-way acknowledgment is required"),
        "{overwritten}"
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), original);

    let reversible_name = "manual-reversible".to_string();
    let reversible_toml = r#"
[meta]
name = "manual-reversible"

[kernel.sysctl]
"kernel.yama.ptrace_scope" = 2
"#;
    let reversible_review = svc
        .review_custom_profile(
            hdr.clone(),
            reversible_name.clone(),
            reversible_toml.to_string(),
        )
        .await
        .unwrap();
    let reversible_selections: Vec<OneWaySysctlSelection> =
        serde_json::from_str(&reversible_review).unwrap();
    assert!(reversible_selections.is_empty());
    svc.save_custom_profile(hdr, reversible_name, reversible_toml.to_string(), false)
        .await
        .unwrap();
}

#[tokio::test]
async fn review_and_apply_profile_enforce_resolved_one_way_acknowledgment() {
    use secure_profiled::dbus_service::{SecureProfileService, OBJECT_PATH};
    use secure_profiled::profile_review::OneWaySysctlSelection;
    use tokio::sync::RwLock;

    let msg = zbus::message::Message::method_call(OBJECT_PATH, "ReviewProfile")
        .build(&(""))
        .unwrap();
    let hdr = msg.header();
    let (_tmp, cfg, host) = setup_host_env();
    let cell = Arc::new(std::sync::OnceLock::new());
    let mgr = Arc::new(RwLock::new(build_tx_manager_with_ops(&cfg, Arc::new(host))));
    let svc = SecureProfileService::new(cell, true, cfg.clone(), build_loader(&cfg), mgr);

    svc.save_custom_profile_with_one_way_acknowledgment(
        hdr.clone(),
        "locked-parent".to_string(),
        r#"
[meta]
name = "locked-parent"

[kernel.sysctl]
"kernel.kexec_load_disabled" = 1
"#
        .to_string(),
        false,
        true,
    )
    .await
    .unwrap();
    svc.save_custom_profile(
        hdr.clone(),
        "locked-child".to_string(),
        r#"
[meta]
name = "locked-child"
inherits = "locked-parent"
"#
        .to_string(),
        false,
    )
    .await
    .unwrap();

    let reviewed = svc
        .review_profile(hdr.clone(), "locked-child".to_string())
        .await
        .unwrap();
    let selections: Vec<OneWaySysctlSelection> = serde_json::from_str(&reviewed).unwrap();
    assert!(selections
        .iter()
        .any(|selection| selection.key == "kernel.kexec_load_disabled" && selection.value == "1"));

    svc.save_custom_profile_with_one_way_acknowledgment(
        hdr.clone(),
        "oneof-parent".to_string(),
        r#"
[meta]
name = "oneof-parent"

[kernel.sysctl]
"kernel.unprivileged_bpf_disabled" = { one_of = [2, 1] }
"#
        .to_string(),
        false,
        true,
    )
    .await
    .unwrap();
    let reviewed = svc
        .review_profile(hdr.clone(), "oneof-parent".to_string())
        .await
        .unwrap();
    let selections: Vec<OneWaySysctlSelection> = serde_json::from_str(&reviewed).unwrap();
    assert!(!selections
        .iter()
        .any(|selection| selection.key == "kernel.unprivileged_bpf_disabled"));

    let unacknowledged = svc
        .apply_profile(hdr.clone(), "locked-child".to_string(), 30)
        .await
        .unwrap_err();
    assert!(
        unacknowledged
            .to_string()
            .contains("explicit one-way acknowledgment is required"),
        "{unacknowledged}"
    );
    let false_acknowledgment = svc
        .apply_profile_with_one_way_acknowledgment(
            hdr.clone(),
            "locked-child".to_string(),
            30,
            false,
        )
        .await
        .unwrap_err();
    assert!(
        false_acknowledgment
            .to_string()
            .contains("explicit one-way acknowledgment is required"),
        "{false_acknowledgment}"
    );
    let transaction = svc
        .apply_profile_with_one_way_acknowledgment(hdr, "locked-child".to_string(), 30, true)
        .await
        .unwrap();
    assert!(!transaction.is_empty());
}

#[tokio::test]
async fn dbus_generate_keypair_rejects_dot_components_but_allows_initial_missing_dirs() {
    use secure_profiled::dbus_service::{SecureProfileService, OBJECT_PATH};
    use tokio::sync::RwLock;

    let msg = zbus::message::Message::method_call(OBJECT_PATH, "GenerateKeypair")
        .build(&("", "", ""))
        .unwrap();
    let hdr = msg.header();
    let (_tmp, cfg, host) = setup_host_env();
    let private_dir = cfg.etc_root.join("secure-profiled");
    let svc = SecureProfileService::new(
        Arc::new(std::sync::OnceLock::new()),
        true,
        cfg.clone(),
        build_loader(&cfg),
        Arc::new(RwLock::new(build_tx_manager_with_ops(&cfg, Arc::new(host)))),
    );

    let private_path = private_dir.join(".").join("signing.key");
    let public_path = cfg.trusted_keys_dir.join(".").join("local-admin.pub");
    let error = svc
        .generate_keypair(
            hdr.clone(),
            private_path.to_string_lossy().into_owned(),
            public_path.to_string_lossy().into_owned(),
        )
        .await
        .unwrap_err();

    assert!(
        error.to_string().contains("must not contain '.' or '..'"),
        "{error}"
    );
    assert!(!private_dir.join("signing.key").exists());
    assert!(!cfg.trusted_keys_dir.join("local-admin.pub").exists());

    let error = svc
        .generate_keypair(
            hdr.clone(),
            private_dir
                .join("signing.key")
                .to_string_lossy()
                .into_owned(),
            public_path.to_string_lossy().into_owned(),
        )
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Public key path over D-Bus must not contain '.' or '..'"),
        "{error}"
    );
    assert!(!private_dir.join("signing.key").exists());
    assert!(!cfg.trusted_keys_dir.join("local-admin.pub").exists());

    svc.generate_keypair(
        hdr,
        private_dir
            .join("signing.key")
            .to_string_lossy()
            .into_owned(),
        cfg.trusted_keys_dir
            .join("local-admin.pub")
            .to_string_lossy()
            .into_owned(),
    )
    .await
    .unwrap();
    assert!(private_dir.join("signing.key").is_file());
    assert!(cfg.trusted_keys_dir.join("local-admin.pub").is_file());
}

#[cfg(feature = "oscap")]
#[test]
fn import_oscap_arf_parses_failed_rules_into_valid_profile() {
    let (_dir, cfg, _host) = setup_host_env();
    let arf_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<arf:asset-report-collection xmlns:arf="http://scap.nist.gov/schema/asset-reporting-format/1.1"
    xmlns:xccdf="http://checklists.nist.gov/xccdf/1.2">
  <arf:reports>
    <arf:report id="xccdf1">
      <arf:content>
        <xccdf:TestResult id="xccdf_org.open-scap_testresult_default-profile">
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_kernel_kptr_restrict">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_fs_protected_fifos">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_set_firewalld_default_zone">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_configure_systemd_resolved_dnssec">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_selinux_state">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sshd_set_idle_timeout">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_kernel_dmesg_restrict">
            <xccdf:result>pass</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_grub2_password">
            <xccdf:result>fail</xccdf:result>
          </xccdf:rule-result>
          <xccdf:rule-result idref="xccdf_org.ssgproject.content_rule_some_na_rule">
            <xccdf:result>notapplicable</xccdf:result>
          </xccdf:rule-result>
        </xccdf:TestResult>
      </arf:content>
    </arf:report>
  </arf:reports>
</arf:asset-report-collection>"#;

    let opts = secure_profiled::oscap::OscapImportOptions {
        profile_name: "oscap-hardened".to_string(),
        inherits: Some("base".to_string()),
        include_passed: false,
        deduplicate_inherited: true,
        test_result_id: None,
    };
    let report =
        secure_profiled::oscap::import_oscap_arf_str(&cfg, "arf.xml", arf_xml, &opts).unwrap();

    assert_eq!(report.total_rule_results, 9);
    assert_eq!(report.evaluated_failures, 7);
    assert_eq!(report.evaluated_passes, 1);
    assert_eq!(report.mapped_controls.len(), 6);
    assert_eq!(report.unmapped_rules.len(), 1);
    assert_eq!(
        report.unmapped_rules[0].rule_id,
        "xccdf_org.ssgproject.content_rule_grub2_password"
    );

    let parsed: secure_profiled::profile::Profile =
        toml::from_str(&report.rendered_profile_toml).unwrap();
    assert_eq!(parsed.meta.name, "oscap-hardened");
    assert_eq!(parsed.meta.inherits.as_deref(), Some("base"));
    assert!(!parsed.checks.verify_default_route);
    assert!(parsed.meta.check_selinux_enforcing);
    assert_eq!(
        parsed.network.firewall.default_zone.as_deref(),
        Some("drop")
    );
    assert_eq!(parsed.network.resolved.dnssec.as_deref(), Some("yes"));
    assert!(parsed.kernel.sysctl.contains_key("kernel.kptr_restrict"));
    assert!(parsed.kernel.sysctl.contains_key("fs.protected_fifos"));
    // Passed rule `kernel.dmesg_restrict` must not be imported when include_passed=false
    assert!(!parsed.kernel.sysctl.contains_key("kernel.dmesg_restrict"));
    // SSH lockout guard must be present
    assert!(parsed
        .services
        .hardening
        .targets
        .contains(&"@ssh-server".to_string()));
    assert_eq!(
        parsed
            .services
            .overrides
            .get("sshd.service")
            .and_then(|m| m.get("NoNewPrivileges"))
            .and_then(|v| v.as_bool()),
        Some(false)
    );
}

#[tokio::test]
async fn bug02_wizard_sparse_inheritance_preserves_parent_services_booleans_and_multilevel_overrides(
) {
    use secure_profiled::advisor::{build_wizard_profile, AdvisorRole, WizardSpec};

    let (_tmp, cfg, host) = setup_host_env();
    // Multi-level hierarchy:
    //   grandparent (`gp-net`): zone = "home", open_services = ["http"], firewall.required = true,
    //     resolved.required = true, check_selinux_enforcing = true, check_secure_boot = true,
    //     preserve_ssh = false, preserve_cockpit = false, rollback_timeout = 90
    //   midparent (`mid-net`, inherits `gp-net`): does NOT mention open_services or booleans
    fs::write(
        cfg.etc_profiles_dir.join("gp-net.toml"),
        r#"
[meta]
name = "gp-net"
description = "Grandparent policy"
rollback_timeout = 90
check_selinux_enforcing = true
check_secure_boot = true

[network.firewall]
required = true
default_zone = "home"
open_services = ["http"]
preserve_ssh = false
preserve_cockpit = false

[network.resolved]
required = true

[checks]
verify_default_route = true
"#,
    )
    .unwrap();
    fs::write(
        cfg.etc_profiles_dir.join("mid-net.toml"),
        r#"
[meta]
name = "mid-net"
description = "Intermediate parent"
inherits = "gp-net"
"#,
    )
    .unwrap();

    // Simulate a host WITHOUT firewalld, WITHOUT resolved, WITHOUT Secure Boot!
    {
        let mut st = host.inner.lock().unwrap();
        st.active_units.remove("firewalld.service");
        st.active_units.remove("systemd-resolved.service");
        st.secure_boot = Some(false);
        st.listening_ports.clear();
    }
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };

    // 1. Default workstation wizard inheriting `mid-net` (same zone `home`, adds `mdns` on workstation):
    //    - Must NOT emit `required = false`, `check_selinux_enforcing = false`, `check_secure_boot = false`,
    //      `preserve_ssh = true`, or `preserve_cockpit = true`.
    //    - Must emit warnings about host lacking firewalld/resolved/Secure Boot.
    //    - Resolved child must preserve `http` from grandparent + add `mdns`, preserve all inherited
    //      booleans (including `preserve_ssh = false`, `preserve_cockpit = false`, `resolved.required = true`
    //      from overrides.d, `rollback_timeout = 90`).
    let spec1 = WizardSpec {
        name: "child-default".to_string(),
        role: AdvisorRole::Workstation,
        inherits: "mid-net".to_string(),
        ..Default::default()
    };
    let probed_caps =
        secure_profiled::capabilities::SystemCapabilities::probe_with_ops(&cfg, paths.ops.as_ref())
            .await;
    let rep1 = build_wizard_profile(&cfg, &paths, &spec1).await.unwrap();
    assert!(!rep1.rendered_profile_toml.contains("required = false"));
    assert!(!rep1
        .rendered_profile_toml
        .contains("check_selinux_enforcing = false"));
    assert!(!rep1
        .rendered_profile_toml
        .contains("check_secure_boot = false"));
    assert!(!rep1.rendered_profile_toml.contains("preserve_ssh = true"));
    assert!(!rep1
        .rendered_profile_toml
        .contains("preserve_cockpit = true"));
    if !probed_caps.firewalld.available {
        assert!(
            rep1.warnings
                .iter()
                .any(|w| w.contains("firewall.required = true")),
            "expected warning when host lacks firewalld: {:?}",
            rep1.warnings
        );
    }
    if !probed_caps.resolved.available {
        assert!(
            rep1.warnings
                .iter()
                .any(|w| w.contains("resolved.required = true")),
            "expected warning when host lacks resolved: {:?}",
            rep1.warnings
        );
    }
    assert!(
        rep1.warnings
            .iter()
            .any(|w| w.contains("check_secure_boot = true")),
        "expected warning when host lacks Secure Boot: {:?}",
        rep1.warnings
    );

    fs::write(
        cfg.etc_profiles_dir.join("child-default.toml"),
        &rep1.rendered_profile_toml,
    )
    .unwrap();
    let (res1, _, _) = build_loader(&cfg).load_resolved("child-default").unwrap();
    assert_eq!(res1.meta.rollback_timeout, 90);
    assert!(res1.meta.check_selinux_enforcing);
    assert!(res1.meta.check_secure_boot);
    assert!(res1.network.firewall.required);
    assert!(res1.network.resolved.required);
    assert!(!res1.network.firewall.preserve_ssh);
    assert!(!res1.network.firewall.preserve_cockpit);
    assert!(res1.checks.verify_default_route);
    assert_eq!(res1.network.firewall.default_zone.as_deref(), Some("home"));
    assert!(res1
        .network
        .firewall
        .open_services
        .contains(&"http".to_string()));
    assert!(res1
        .network
        .firewall
        .open_services
        .contains(&"mdns".to_string()));

    // 2. Same zone & no extra services (Server role on parent with zone="drop", open_services=["ssh"]):
    //    rendered TOML MUST omit `open_services` completely and `load_resolved` preserves `ssh`!
    fs::write(
        cfg.etc_profiles_dir.join("srv-parent.toml"),
        r#"
[meta]
name = "srv-parent"
description = "Server parent"
[network.firewall]
default_zone = "drop"
open_services = ["ssh"]
"#,
    )
    .unwrap();
    let spec2 = WizardSpec {
        name: "child-same-svcs".to_string(),
        role: AdvisorRole::Server,
        inherits: "srv-parent".to_string(),
        ..Default::default()
    };
    let rep2 = build_wizard_profile(&cfg, &paths, &spec2).await.unwrap();
    assert!(
        !rep2.rendered_profile_toml.contains("open_services"),
        "unchanged open_services must be omitted from child TOML:\n{}",
        rep2.rendered_profile_toml
    );
    fs::write(
        cfg.etc_profiles_dir.join("child-same-svcs.toml"),
        &rep2.rendered_profile_toml,
    )
    .unwrap();
    let (res2, _, _) = build_loader(&cfg).load_resolved("child-same-svcs").unwrap();
    assert_eq!(res2.network.firewall.default_zone.as_deref(), Some("drop"));
    assert_eq!(res2.network.firewall.open_services, vec!["ssh".to_string()]);

    // 3. Explicit spec.open_services = Some(vec![]) MUST emit `open_services = []` even after dedup
    //    and clear inherited services in `load_resolved()`.
    let spec3 = WizardSpec {
        name: "child-clear-svcs".to_string(),
        role: AdvisorRole::Workstation,
        inherits: "mid-net".to_string(),
        open_services: Some(Vec::new()),
        ..Default::default()
    };
    let rep3 = build_wizard_profile(&cfg, &paths, &spec3).await.unwrap();
    assert!(
        rep3.rendered_profile_toml.contains("open_services = []"),
        "explicit empty open_services must be emitted:\n{}",
        rep3.rendered_profile_toml
    );
    fs::write(
        cfg.etc_profiles_dir.join("child-clear-svcs.toml"),
        &rep3.rendered_profile_toml,
    )
    .unwrap();
    let (res3, _, _) = build_loader(&cfg)
        .load_resolved("child-clear-svcs")
        .unwrap();
    assert!(res3.network.firewall.open_services.is_empty());

    // 4. Zone change (`home` -> `block`) with empty detected services MUST emit new zone AND explicit
    //    `open_services = []` so old zone's `http` service does NOT leak into `block`!
    let spec4 = WizardSpec {
        name: "child-zone-switch".to_string(),
        role: AdvisorRole::Server,
        inherits: "mid-net".to_string(),
        firewall_zone: Some("block".to_string()),
        ..Default::default()
    };
    // Ensure server role's auto-detected `ssh` isn't present by passing explicit empty or checking server
    // Wait: test BOTH auto-detected (no ssh on host? server always adds ssh) and explicit zone switch with Workstation/empty
    let rep4 = build_wizard_profile(&cfg, &paths, &spec4).await.unwrap();
    assert!(rep4
        .rendered_profile_toml
        .contains("default_zone = \"block\""));
    fs::write(
        cfg.etc_profiles_dir.join("child-zone-switch.toml"),
        &rep4.rendered_profile_toml,
    )
    .unwrap();
    let (res4, _, _) = build_loader(&cfg)
        .load_resolved("child-zone-switch")
        .unwrap();
    assert_eq!(res4.network.firewall.default_zone.as_deref(), Some("block"));
    assert!(
        !res4
            .network
            .firewall
            .open_services
            .contains(&"http".to_string()),
        "old zone's http service must not leak into new zone: {:?}",
        res4.network.firewall.open_services
    );

    // Zone switch with explicitly empty target services (`open_services = []` on new zone)
    let spec4b = WizardSpec {
        name: "child-zone-switch-empty".to_string(),
        role: AdvisorRole::Workstation,
        inherits: "mid-net".to_string(),
        firewall_zone: Some("block".to_string()),
        open_services: Some(Vec::new()),
        ..Default::default()
    };
    let rep4b = build_wizard_profile(&cfg, &paths, &spec4b).await.unwrap();
    assert!(rep4b
        .rendered_profile_toml
        .contains("default_zone = \"block\""));
    assert!(rep4b.rendered_profile_toml.contains("open_services = []"));
    fs::write(
        cfg.etc_profiles_dir.join("child-zone-switch-empty.toml"),
        &rep4b.rendered_profile_toml,
    )
    .unwrap();
    let (res4b, _, _) = build_loader(&cfg)
        .load_resolved("child-zone-switch-empty")
        .unwrap();
    assert_eq!(
        res4b.network.firewall.default_zone.as_deref(),
        Some("block")
    );
    assert!(res4b.network.firewall.open_services.is_empty());

    // 5. Explicit `WizardSpec.check_secure_boot = Some(false)` overrides parent's `true`
    let spec5 = WizardSpec {
        name: "child-override-sb".to_string(),
        role: AdvisorRole::Workstation,
        inherits: "mid-net".to_string(),
        check_secure_boot: Some(false),
        ..Default::default()
    };
    let rep5 = build_wizard_profile(&cfg, &paths, &spec5).await.unwrap();
    assert!(rep5
        .rendered_profile_toml
        .contains("check_secure_boot = false"));
    fs::write(
        cfg.etc_profiles_dir.join("child-override-sb.toml"),
        &rep5.rendered_profile_toml,
    )
    .unwrap();
    let (res5, _, _) = build_loader(&cfg)
        .load_resolved("child-override-sb")
        .unwrap();
    assert!(!res5.meta.check_secure_boot);
    assert!(res5.meta.check_selinux_enforcing);
}

#[cfg(feature = "oscap")]
#[test]
fn bug02_oscap_sparse_inheritance_preserves_parent_controls_and_standalone_defaults() {
    use secure_profiled::AppConfig;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let cfg = AppConfig {
        profiles_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles"),
        etc_profiles_dir: tmp.path().join("etc-profiles"),
        signatures_dir: tmp.path().join("signatures"),
        trusted_keys_dir: tmp.path().join("trusted-keys.d"),
        vendor_trusted_keys_dir: tmp.path().join("vendor-trusted-keys.d"),
        signature_policy: secure_profiled::signing::SignaturePolicy::Off,
        ..AppConfig::default()
    };
    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();

    // Parent with firewall zone=drop, open_services=["https"], and strict booleans enabled
    fs::write(
        cfg.etc_profiles_dir.join("oscap-parent.toml"),
        r#"
[meta]
name = "oscap-parent"
description = "Strict parent"
rollback_timeout = 90
check_selinux_enforcing = true
check_secure_boot = true

[network.firewall]
required = true
default_zone = "drop"
open_services = ["https"]
preserve_ssh = false
preserve_cockpit = false

[network.resolved]
required = true

[checks]
verify_default_route = true
"#,
    )
    .unwrap();

    // 1. Inherited OpenSCAP import with only a sysctl failure: must NOT clobber any parent boolean/service
    let sysctl_only_xml = r#"<TestResult id="r1">
      <rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_kernel_kptr_restrict">
        <result>fail</result>
      </rule-result>
    </TestResult>"#;
    let rep1 = secure_profiled::oscap::import_oscap_arf_str(
        &cfg,
        "sysctl.xml",
        sysctl_only_xml,
        &secure_profiled::oscap::OscapImportOptions {
            profile_name: "oscap-child-sysctl".to_string(),
            inherits: Some("oscap-parent".to_string()),
            include_passed: false,
            deduplicate_inherited: true,
            test_result_id: None,
        },
    )
    .unwrap();
    assert!(!rep1.rendered_profile_toml.contains("open_services = []"));
    assert!(!rep1
        .rendered_profile_toml
        .contains("check_selinux_enforcing = false"));
    assert!(!rep1
        .rendered_profile_toml
        .contains("check_secure_boot = false"));
    assert!(!rep1.rendered_profile_toml.contains("required = false"));
    assert!(!rep1
        .rendered_profile_toml
        .contains("verify_default_route = false"));

    fs::write(
        cfg.etc_profiles_dir.join("oscap-child-sysctl.toml"),
        &rep1.rendered_profile_toml,
    )
    .unwrap();
    let (res1, _, _) = build_loader(&cfg)
        .load_resolved("oscap-child-sysctl")
        .unwrap();
    assert_eq!(res1.meta.rollback_timeout, 90);
    assert!(res1.meta.check_selinux_enforcing);
    assert!(res1.meta.check_secure_boot);
    assert!(res1.network.firewall.required);
    assert!(res1.network.resolved.required);
    assert!(!res1.network.firewall.preserve_ssh);
    assert!(!res1.network.firewall.preserve_cockpit);
    assert!(res1.checks.verify_default_route);
    assert_eq!(
        res1.network.firewall.open_services,
        vec!["https".to_string()]
    );

    // 2. OpenSCAP firewall rule (`set_firewalld_default_zone` -> zone="drop", adds "ssh")
    //    with `deduplicate_inherited = false`: must STILL emit union ["https", "ssh"], never delta-only!
    let fw_xml = r#"<TestResult id="r2">
      <rule-result idref="xccdf_org.ssgproject.content_rule_set_firewalld_default_zone">
        <result>fail</result>
      </rule-result>
    </TestResult>"#;
    let rep2 = secure_profiled::oscap::import_oscap_arf_str(
        &cfg,
        "fw.xml",
        fw_xml,
        &secure_profiled::oscap::OscapImportOptions {
            profile_name: "oscap-child-fw".to_string(),
            inherits: Some("oscap-parent".to_string()),
            include_passed: false,
            deduplicate_inherited: false,
            test_result_id: None,
        },
    )
    .unwrap();
    fs::write(
        cfg.etc_profiles_dir.join("oscap-child-fw.toml"),
        &rep2.rendered_profile_toml,
    )
    .unwrap();
    let (res2, _, _) = build_loader(&cfg).load_resolved("oscap-child-fw").unwrap();
    assert_eq!(res2.network.firewall.default_zone.as_deref(), Some("drop"));
    assert_eq!(
        res2.network.firewall.open_services,
        vec!["https".to_string(), "ssh".to_string()]
    );

    // 2b. OpenSCAP firewall rule switching zone (`home` -> `drop`) must NOT carry old zone's services
    fs::write(
        cfg.etc_profiles_dir.join("oscap-home-parent.toml"),
        r#"
[meta]
name = "oscap-home-parent"
description = "Home zone parent"
[network.firewall]
default_zone = "home"
open_services = ["http", "mdns"]
"#,
    )
    .unwrap();
    let rep2b = secure_profiled::oscap::import_oscap_arf_str(
        &cfg,
        "fw-switch.xml",
        fw_xml,
        &secure_profiled::oscap::OscapImportOptions {
            profile_name: "oscap-child-fw-switch".to_string(),
            inherits: Some("oscap-home-parent".to_string()),
            include_passed: false,
            deduplicate_inherited: true,
            test_result_id: None,
        },
    )
    .unwrap();
    fs::write(
        cfg.etc_profiles_dir.join("oscap-child-fw-switch.toml"),
        &rep2b.rendered_profile_toml,
    )
    .unwrap();
    let (res2b, _, _) = build_loader(&cfg)
        .load_resolved("oscap-child-fw-switch")
        .unwrap();
    assert_eq!(res2b.network.firewall.default_zone.as_deref(), Some("drop"));
    assert_eq!(
        res2b.network.firewall.open_services,
        vec!["ssh".to_string()]
    );

    // 3. Standalone import (`inherits: None`) preserves rollback_timeout=60 and serde defaults
    let rep3 = secure_profiled::oscap::import_oscap_arf_str(
        &cfg,
        "standalone.xml",
        sysctl_only_xml,
        &secure_profiled::oscap::OscapImportOptions {
            profile_name: "oscap-standalone".to_string(),
            inherits: None,
            include_passed: false,
            deduplicate_inherited: false,
            test_result_id: None,
        },
    )
    .unwrap();
    fs::write(
        cfg.etc_profiles_dir.join("oscap-standalone.toml"),
        &rep3.rendered_profile_toml,
    )
    .unwrap();
    let (res3, _, _) = build_loader(&cfg)
        .load_resolved("oscap-standalone")
        .unwrap();
    assert_eq!(res3.meta.rollback_timeout, 60);
    assert!(!res3.meta.check_selinux_enforcing);
    assert!(!res3.meta.check_secure_boot);
    assert!(!res3.network.firewall.required);
    assert!(res3.network.firewall.preserve_ssh);
    assert!(res3.network.firewall.preserve_cockpit);
    assert!(res3.network.firewall.open_services.is_empty());
    assert!(!res3.checks.verify_default_route);
}

#[tokio::test]
async fn bug02_r3_dedup_ignores_parent_overrides_dropins_matching_child_load_resolved() {
    use secure_profiled::advisor::{build_wizard_profile, AdvisorRole, WizardSpec};

    let (_tmp, cfg, host) = setup_host_env();
    // Raw parent has firewall.required = false and open_services = ["http"] in zone "home".
    fs::write(
        cfg.etc_profiles_dir.join("ov-parent.toml"),
        r#"
[meta]
name = "ov-parent"
description = "Parent with separate overrides.d drop-in"

[network.firewall]
required = false
default_zone = "home"
open_services = ["http"]
"#,
    )
    .unwrap();
    // Ancestor overrides.d/ov-parent.d/ sets firewall.required = true and open_services = ["ssh"].
    // `load_resolved(child)` does NOT apply `overrides.d/ov-parent.d/`, so generators must
    // deduplicate against `load_inherited_base("ov-parent")` (raw parent), NOT `load_resolved("ov-parent")`.
    let ov_dir = cfg.etc_profiles_dir.join("overrides.d/ov-parent.d");
    fs::create_dir_all(&ov_dir).unwrap();
    fs::write(
        ov_dir.join("10-dropin.toml"),
        r#"
[network.firewall]
required = true
open_services = ["ssh"]
"#,
    )
    .unwrap();

    // 1. OpenSCAP: `firewalld_activation` sets `firewall.required = true`.
    //    Must NOT be deduplicated away due to overrides.d/ov-parent.d/.
    #[cfg(feature = "oscap")]
    {
        let xml = r#"<TestResult id="r3">
          <rule-result idref="xccdf_org.ssgproject.content_rule_service_firewalld_enabled">
            <result>fail</result>
          </rule-result>
        </TestResult>"#;
        let rep = secure_profiled::oscap::import_oscap_arf_str(
            &cfg,
            "r3.xml",
            xml,
            &secure_profiled::oscap::OscapImportOptions {
                profile_name: "ov-oscap-child".to_string(),
                inherits: Some("ov-parent".to_string()),
                include_passed: false,
                deduplicate_inherited: true,
                test_result_id: None,
            },
        )
        .unwrap();
        assert!(
            rep.rendered_profile_toml.contains("required = true"),
            "OpenSCAP child must keep firewall.required = true when raw parent has false:\n{}",
            rep.rendered_profile_toml
        );
        fs::write(
            cfg.etc_profiles_dir.join("ov-oscap-child.toml"),
            &rep.rendered_profile_toml,
        )
        .unwrap();
        let (resolved, _, _) = build_loader(&cfg).load_resolved("ov-oscap-child").unwrap();
        assert!(resolved.network.firewall.required);
    }

    // 2. Wizard: inheriting `ov-parent` (raw open_services=["http"], drop-in=["ssh"]).
    //    Child on same zone "home" must inherit/union raw parent's "http" + "mdns", NOT strip
    //    "ssh" or falsely assume drop-in services are inherited.
    {
        let mut st = host.inner.lock().unwrap();
        st.listening_ports.clear();
    }
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };
    let spec = WizardSpec {
        name: "ov-wiz-child".to_string(),
        role: AdvisorRole::Workstation,
        inherits: "ov-parent".to_string(),
        ..Default::default()
    };
    let rep = build_wizard_profile(&cfg, &paths, &spec).await.unwrap();
    fs::write(
        cfg.etc_profiles_dir.join("ov-wiz-child.toml"),
        &rep.rendered_profile_toml,
    )
    .unwrap();
    let (resolved, _, _) = build_loader(&cfg).load_resolved("ov-wiz-child").unwrap();
    assert!(resolved
        .network
        .firewall
        .open_services
        .contains(&"http".to_string()));
    assert!(resolved
        .network
        .firewall
        .open_services
        .contains(&"mdns".to_string()));
    assert!(
        !resolved
            .network
            .firewall
            .open_services
            .contains(&"ssh".to_string()),
        "wizard child must not assume parent overrides.d drop-in services were inherited: {:?}",
        resolved.network.firewall.open_services
    );
}

#[test]
fn bug02_p1_non_interactive_cli_wizard_preserves_inherited_open_services() {
    use secure_profiled::AppConfig;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let vendor_dir = root.join("vendor-profiles");
    let etc_prof_dir = root.join("etc-profiles");
    let sigs_dir = root.join("signatures");
    let keys_dir = root.join("keys");
    let state_dir = root.join("state");
    let run_dir = root.join("run");
    let etc_dir = root.join("etc");
    for d in [
        &vendor_dir,
        &etc_prof_dir,
        &sigs_dir,
        &keys_dir,
        &state_dir,
        &run_dir,
        &etc_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(
        etc_prof_dir.join("p1-parent.toml"),
        r#"
[meta]
name = "p1-parent"
description = "Parent with open_services and strict booleans"
check_secure_boot = true

[network.firewall]
required = true
default_zone = "drop"
open_services = ["ssh", "https"]
preserve_cockpit = false
"#,
    )
    .unwrap();

    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");
    let common_args = [
        "--offline",
        "--no-watchdog",
        "--signature-policy",
        "off",
        "--facts-export",
        "false",
        "--profiles-dir",
        vendor_dir.to_str().unwrap(),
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
    ];

    // 1. Non-interactive CLI wizard WITHOUT `--services` must preserve inherited open_services
    let out_keep = etc_prof_dir.join("p1-child-keep.toml");
    let cmd1 = std::process::Command::new(ctl)
        .args(common_args)
        .args([
            "wizard",
            "--non-interactive",
            "--acknowledge-one-way",
            "--name",
            "p1-child-keep",
            "--role",
            "server",
            "--inherits",
            "p1-parent",
            "--out",
            out_keep.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cmd1.status.success(),
        "CLI wizard failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cmd1.stdout),
        String::from_utf8_lossy(&cmd1.stderr)
    );
    let raw_keep = fs::read_to_string(&out_keep).unwrap();
    assert!(
        !raw_keep.contains("open_services = []"),
        "non-interactive wizard without --services must not emit open_services = []:\n{}",
        raw_keep
    );
    let cfg = AppConfig {
        profiles_dir: vendor_dir.clone(),
        etc_profiles_dir: etc_prof_dir.clone(),
        signatures_dir: sigs_dir.clone(),
        trusted_keys_dir: keys_dir.clone(),
        vendor_trusted_keys_dir: keys_dir.clone(),
        signature_policy: secure_profiled::signing::SignaturePolicy::Off,
        ..AppConfig::default()
    };
    let (res_keep, _, _) = build_loader(&cfg).load_resolved("p1-child-keep").unwrap();
    assert!(res_keep
        .network
        .firewall
        .open_services
        .contains(&"ssh".to_string()));
    assert!(res_keep
        .network
        .firewall
        .open_services
        .contains(&"https".to_string()));
    assert!(res_keep.meta.check_secure_boot);
    assert!(res_keep.network.firewall.required);
    assert!(!res_keep.network.firewall.preserve_cockpit);

    // 2. Non-interactive CLI wizard WITH explicit `--services ""` intentionally clears open_services
    let out_clear = etc_prof_dir.join("p1-child-clear.toml");
    let cmd2 = std::process::Command::new(ctl)
        .args(common_args)
        .args([
            "wizard",
            "--non-interactive",
            "--acknowledge-one-way",
            "--name",
            "p1-child-clear",
            "--role",
            "server",
            "--inherits",
            "p1-parent",
            "--services",
            "",
            "--out",
            out_clear.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cmd2.status.success(),
        "CLI wizard --services '' failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cmd2.stdout),
        String::from_utf8_lossy(&cmd2.stderr)
    );
    let (res_clear, _, _) = build_loader(&cfg).load_resolved("p1-child-clear").unwrap();
    assert!(
        res_clear.network.firewall.open_services.is_empty(),
        "explicit --services '' must clear inherited open_services, got: {:?}",
        res_clear.network.firewall.open_services
    );
}
