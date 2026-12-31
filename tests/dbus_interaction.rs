mod fake_host_common;

use fake_host_common::setup_host_env;
use secure_profiled::dbus_service::{SecureProfileService, OBJECT_PATH};
use secure_profiled::{build_loader, build_tx_manager_with_ops};
use std::sync::Arc;
use tokio::sync::RwLock;

fn compact(value: &str) -> String {
    value.chars().filter(|c| !c.is_whitespace()).collect()
}

fn method_body(source: &str, method: &str, public: bool) -> String {
    let prefix = if public { "pub async fn " } else { "async fn " };
    let start = source
        .find(&format!("{}{}(", prefix, method))
        .unwrap_or_else(|| panic!("missing method {}", method));
    let body_start = source[start..].find('{').unwrap() + start;
    let body_end = source[body_start..].find("\n    }").unwrap() + body_start;
    compact(&source[body_start + 1..body_end])
}

#[test]
fn read_method_wrappers_keep_quiet_and_interactive_flags_explicit() {
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/dbus_service.rs"))
            .expect("read D-Bus service source");
    let interface = source
        .find("#[interface(name = \"io.github.namar66.SecureProfile1.Manager\")]")
        .expect("D-Bus interface marker");

    for (method, helper, flag) in [
        ("list_profiles", "list_profiles_with_interaction", "false"),
        (
            "list_profiles_interactive",
            "list_profiles_with_interaction",
            "true",
        ),
        (
            "get_capabilities",
            "get_capabilities_with_interaction",
            "false",
        ),
        (
            "get_capabilities_interactive",
            "get_capabilities_with_interaction",
            "true",
        ),
        ("get_status", "get_status_with_interaction", "false"),
        (
            "get_status_interactive",
            "get_status_with_interaction",
            "true",
        ),
        ("get_posture", "get_posture_with_interaction", "true"),
        ("get_posture_quiet", "get_posture_with_interaction", "false"),
    ] {
        assert_eq!(
            method_body(&source, method, true),
            format!("self.{}(hdr,{}).await", helper, flag),
            "unexpected interaction flag for {}",
            method
        );
        assert!(source.find(&format!("pub async fn {}(", method)).unwrap() > interface);
        assert!(source.find(&format!("async fn {}(", helper)).unwrap() < interface);
        assert!(method_body(&source, helper, false)
            .contains("POLKIT_ACTION_READ,allow_user_interaction"));
    }
}

#[test]
fn clients_separate_background_polling_from_explicit_reads() {
    let root = env!("CARGO_MANIFEST_DIR");
    let cli =
        std::fs::read_to_string(format!("{}/src/bin/secureprofilectl/main.rs", root)).unwrap();
    let support = std::fs::read_to_string(format!(
        "{}/src/bin/secureprofilectl/support_bundle.rs",
        root
    ))
    .unwrap();
    let kde = std::fs::read_to_string(format!("{}/kde/secure-profiled-kde", root)).unwrap();
    let cockpit = std::fs::read_to_string(format!("{}/cockpit/secure-profiled.js", root)).unwrap();
    let notifier =
        std::fs::read_to_string(format!("{}/src/bin/secure_profile_notifier.rs", root)).unwrap();

    assert!(cli.contains("proxy.list_profiles_interactive().await?"));
    assert!(cli.contains("proxy.get_status_interactive().await?"));
    assert!(cli.contains("proxy.get_capabilities_interactive().await"));
    assert!(cli.contains(".get_status_interactive()"));
    assert!(support.contains("match proxy.get_status_interactive().await"));

    let apply_start = cli.find("Commands::Apply {").unwrap();
    let apply_end = cli[apply_start..].find("Commands::Confirm").unwrap() + apply_start;
    let apply = &cli[apply_start..apply_end];
    assert_eq!(apply.matches("proxy.get_status().await").count(), 2);
    assert!(!apply.contains("get_status_interactive"));

    let refresh_start = kde.find("def refresh_all").unwrap();
    let refresh_end = kde[refresh_start..].find("\n        def ").unwrap() + refresh_start;
    let refresh = &kde[refresh_start..refresh_end];
    assert!(refresh.contains("bus_call(\"GetPostureQuiet\""));
    assert!(!refresh.contains("bus_call(\"GetPosture\""));
    assert!(cockpit.contains("proxy.GetPostureQuiet()"));
    assert!(!cockpit.contains("proxy.GetPosture()"));
    assert!(notifier.contains("proxy.get_status().await"));
    assert!(!notifier.contains("get_status_interactive"));
}

#[test]
fn manual_drift_check_refreshes_status_before_notification() {
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/bin/secure_profile_notifier.rs"
    ))
    .unwrap();
    let start = source
        .find("async fn run_manual_drift_check_notification(")
        .unwrap();
    let end = source[start..]
        .find("\nasync fn emit_tray_refresh")
        .unwrap()
        + start;
    let manual = compact(&source[start..end]);
    let trigger = manual.find("proxy.trigger_drift_check().await").unwrap();
    let branch = &manual[trigger..];
    let drift_update = branch.find("st.drifted_count=drifted;").unwrap();
    let refresh = branch
        .find("sync_initial_status(&proxy,state,session_conn,menu_revision,false).await")
        .unwrap();
    let read = branch.find("state.read().await").unwrap();
    let notify = branch.find("send_desktop_notification(").unwrap();

    assert!(drift_update < refresh);
    assert!(refresh < read);
    assert!(read < notify);
}

#[tokio::test]
async fn read_variants_fail_closed_and_share_session_bus_results() {
    let message = zbus::message::Message::method_call(OBJECT_PATH, "GetStatus")
        .build(&())
        .unwrap();
    let hdr = message.header();
    let (_tmp, cfg, host) = setup_host_env();

    let enforcing = SecureProfileService::new(
        Arc::new(std::sync::OnceLock::new()),
        false,
        cfg.clone(),
        build_loader(&cfg),
        Arc::new(RwLock::new(build_tx_manager_with_ops(
            &cfg,
            Arc::new(host.clone()),
        ))),
    );
    assert!(enforcing.list_profiles(hdr.clone()).await.is_err());
    assert!(enforcing
        .list_profiles_interactive(hdr.clone())
        .await
        .is_err());
    assert!(enforcing.get_capabilities(hdr.clone()).await.is_err());
    assert!(enforcing
        .get_capabilities_interactive(hdr.clone())
        .await
        .is_err());
    assert!(enforcing.get_status(hdr.clone()).await.is_err());
    assert!(enforcing.get_status_interactive(hdr.clone()).await.is_err());
    assert!(enforcing.get_posture(hdr.clone()).await.is_err());
    assert!(enforcing.get_posture_quiet(hdr.clone()).await.is_err());

    let session = SecureProfileService::new(
        Arc::new(std::sync::OnceLock::new()),
        true,
        cfg.clone(),
        build_loader(&cfg),
        Arc::new(RwLock::new(build_tx_manager_with_ops(&cfg, Arc::new(host)))),
    );
    assert_eq!(
        session.list_profiles(hdr.clone()).await.unwrap(),
        session
            .list_profiles_interactive(hdr.clone())
            .await
            .unwrap()
    );
    assert_eq!(
        session.get_status(hdr.clone()).await.unwrap(),
        session.get_status_interactive(hdr.clone()).await.unwrap()
    );
    assert_eq!(
        session.get_capabilities(hdr.clone()).await.unwrap(),
        session
            .get_capabilities_interactive(hdr.clone())
            .await
            .unwrap()
    );
    assert_eq!(
        session.get_posture(hdr.clone()).await.unwrap(),
        session.get_posture_quiet(hdr.clone()).await.unwrap()
    );
}

#[test]
fn properties_disable_emits_changed_signal_to_prevent_unprivileged_state_leak() {
    use zbus::object_server::Interface;

    let (_tmp, cfg, host) = setup_host_env();
    let service = SecureProfileService::new(
        Arc::new(std::sync::OnceLock::new()),
        true,
        cfg.clone(),
        build_loader(&cfg),
        Arc::new(RwLock::new(build_tx_manager_with_ops(&cfg, Arc::new(host)))),
    );

    let mut xml = String::new();
    service.introspect_to_writer(&mut xml, 0);

    for prop in ["ActiveProfile", "PendingTransactionId"] {
        let marker = format!("name=\"{}\"", prop);
        let start = xml
            .find(&marker)
            .unwrap_or_else(|| panic!("missing property {} in introspection XML:\n{}", prop, xml));
        let end = xml[start..]
            .find("</property>")
            .unwrap_or_else(|| panic!("unterminated property {} in XML:\n{}", prop, xml))
            + start;
        let block = &xml[start..end];
        assert!(
            block.contains("org.freedesktop.DBus.Property.EmitsChangedSignal")
                && block.contains("value=\"false\""),
            "property {} must declare EmitsChangedSignal=false, got:\n{}",
            prop,
            block
        );
    }

    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/dbus_service.rs"))
            .expect("read D-Bus service source");
    assert!(
        !source.contains("emit_state_changed")
            && !source.contains("active_profile_changed")
            && !source.contains("pending_transaction_id_changed"),
        "D-Bus service must not broadcast PropertiesChanged signals"
    );
}
