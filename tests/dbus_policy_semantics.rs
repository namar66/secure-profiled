use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;
use zbus::export::ordered_stream::OrderedStreamExt;
use zbus::object_server::SignalEmitter;
use zbus::proxy::CacheProperties;
use zbus::{connection, fdo, interface, Connection, OwnedVariant, Proxy};

const SERVICE: &str = "io.github.namar66.SecureProfile1";
const MANAGER: &str = "io.github.namar66.SecureProfile1.Manager";
const SERVICE_PATH: &str = "/io/github/namar66/SecureProfile1";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const OTHER_SERVICE: &str = "org.example.OtherService";
const OTHER_PATH: &str = "/org/example/OtherService";
const OTHER_INTERFACE: &str = "org.example.OtherService";
const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

struct OtherService;

#[interface(name = "org.example.OtherService")]
impl OtherService {
    async fn ping(&self) -> String {
        "pong".to_string()
    }

    #[zbus(property)]
    async fn status(&self) -> String {
        "ok".to_string()
    }
}

struct ManagerFixture;

#[interface(name = "io.github.namar66.SecureProfile1.Manager")]
impl ManagerFixture {
    async fn get_status(&self) -> String {
        "fixture".to_string()
    }

    #[zbus(property)]
    async fn active_profile(&self) -> String {
        "fixture".to_string()
    }

    #[zbus(signal)]
    async fn transaction_event(emitter: &SignalEmitter<'_>, event: &str) -> zbus::Result<()>;
}

struct DaemonGuard {
    child: Child,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

struct Scenario {
    other_pong: String,
    manager: std::result::Result<String, zbus::Error>,
    properties: std::result::Result<OwnedVariant, zbus::Error>,
    other_properties_changed_received: bool,
    manager_tx_event_received: bool,
    service_properties_changed_received: bool,
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn write_daemon_config(root: &Path, include_project_policy: bool) -> Result<String> {
    let socket = root.join("bus.sock");
    let policy = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("dbus")
        .join("io.github.namar66.SecureProfile1.conf");
    let include = if include_project_policy {
        format!(
            "  <include ignore_missing=\"no\">{}</include>\n",
            xml_escape(&policy.display().to_string())
        )
    } else {
        String::new()
    };
    let config = format!(
        r#"<!DOCTYPE busconfig PUBLIC
 "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>unix:path={}</listen>
  <policy context="default">
    <deny own="*"/>
    <deny send_type="method_call"/>
    <allow send_type="signal"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
    <allow receive_type="method_call"/>
    <allow receive_type="method_return"/>
    <allow receive_type="error"/>
    <allow receive_type="signal"/>
    <allow own="{}"/>
    <allow own="{}"/>
    <allow send_destination="{}"/>
    <deny send_destination="{}" send_interface="{}"/>
    <allow send_destination="{}" send_interface="{}"/>
    <allow send_destination="org.freedesktop.DBus"/>
  </policy>
{}</busconfig>
"#,
        xml_escape(&socket.display().to_string()),
        OTHER_SERVICE,
        SERVICE,
        OTHER_SERVICE,
        SERVICE,
        MANAGER,
        SERVICE,
        PROPERTIES,
        include,
    );
    fs::write(root.join("bus.conf"), config)?;
    Ok(format!("unix:path={}", socket.display()))
}

async fn connect_client(address: &str, child: &mut Child) -> Result<Connection> {
    let mut last_error = None;
    for _ in 0..100 {
        if let Some(status) = child.try_wait()? {
            bail!("dbus-daemon exited before accepting connections: {status}");
        }
        match connection::Builder::address(address).build().await {
            Ok(connection) => return Ok(connection),
            Err(error) => last_error = Some(error),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    match last_error {
        Some(error) => Err(error).context("timed out connecting to private dbus-daemon"),
        None => bail!("timed out connecting to private dbus-daemon"),
    }
}

async fn run_scenario(include_project_policy: bool) -> Result<Scenario> {
    let temp = TempDir::new()?;
    let address = write_daemon_config(temp.path(), include_project_policy)?;
    let config_path = temp.path().join("bus.conf");
    let mut daemon = DaemonGuard {
        child: Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config_path.display()))
            .arg("--nofork")
            .arg("--nosyslog")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .context("failed to start dbus-daemon; install the D-Bus daemon package")?,
    };
    let client = connect_client(&address, &mut daemon.child).await?;
    let other_service = connection::Builder::address(address.as_str())
        .serve_at(OTHER_PATH, OtherService)
        .build()
        .await?;
    other_service.request_name(OTHER_SERVICE).await?;

    let secure_service = connection::Builder::address(address.as_str())
        .serve_at(SERVICE_PATH, ManagerFixture)
        .build()
        .await?;
    secure_service.request_name(SERVICE).await?;

    let other: Proxy<'_> = zbus::proxy::Builder::new(&client)
        .destination(OTHER_SERVICE)
        .path(OTHER_PATH)
        .interface(OTHER_INTERFACE)
        .cache_properties(CacheProperties::No)
        .build()
        .await?;
    let other_pong = other.call("Ping", &()).await?;

    let manager: Proxy<'_> = zbus::proxy::Builder::new(&client)
        .destination(SERVICE)
        .path(SERVICE_PATH)
        .interface(MANAGER)
        .cache_properties(CacheProperties::No)
        .build()
        .await?;
    let manager_result = manager.call("GetStatus", &()).await;

    let properties: Proxy<'_> = zbus::proxy::Builder::new(&client)
        .destination(SERVICE)
        .path(SERVICE_PATH)
        .interface(PROPERTIES)
        .cache_properties(CacheProperties::No)
        .build()
        .await?;
    let properties_result = properties.call("Get", &(MANAGER, "ActiveProfile")).await;

    let other_properties: Proxy<'_> = zbus::proxy::Builder::new(&client)
        .destination(OTHER_SERVICE)
        .path(OTHER_PATH)
        .interface(PROPERTIES)
        .cache_properties(CacheProperties::No)
        .build()
        .await?;

    let mut service_props_changed = properties.receive_signal("PropertiesChanged").await?;
    let mut other_props_changed = other_properties.receive_signal("PropertiesChanged").await?;
    let mut manager_tx_event = manager.receive_signal("TransactionEvent").await?;

    // Emit PropertiesChanged BEFORE TransactionEvent on the same secure_service connection so
    // receiving TransactionEvent proves dbus-daemon has already processed PropertiesChanged.
    let manager_iface = secure_service
        .object_server()
        .interface::<_, ManagerFixture>(SERVICE_PATH)
        .await?;
    manager_iface
        .get()
        .await
        .active_profile_changed(manager_iface.signal_emitter())
        .await?;
    ManagerFixture::transaction_event(manager_iface.signal_emitter(), "applied").await?;

    let other_iface = other_service
        .object_server()
        .interface::<_, OtherService>(OTHER_PATH)
        .await?;
    other_iface
        .get()
        .await
        .status_changed(other_iface.signal_emitter())
        .await?;

    let manager_tx_event_received =
        tokio::time::timeout(Duration::from_secs(2), manager_tx_event.next())
            .await
            .ok()
            .flatten()
            .is_some();
    let other_properties_changed_received =
        tokio::time::timeout(Duration::from_secs(2), other_props_changed.next())
            .await
            .ok()
            .flatten()
            .is_some();
    let service_properties_changed_received =
        tokio::time::timeout(Duration::from_millis(250), service_props_changed.next())
            .await
            .ok()
            .flatten()
            .is_some();

    Ok(Scenario {
        other_pong,
        manager: manager_result,
        properties: properties_result,
        other_properties_changed_received,
        manager_tx_event_received,
        service_properties_changed_received,
    })
}

fn error_name(error: &zbus::Error) -> String {
    match error {
        zbus::Error::FDO(error) => match error.as_ref() {
            fdo::Error::AccessDenied(_) => ACCESS_DENIED.into(),
            other => format!("{other:?}"),
        },
        other => format!("{other:?}"),
    }
}

#[tokio::test]
async fn system_policy_preserves_other_service_and_enforces_project_rules() -> Result<()> {
    let control = run_scenario(false).await?;
    assert_eq!(control.other_pong, "pong");
    let control_manager = control.manager.unwrap_err();
    assert_eq!(
        error_name(&control_manager),
        ACCESS_DENIED,
        "negative control unexpectedly allowed Manager: {control_manager:?}"
    );
    assert!(
        control.properties.is_ok(),
        "negative control unexpectedly blocked Properties: {:?}",
        control.properties
    );
    assert!(
        control.other_properties_changed_received,
        "negative control did not receive OtherService PropertiesChanged signal"
    );
    assert!(
        control.manager_tx_event_received,
        "negative control did not receive Manager TransactionEvent signal"
    );
    assert!(
        control.service_properties_changed_received,
        "negative control unexpectedly blocked SecureProfile1 PropertiesChanged signal"
    );

    let enforced = run_scenario(true).await?;
    assert_eq!(enforced.other_pong, "pong");
    assert_eq!(enforced.manager.unwrap(), "fixture");
    assert!(
        enforced.other_properties_changed_received,
        "project policy broke OtherService PropertiesChanged signal delivery"
    );
    assert!(
        enforced.manager_tx_event_received,
        "project policy blocked Manager TransactionEvent signal delivery"
    );
    assert!(
        !enforced.service_properties_changed_received,
        "project policy did not deny receiving SecureProfile1 PropertiesChanged signal"
    );
    if rustix::process::geteuid().is_root() {
        assert!(
            enforced.properties.is_ok(),
            "project policy did not preserve root Properties access: {:?}",
            enforced.properties
        );
    } else {
        let properties_error = enforced.properties.unwrap_err();
        assert_eq!(
            error_name(&properties_error),
            ACCESS_DENIED,
            "project policy did not deny Properties: {properties_error:?}"
        );
    }

    Ok(())
}
