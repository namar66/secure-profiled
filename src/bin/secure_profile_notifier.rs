use anyhow::Result;
use clap::Parser;
use std::collections::HashMap;
use tracing::{info, warn};
use zbus::export::ordered_stream::OrderedStreamExt;
use zbus::zvariant::Value;
use zbus::{proxy, Connection};

#[proxy(
    interface = "io.github.namar66.SecureProfile1.Manager",
    default_service = "io.github.namar66.SecureProfile1",
    default_path = "/io/github/namar66/SecureProfile1"
)]
trait SecureProfileEvents {
    #[zbus(signal)]
    fn drift_detected(
        &self,
        profile_name: &str,
        drift_count: u32,
        drift_items_json: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    fn transaction_event(
        &self,
        event: &str,
        profile_name: &str,
        transaction_id: &str,
    ) -> zbus::Result<()>;
}

#[proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
trait DesktopNotifications {
    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: Vec<&str>,
        hints: HashMap<&str, Value<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;
}

#[derive(Parser, Debug)]
#[command(
    name = "secure-profile-notifier",
    version,
    about = "KDE Plasma & GNOME desktop notification agent for secure-profiled"
)]
struct Args {
    /// Connect to session bus instead of system bus for secure-profiled events
    #[arg(long)]
    session_bus: bool,
}

async fn send_desktop_notification(
    session_conn: &Connection,
    summary: &str,
    body: &str,
    critical: bool,
) {
    let Ok(proxy) = DesktopNotificationsProxy::new(session_conn).await else {
        warn!("org.freedesktop.Notifications unavailable on session D-Bus");
        return;
    };
    let mut hints = HashMap::new();
    hints.insert("urgency", Value::from(if critical { 2u8 } else { 1u8 }));
    hints.insert(
        "desktop-entry",
        Value::from("io.github.namar66.SecureProfile1"),
    );
    if let Err(e) = proxy
        .notify(
            "Security Profiles",
            0,
            "security-high",
            summary,
            body,
            vec![],
            hints,
            if critical { 0 } else { 8000 },
        )
        .await
    {
        warn!("Failed sending desktop notification: {}", e);
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let sys_conn = if args.session_bus {
        Connection::session().await?
    } else {
        Connection::system().await?
    };
    let session_conn = Connection::session().await?;

    let proxy = SecureProfileEventsProxy::new(&sys_conn).await?;
    let mut drift_stream = proxy.receive_drift_detected().await?;
    let mut tx_stream = proxy.receive_transaction_event().await?;

    info!("secure-profile-notifier listening for KDE Plasma / GNOME desktop notifications");

    loop {
        tokio::select! {
            Some(sig) = drift_stream.next() => {
                if let Ok(body_args) = sig.args() {
                    let summary = format!(
                        "Security Drift Detected ({})",
                        body_args.profile_name
                    );
                    let body = format!(
                        "{} control(s) drifted from active profile '{}'. Run 'secureprofilectl audit' or open Cockpit to inspect.",
                        body_args.drift_count, body_args.profile_name
                    );
                    send_desktop_notification(&session_conn, &summary, &body, true).await;
                }
            }
            Some(sig) = tx_stream.next() => {
                if let Ok(ev) = sig.args() {
                    match ev.event {
                        "applied" => {
                            send_desktop_notification(
                                &session_conn,
                                "Pending Security Profile Confirmation",
                                &format!(
                                    "Runtime profile '{}' applied (tx {}). Run 'secureprofilectl confirm' before the rollback timer expires.",
                                    ev.profile_name, ev.transaction_id
                                ),
                                true,
                            ).await;
                        }
                        "confirmed" => {
                            send_desktop_notification(
                                &session_conn,
                                "Security Profile Confirmed",
                                &format!("Active profile '{}' persisted to /etc.", ev.profile_name),
                                false,
                            ).await;
                        }
                        "rolled_back" => {
                            send_desktop_notification(
                                &session_conn,
                                "Security Profile Rolled Back",
                                &format!("Transaction {} was rolled back.", ev.transaction_id),
                                false,
                            ).await;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}
