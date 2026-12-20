use anyhow::Result;
use clap::Parser;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{info, warn};
use zbus::export::ordered_stream::OrderedStreamExt;
use zbus::object_server::SignalEmitter;
use zbus::{interface, proxy, Connection, OwnedObjectPath, Variant};

const SNI_OBJ_PATH: &str = "/StatusNotifierItem";
const MENU_OBJ_PATH: &str = "/MenuBar";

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

    fn get_status(&self) -> zbus::Result<String>;
    fn trigger_drift_check(&self) -> zbus::Result<u32>;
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
        hints: HashMap<&str, Variant<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;
}

#[proxy(
    interface = "org.kde.StatusNotifierWatcher",
    default_service = "org.kde.StatusNotifierWatcher",
    default_path = "/StatusNotifierWatcher"
)]
trait StatusNotifierWatcher {
    fn register_status_notifier_item(&self, service: &str) -> zbus::Result<()>;
}

#[proxy(
    interface = "org.freedesktop.DBus",
    default_service = "org.freedesktop.DBus",
    default_path = "/org/freedesktop/DBus"
)]
trait DBusNameWatcher {
    #[zbus(signal)]
    fn name_owner_changed(&self, name: &str, old_owner: &str, new_owner: &str) -> zbus::Result<()>;
}

#[derive(Debug, Clone, Deserialize, Default)]
struct DaemonStatusSnapshot {
    #[serde(default)]
    active_profile: Option<String>,
    #[serde(default)]
    pending_transaction: Option<serde_json::Value>,
    #[serde(default)]
    recovery_required: bool,
    #[serde(default)]
    recovery_reason: Option<String>,
    #[serde(default)]
    pending_reboot: bool,
}

#[derive(Debug, Clone)]
struct TrayVisualState {
    status: String,
    icon_name: String,
    title: String,
    subtitle: String,
    active_profile: String,
    pending_profile: Option<String>,
    drifted_count: u32,
    pending_tx: bool,
    pending_reboot: bool,
    recovery_required: bool,
}

impl Default for TrayVisualState {
    fn default() -> Self {
        Self {
            status: "Active".to_string(),
            icon_name: "security-high".to_string(),
            title: "Security Profiles".to_string(),
            subtitle: "Initializing…".to_string(),
            active_profile: "<none>".to_string(),
            pending_profile: None,
            drifted_count: 0,
            pending_tx: false,
            pending_reboot: false,
            recovery_required: false,
        }
    }
}

impl TrayVisualState {
    fn recompute(&mut self) {
        if self.recovery_required {
            self.status = "NeedsAttention".to_string();
            self.icon_name = "security-low".to_string();
            self.subtitle = format!("RECOVERY REQUIRED ({})", self.active_profile);
        } else if self.pending_tx {
            let target = self
                .pending_profile
                .as_deref()
                .unwrap_or(&self.active_profile);
            self.status = "NeedsAttention".to_string();
            self.icon_name = "security-medium".to_string();
            self.subtitle = format!("Pending confirmation ({})", target);
        } else if self.drifted_count > 0 {
            self.status = "NeedsAttention".to_string();
            self.icon_name = "security-low".to_string();
            self.subtitle = format!(
                "{} drifted control(s) on '{}'",
                self.drifted_count, self.active_profile
            );
        } else if self.pending_reboot {
            self.status = "Active".to_string();
            self.icon_name = "security-medium".to_string();
            self.subtitle = format!(
                "Active profile: {} (reboot recommended)",
                self.active_profile
            );
        } else {
            self.status = "Active".to_string();
            self.icon_name = "security-high".to_string();
            self.subtitle = format!("Active profile: {}", self.active_profile);
        }
    }
}

struct TrayItemService {
    state: Arc<RwLock<TrayVisualState>>,
    sys_conn: Connection,
    session_conn: Connection,
}

#[interface(name = "org.kde.StatusNotifierItem")]
impl TrayItemService {
    #[zbus(property)]
    async fn category(&self) -> &'static str {
        "SystemServices"
    }

    #[zbus(property)]
    async fn id(&self) -> &'static str {
        "secure-profile-notifier"
    }

    #[zbus(property)]
    async fn title(&self) -> String {
        self.state.read().await.title.clone()
    }

    #[zbus(property)]
    async fn status(&self) -> String {
        self.state.read().await.status.clone()
    }

    #[zbus(property)]
    async fn icon_name(&self) -> String {
        self.state.read().await.icon_name.clone()
    }

    #[zbus(property)]
    async fn attention_icon_name(&self) -> &'static str {
        "security-low"
    }

    #[zbus(property)]
    async fn item_is_menu(&self) -> bool {
        false
    }

    #[zbus(property)]
    async fn menu(&self) -> OwnedObjectPath {
        OwnedObjectPath::try_from(MENU_OBJ_PATH).expect("valid menu object path")
    }

    #[zbus(property)]
    async fn tool_tip(&self) -> (String, Vec<(i32, i32, Vec<u8>)>, String, String) {
        let st = self.state.read().await;
        (
            st.icon_name.clone(),
            Vec::new(),
            st.title.clone(),
            st.subtitle.clone(),
        )
    }

    #[zbus(signal)]
    async fn new_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_status(emitter: &SignalEmitter<'_>, status: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_tool_tip(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    async fn activate(&self, _x: i32, _y: i32) {
        open_kde_ui();
    }

    async fn secondary_activate(&self, _x: i32, _y: i32) {
        run_manual_drift_check_notification(&self.sys_conn, &self.session_conn, &self.state).await;
    }

    async fn context_menu(&self, _x: i32, _y: i32) {
        // Tray host renders the exported com.canonical.dbusmenu automatically.
    }

    async fn scroll(&self, _delta: i32, _orientation: &str) {}
}

type DbusMenuItem = (
    i32,
    HashMap<String, Variant<'static>>,
    Vec<Variant<'static>>,
);

struct TrayMenuService {
    state: Arc<RwLock<TrayVisualState>>,
    revision: Arc<AtomicU32>,
    sys_conn: Connection,
    session_conn: Connection,
}

#[interface(name = "com.canonical.dbusmenu")]
impl TrayMenuService {
    #[zbus(property)]
    async fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    async fn text_direction(&self) -> &'static str {
        "ltr"
    }

    #[zbus(property)]
    async fn status(&self) -> &'static str {
        "normal"
    }

    #[zbus(property)]
    async fn icon_theme_path(&self) -> Vec<String> {
        Vec::new()
    }

    #[zbus(signal)]
    async fn layout_updated(
        emitter: &SignalEmitter<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;

    async fn get_layout(
        &self,
        parent_id: i32,
        _recursion_depth: i32,
        _property_names: Vec<String>,
    ) -> (u32, DbusMenuItem) {
        let st = self.state.read().await.clone();
        let header_label = format!("Profile: {}", st.active_profile);
        let status_label = format!("Status: {}", st.subtitle);

        let make_item = |id: i32,
                         label: String,
                         icon: Option<&'static str>,
                         enabled: bool|
         -> Variant<'static> {
            let mut props: HashMap<String, Variant<'static>> = HashMap::new();
            props.insert("label".to_string(), Variant::from(label));
            props.insert("enabled".to_string(), Variant::from(enabled));
            props.insert("visible".to_string(), Variant::from(true));
            if let Some(ic) = icon {
                props.insert("icon-name".to_string(), Variant::from(ic));
            }
            let tuple: DbusMenuItem = (id, props, Vec::new());
            Variant::from(tuple)
        };

        let children = if parent_id == 0 {
            vec![
                make_item(1, header_label, Some("security-high"), false),
                make_item(2, status_label, None, false),
                make_item(
                    3,
                    "Open Security Profiles (KDE)".to_string(),
                    Some("preferences-system-security"),
                    true,
                ),
                make_item(4, "Check Drift Now".to_string(), Some("view-refresh"), true),
            ]
        } else {
            Vec::new()
        };

        let mut root_props = HashMap::new();
        root_props.insert("children-display".to_string(), Variant::from("submenu"));
        let rev = self.revision.load(Ordering::Relaxed);
        (rev, (0, root_props, children))
    }

    async fn event(&self, id: i32, event_id: &str, _data: Variant<'_>, _timestamp: u32) {
        if event_id != "clicked" {
            return;
        }
        match id {
            3 => open_kde_ui(),
            4 => {
                run_manual_drift_check_notification(
                    &self.sys_conn,
                    &self.session_conn,
                    &self.state,
                )
                .await;
            }
            _ => {}
        }
    }

    async fn about_to_show(&self, _id: i32) -> bool {
        true
    }
}

fn spawn_and_reap(mut cmd: tokio::process::Command) -> bool {
    match cmd.spawn() {
        Ok(mut child) => {
            tokio::spawn(async move {
                if let Err(e) = child.wait().await {
                    warn!("Child UI process wait failed: {}", e);
                }
            });
            true
        }
        Err(_) => false,
    }
}

fn open_kde_ui() {
    for bin in [
        "/usr/bin/secure-profiled-kde",
        "/usr/local/bin/secure-profiled-kde",
    ] {
        if std::path::Path::new(bin).exists() {
            let cmd = tokio::process::Command::new(bin);
            if spawn_and_reap(cmd) {
                return;
            }
        }
    }
    let mut cmd = tokio::process::Command::new("xdg-open");
    cmd.arg("https://localhost:9090/secure-profiled");
    let _ = spawn_and_reap(cmd);
}

#[derive(Parser, Debug)]
#[command(
    name = "secure-profile-notifier",
    version,
    about = "KDE Plasma & GNOME desktop notification and system tray agent for secure-profiled"
)]
struct Args {
    /// Connect to session bus instead of system bus for secure-profiled events
    #[arg(long)]
    session_bus: bool,

    /// Disable StatusNotifierItem (system tray) registration
    #[arg(long)]
    no_tray: bool,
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
    hints.insert("urgency", Variant::from(if critical { 2u8 } else { 1u8 }));
    hints.insert(
        "desktop-entry",
        Variant::from("io.github.namar66.SecureProfile1"),
    );
    let icon = if critical {
        "security-low"
    } else {
        "security-high"
    };
    if let Err(e) = proxy
        .notify(
            "Security Profiles",
            0,
            icon,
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

async fn run_manual_drift_check_notification(
    sys_conn: &Connection,
    session_conn: &Connection,
    state: &Arc<RwLock<TrayVisualState>>,
) {
    let proxy = match SecureProfileEventsProxy::new(sys_conn).await {
        Ok(p) => p,
        Err(e) => {
            send_desktop_notification(
                session_conn,
                "Security Profiles Drift Check Failed",
                &format!("Could not connect to secure-profiled: {}", e),
                true,
            )
            .await;
            return;
        }
    };
    match proxy.trigger_drift_check().await {
        Ok(drifted) => {
            let st = state.read().await.clone();
            let msg = if drifted > 0 {
                format!(
                    "Drift detected on profile '{}' ({}).",
                    st.active_profile, st.subtitle
                )
            } else {
                format!("Profile '{}' verified: 0 drift.", st.active_profile)
            };
            send_desktop_notification(
                session_conn,
                "Security Profiles Drift Check",
                &msg,
                drifted > 0,
            )
            .await;
        }
        Err(e) => {
            send_desktop_notification(
                session_conn,
                "Security Profiles Drift Check Failed",
                &format!("Drift check returned an error: {}", e),
                true,
            )
            .await;
        }
    }
}

async fn emit_tray_refresh(
    session_conn: &Connection,
    state: &TrayVisualState,
    menu_revision: &AtomicU32,
) {
    if let Ok(iface_ref) = session_conn
        .object_server()
        .interface::<_, TrayItemService>(SNI_OBJ_PATH)
        .await
    {
        let emitter = iface_ref.signal_emitter();
        TrayItemService::new_icon(emitter).await.ok();
        TrayItemService::new_status(emitter, &state.status)
            .await
            .ok();
        TrayItemService::new_tool_tip(emitter).await.ok();
    }
    if let Ok(menu_ref) = session_conn
        .object_server()
        .interface::<_, TrayMenuService>(MENU_OBJ_PATH)
        .await
    {
        let rev = menu_revision
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let emitter = menu_ref.signal_emitter();
        TrayMenuService::layout_updated(emitter, rev, 0).await.ok();
    }
}

async fn register_tray_item(session_conn: &Connection) {
    if let Some(unique_name) = session_conn.unique_name() {
        let svc_name = unique_name.as_str().to_string();
        if let Ok(watcher) = StatusNotifierWatcherProxy::new(session_conn).await {
            if let Err(e) = watcher.register_status_notifier_item(&svc_name).await {
                warn!("StatusNotifierWatcher registration skipped: {}", e);
            } else {
                info!("Registered StatusNotifierItem tray icon on {}", svc_name);
            }
        }
    }
}

async fn sync_initial_status(
    proxy: &SecureProfileEventsProxy<'_>,
    state: &Arc<RwLock<TrayVisualState>>,
    session_conn: &Connection,
    menu_revision: &AtomicU32,
    notify_reboot: bool,
) {
    let Ok(raw) = proxy.get_status().await else {
        return;
    };
    let Ok(snap) = serde_json::from_str::<DaemonStatusSnapshot>(&raw) else {
        return;
    };
    let mut st = state.write().await;
    st.active_profile = snap.active_profile.unwrap_or_else(|| "<none>".to_string());
    st.pending_tx = snap.pending_transaction.is_some();
    st.pending_profile = snap
        .pending_transaction
        .as_ref()
        .and_then(|v| v.get("target_profile"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    st.pending_reboot = snap.pending_reboot;
    st.recovery_required = snap.recovery_required;
    st.recompute();
    let cloned = st.clone();
    drop(st);
    emit_tray_refresh(session_conn, &cloned, menu_revision).await;

    if snap.recovery_required {
        send_desktop_notification(
            session_conn,
            "Security Profile Recovery Required",
            snap.recovery_reason
                .as_deref()
                .unwrap_or("Daemon is in RECOVERY_REQUIRED state; run 'secureprofilectl repair'."),
            true,
        )
        .await;
    } else if notify_reboot && snap.pending_reboot {
        send_desktop_notification(
            session_conn,
            "Reboot Recommended for Security Profile",
            "One-way kernel sysctls require a reboot to take full effect.",
            false,
        )
        .await;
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
    let tray_state = Arc::new(RwLock::new(TrayVisualState::default()));
    let menu_revision = Arc::new(AtomicU32::new(1));

    if !args.no_tray {
        let sni = TrayItemService {
            state: tray_state.clone(),
            sys_conn: sys_conn.clone(),
            session_conn: session_conn.clone(),
        };
        let menu = TrayMenuService {
            state: tray_state.clone(),
            revision: menu_revision.clone(),
            sys_conn: sys_conn.clone(),
            session_conn: session_conn.clone(),
        };
        if session_conn
            .object_server()
            .at(SNI_OBJ_PATH, sni)
            .await
            .is_ok()
            && session_conn
                .object_server()
                .at(MENU_OBJ_PATH, menu)
                .await
                .is_ok()
        {
            register_tray_item(&session_conn).await;
        }
    }

    let proxy = SecureProfileEventsProxy::new(&sys_conn).await?;
    sync_initial_status(&proxy, &tray_state, &session_conn, &menu_revision, true).await;

    let mut drift_stream = proxy.receive_drift_detected().await?;
    let mut tx_stream = proxy.receive_transaction_event().await?;
    let sys_dbus_watcher = DBusNameWatcherProxy::new(&sys_conn).await?;
    let mut sys_owner_stream = sys_dbus_watcher.receive_name_owner_changed().await?;
    let sess_dbus_watcher = DBusNameWatcherProxy::new(&session_conn).await?;
    let mut sess_owner_stream = sess_dbus_watcher.receive_name_owner_changed().await?;

    info!("secure-profile-notifier listening for KDE Plasma / GNOME desktop notifications");

    loop {
        tokio::select! {
            drift_opt = drift_stream.next() => {
                let Some(sig) = drift_opt else {
                    warn!("D-Bus DriftDetected signal stream closed; exiting notifier");
                    break;
                };
                if let Ok(body_args) = sig.args() {
                    let snapshot = {
                        let mut st = tray_state.write().await;
                        st.active_profile = body_args.profile_name.to_string();
                        st.drifted_count = body_args.drift_count;
                        st.recompute();
                        st.clone()
                    };
                    emit_tray_refresh(&session_conn, &snapshot, &menu_revision).await;
                    let summary = format!(
                        "Security Drift Detected ({})",
                        body_args.profile_name
                    );
                    let body = format!(
                        "{} control(s) drifted from active profile '{}'. Run 'secureprofilectl audit' or open Security Profiles to inspect.",
                        body_args.drift_count, body_args.profile_name
                    );
                    send_desktop_notification(&session_conn, &summary, &body, true).await;
                }
            }
            tx_opt = tx_stream.next() => {
                let Some(sig) = tx_opt else {
                    warn!("D-Bus TransactionEvent signal stream closed; exiting notifier");
                    break;
                };
                if let Ok(ev) = sig.args() {
                    match ev.event {
                        "applied" => {
                            let snapshot = {
                                let mut st = tray_state.write().await;
                                st.pending_profile = Some(ev.profile_name.to_string());
                                st.pending_tx = true;
                                st.recompute();
                                st.clone()
                            };
                            emit_tray_refresh(&session_conn, &snapshot, &menu_revision).await;
                            send_desktop_notification(
                                &session_conn,
                                "Pending Security Profile Confirmation",
                                &format!(
                                    "Runtime profile '{}' applied (tx {}). Confirm before the rollback timer expires.",
                                    ev.profile_name, ev.transaction_id
                                ),
                                true,
                            ).await;
                        }
                        "confirmed" => {
                            let snapshot = {
                                let mut st = tray_state.write().await;
                                st.active_profile = ev.profile_name.to_string();
                                st.pending_profile = None;
                                st.pending_tx = false;
                                st.drifted_count = 0;
                                st.recovery_required = false;
                                st.recompute();
                                st.clone()
                            };
                            emit_tray_refresh(&session_conn, &snapshot, &menu_revision).await;
                            send_desktop_notification(
                                &session_conn,
                                "Security Profile Confirmed",
                                &format!("Active profile '{}' persisted to /etc.", ev.profile_name),
                                false,
                            ).await;
                        }
                        "rolled_back" => {
                            let snapshot = {
                                let mut st = tray_state.write().await;
                                st.pending_profile = None;
                                st.pending_tx = false;
                                st.recompute();
                                st.clone()
                            };
                            emit_tray_refresh(&session_conn, &snapshot, &menu_revision).await;
                            sync_initial_status(&proxy, &tray_state, &session_conn, &menu_revision, false).await;
                            send_desktop_notification(
                                &session_conn,
                                "Security Profile Rolled Back",
                                &format!("Transaction {} was rolled back.", ev.transaction_id),
                                false,
                            ).await;
                        }
                        "drift_cleared" => {
                            let snapshot = {
                                let mut st = tray_state.write().await;
                                st.drifted_count = 0;
                                st.recompute();
                                st.clone()
                            };
                            emit_tray_refresh(&session_conn, &snapshot, &menu_revision).await;
                        }
                        _ => {}
                    }
                }
            }
            sys_owner_opt = sys_owner_stream.next() => {
                let Some(sig) = sys_owner_opt else {
                    warn!("System D-Bus NameOwnerChanged stream closed; exiting notifier");
                    break;
                };
                if let Ok(owner_args) = sig.args() {
                    if owner_args.name == "io.github.namar66.SecureProfile1"
                        && !owner_args.new_owner.is_empty()
                    {
                        info!("secure-profiled restarted on system bus; re-syncing tray state");
                        sync_initial_status(&proxy, &tray_state, &session_conn, &menu_revision, false).await;
                    }
                }
            }
            sess_owner_opt = sess_owner_stream.next() => {
                let Some(sig) = sess_owner_opt else {
                    warn!("Session D-Bus NameOwnerChanged stream closed; exiting notifier");
                    break;
                };
                if !args.no_tray {
                    if let Ok(owner_args) = sig.args() {
                        if owner_args.name == "org.kde.StatusNotifierWatcher"
                            && !owner_args.new_owner.is_empty()
                        {
                            info!("StatusNotifierWatcher appeared; re-registering tray icon");
                            register_tray_item(&session_conn).await;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
