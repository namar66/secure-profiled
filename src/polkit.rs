use anyhow::{bail, Result};
use std::collections::HashMap;
use tracing::warn;
use zbus::zvariant::Value;
use zbus::{proxy, Connection};

#[proxy(
    interface = "org.freedesktop.PolicyKit1.Authority",
    default_service = "org.freedesktop.PolicyKit1",
    default_path = "/org/freedesktop/PolicyKit1/Authority"
)]
trait PolkitAuthority {
    fn check_authorization(
        &self,
        subject: (&str, HashMap<&str, Value<'_>>),
        action_id: &str,
        details: HashMap<&str, &str>,
        flags: u32,
        cancellation_id: &str,
    ) -> zbus::Result<(bool, bool, HashMap<String, String>)>;
}

/// Fail-closed Polkit authorization check for D-Bus callers.
pub async fn check_bus_caller_authorized(
    conn: &Connection,
    sender: Option<&str>,
    action_id: &str,
    allow_user_interaction: bool,
) -> Result<()> {
    let Some(bus_name) = sender else {
        bail!("D-Bus message missing sender bus name; denying authorization (fail-closed)");
    };

    let proxy = PolkitAuthorityProxy::new(conn).await?;
    let mut subject_details = HashMap::new();
    subject_details.insert("name", Value::from(bus_name));

    let flags = if allow_user_interaction { 1 } else { 0 };
    let (is_authorized, is_challenge, _details) = proxy
        .check_authorization(
            ("system-bus-name", subject_details),
            action_id,
            HashMap::new(),
            flags,
            "",
        )
        .await?;

    if is_authorized {
        Ok(())
    } else {
        warn!(
            "Polkit denied action '{}' for caller '{}' (challenge={})",
            action_id, bus_name, is_challenge
        );
        bail!("Not authorized by Polkit for action '{}'", action_id);
    }
}
